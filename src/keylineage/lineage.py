"""Credential lineage: which credentials a leaked key went on to create.

Taint starts at the seed keys at the leak time and only ever flows forward in time:

* ``AssumeRole``, ``GetSessionToken`` and ``GetFederationToken`` made with a tainted credential
  taint the session key in ``responseElements.credentials.accessKeyId`` (role chaining falls out
  of this: a tainted session can assume again).
* ``CreateAccessKey`` made with a tainted credential taints the new key of the target user.
* ``CreateLoginProfile`` / ``UpdateLoginProfile`` made with a tainted credential taints the next
  successful ``ConsoleLogin`` of that user; console actions are linked back to the login through
  ``userIdentity.arn`` and ``sessionContext.attributes.creationDate``.

Scope is defined over credentials, not principals: a role session that existed before the leak, or
that another credential created for the same role, is never tainted.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace

from keylineage.timeutil import normalize_ts, parse_expiry

STS_GRANTS = ("AssumeRole", "GetSessionToken", "GetFederationToken")
LOGIN_PROFILE_GRANTS = ("CreateLoginProfile", "UpdateLoginProfile")


@dataclass(frozen=True)
class Credential:
    id: str
    kind: str  # "access-key", "sts-session" or "console-session"
    label: str
    principal: str
    parent: str | None
    created_at: str
    via_name: str | None
    via_event: str | None
    depth: int
    expires_at: str | None = None
    user: str | None = None
    granted_by: str | None = None


@dataclass(frozen=True)
class Edge:
    parent: str
    child: str
    event_name: str
    event_id: str
    time: str


def console_credential_id(arn: str, creation_date: str) -> str:
    return f"console:{arn}@{creation_date}"


def user_name(identity: dict) -> str:
    name = identity.get("userName")
    if name:
        return name
    return str(identity.get("arn", "")).rsplit("/", 1)[-1]


def target_user(event: dict) -> str:
    """The IAM user an IAM call acts on: ``requestParameters.userName`` or the caller itself."""
    params = event.get("requestParameters") or {}
    return params.get("userName") or user_name(event.get("userIdentity") or {})


def credential_id(event: dict) -> str | None:
    """Identify the credential an event was made with, or None if it cannot be tied to one."""
    identity = event.get("userIdentity") or {}
    key = identity.get("accessKeyId")
    if key:
        return key
    arn = identity.get("arn")
    if not arn:
        return None
    if event.get("eventName") == "ConsoleLogin":
        if (event.get("responseElements") or {}).get("ConsoleLogin") == "Success":
            return console_credential_id(arn, event["eventTime"])
        return None
    created = ((identity.get("sessionContext") or {}).get("attributes") or {}).get("creationDate")
    return console_credential_id(arn, created) if created else None


def _account(event: dict) -> str:
    return str(
        event.get("recipientAccountId") or (event.get("userIdentity") or {}).get("accountId")
    )


@dataclass
class Lineage:
    leak_time: str
    seeds: tuple[str, ...]
    credentials: dict[str, Credential]
    edges: tuple[Edge, ...]
    scoped_events: tuple[dict, ...]
    event_credential: dict[str, str]

    def derived(self) -> list[Credential]:
        seeds = set(self.seeds)
        found = [c for c in self.credentials.values() if c.id not in seeds]
        return sorted(found, key=lambda c: (c.created_at, c.id))

    def children(self, parent_id: str) -> list[Credential]:
        found = [c for c in self.credentials.values() if c.parent == parent_id]
        return sorted(found, key=lambda c: (c.created_at, c.id))

    def max_depth(self) -> int:
        return max((c.depth for c in self.credentials.values()), default=0)

    def event_counts(self) -> Counter:
        return Counter(self.event_credential.values())

    def render_tree(self) -> str:
        counts = self.event_counts()
        lines: list[str] = []

        def describe(cred: Credential) -> str:
            if cred.id in self.seeds:
                return f"{cred.id}  {cred.label}  leaked {self.leak_time}  events={counts[cred.id]}"
            return (
                f"{cred.id}  {cred.label}  via {cred.via_name} {cred.created_at}"
                f"  events={counts[cred.id]}"
            )

        def walk(cred: Credential, prefix: str, last: bool, root: bool) -> None:
            if root:
                lines.append(describe(cred))
                child_prefix = ""
            else:
                lines.append(f"{prefix}{'`-- ' if last else '|-- '}{describe(cred)}")
                child_prefix = prefix + ("    " if last else "|   ")
            kids = self.children(cred.id)
            for i, kid in enumerate(kids):
                walk(kid, child_prefix, i == len(kids) - 1, False)

        for seed in self.seeds:
            walk(self.credentials[seed], "", True, True)
        return "\n".join(lines)


def _order_key(event: dict) -> tuple[str, str]:
    return (event["eventTime"], event["eventID"])


def _new_credential(event: dict, parent: Credential) -> Credential | None:
    """The credential a successful grant event minted, or None if it minted nothing."""
    name = event["eventName"]
    request = event.get("requestParameters") or {}
    response = event.get("responseElements") or {}
    base = {
        "parent": parent.id,
        "created_at": event["eventTime"],
        "via_name": name,
        "via_event": event["eventID"],
        "depth": parent.depth + 1,
    }
    if name in STS_GRANTS:
        creds = response.get("credentials") or {}
        key = creds.get("accessKeyId")
        if not key:
            return None
        expires = parse_expiry(creds.get("expiration"))
        identity = event.get("userIdentity") or {}
        if name == "AssumeRole":
            role_arn = request.get("roleArn", "")
            role = role_arn.rsplit("/", 1)[-1]
            principal = (response.get("assumedRoleUser") or {}).get("arn") or role_arn
            label = f"role session {role}"
        elif name == "GetSessionToken":
            principal = identity.get("arn", "")
            label = f"session token for {user_name(identity)}"
        else:
            principal = (response.get("federatedUser") or {}).get("arn") or request.get("name", "")
            label = f"federated session {request.get('name', '')}"
        return Credential(
            id=key, kind="sts-session", label=label, principal=principal, expires_at=expires, **base
        )
    if name == "CreateAccessKey":
        key = (response.get("accessKey") or {}).get("accessKeyId")
        if not key:
            return None
        user = target_user(event)
        return Credential(
            id=key,
            kind="access-key",
            label=f"access key for {user}",
            principal=f"arn:aws:iam::{_account(event)}:user/{user}",
            user=user,
            **base,
        )
    return None


def _pass(
    ordered: list[dict],
    leak: str,
    creds: dict[str, Credential],
    since: dict[str, str],
    edges: dict[str, Edge],
) -> None:
    pending: dict[str, tuple[str, str]] = {}  # user -> (granting credential, grant event id)
    for event in ordered:
        stamp = event["eventTime"]
        if stamp < leak:
            continue
        name = event.get("eventName")
        failed = bool(event.get("errorCode"))
        if name == "DeleteLoginProfile" and not failed:
            pending.pop(target_user(event), None)
            continue
        if name == "ConsoleLogin":
            cid = credential_id(event)
            identity = event.get("userIdentity") or {}
            grant = pending.get(user_name(identity))
            if cid and grant and cid not in creds and since.get(grant[0], "~") <= stamp:
                parent = creds[grant[0]]
                creds[cid] = Credential(
                    id=cid,
                    kind="console-session",
                    label=f"console session {user_name(identity)}",
                    principal=identity.get("arn", ""),
                    parent=parent.id,
                    created_at=stamp,
                    via_name="ConsoleLogin",
                    via_event=event["eventID"],
                    depth=parent.depth + 1,
                    user=user_name(identity),
                    granted_by=grant[1],
                )
                since[cid] = stamp
                edges[cid] = Edge(parent.id, cid, "ConsoleLogin", event["eventID"], stamp)
            continue
        cred_id = credential_id(event)
        if cred_id is None or failed or since.get(cred_id, "~") > stamp:
            continue
        parent = creds[cred_id]
        if name in LOGIN_PROFILE_GRANTS:
            pending[target_user(event)] = (cred_id, event["eventID"])
        elif name in STS_GRANTS or name == "CreateAccessKey":
            child = _new_credential(event, parent)
            if child is not None and child.id not in creds:
                creds[child.id] = child
                since[child.id] = stamp
                edges[child.id] = Edge(parent.id, child.id, name, event["eventID"], stamp)


def derive(events: list[dict] | tuple[dict, ...], seeds: list[str], leak_time: str) -> Lineage:
    """Follow credential lineage from ``seeds`` at ``leak_time`` through ``events``."""
    if not seeds:
        raise ValueError("at least one seed access key is required")
    leak = normalize_ts(leak_time)
    ordered = sorted(events, key=_order_key)
    unique_seeds = tuple(dict.fromkeys(seeds))
    creds = {
        seed: Credential(
            id=seed,
            kind="access-key",
            label="leaked key",
            principal="",
            parent=None,
            created_at=leak,
            via_name=None,
            via_event=None,
            depth=0,
        )
        for seed in unique_seeds
    }
    since = dict.fromkeys(unique_seeds, leak)
    edges: dict[str, Edge] = {}
    # Events inside one second can sort ahead of the grant that created their credential, so
    # repeat the pass until no new credential appears (at most depth + 1 passes).
    while True:
        known = len(creds)
        _pass(ordered, leak, creds, since, edges)
        if len(creds) == known:
            break

    scoped: list[dict] = []
    owner: dict[str, str] = {}
    for event in ordered:
        if event["eventTime"] < leak:
            continue
        cred_id = credential_id(event)
        if cred_id in since and event["eventTime"] >= since[cred_id]:
            scoped.append(event)
            owner[event["eventID"]] = cred_id

    for seed in unique_seeds:
        for event in scoped:
            identity = event.get("userIdentity") or {}
            if identity.get("accessKeyId") == seed:
                creds[seed] = replace(
                    creds[seed],
                    principal=identity.get("arn", ""),
                    user=user_name(identity),
                    label=f"leaked key ({user_name(identity)})",
                )
                break
    ordered_edges = sorted(edges.values(), key=lambda e: (e.time, e.child))
    return Lineage(
        leak_time=leak,
        seeds=unique_seeds,
        credentials=creds,
        edges=tuple(ordered_edges),
        scoped_events=tuple(scoped),
        event_credential=owner,
    )
