"""Containment status of every derived credential and persistence item at an instant.

* STS sessions are ``expired`` or ``valid`` from their ``Expiration`` (console sessions are assumed
  to last ``CONSOLE_SESSION_HOURS`` from login, the console default).
* Access keys and persistence items are ``present`` or ``removed`` according to the end-state IAM
  snapshot. A deactivated key counts as ``removed`` (detail says it is inactive).
* The checklist ranks what is still live first, most dangerous first, then lists what is closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

from keylineage.impact import PersistenceItem
from keylineage.lineage import Credential, Lineage
from keylineage.snapshot import IamSnapshot
from keylineage.timeutil import format_ts, normalize_ts, parse_ts

CONSOLE_SESSION_HOURS = 12

# Lower is more urgent.
SEVERITY = {
    "UpdateAssumeRolePolicy": 1,
    "PutBucketPolicy": 1,
    "CreateAccessKey": 2,
    "CreateUser": 2,
    "AttachUserPolicy": 2,
    "AttachRolePolicy": 2,
    "AttachGroupPolicy": 2,
    "PutUserPolicy": 2,
    "CreateLoginProfile": 3,
    "UpdateLoginProfile": 3,
    "CreateFunction": 3,
}
SEED_SEVERITY = 0
SESSION_SEVERITY = 2
LIVE_STATUSES = ("present", "valid", "unknown")


@dataclass(frozen=True)
class CredentialStatus:
    credential: Credential
    status: str
    detail: str


@dataclass(frozen=True)
class PersistenceStatus:
    item: PersistenceItem
    status: str
    detail: str


@dataclass(frozen=True)
class ChecklistEntry:
    rank: int
    status: str
    action: str
    detail: str
    open: bool


@dataclass(frozen=True)
class Containment:
    now: str
    credentials: tuple[CredentialStatus, ...]
    persistence: tuple[PersistenceStatus, ...]
    checklist: tuple[ChecklistEntry, ...]

    def still_working(self) -> list[str]:
        """Credential ids that can still be used at ``now``."""
        return [s.credential.id for s in self.credentials if s.status in LIVE_STATUSES]


def credential_status(cred: Credential, snapshot: IamSnapshot, now: str) -> CredentialStatus:
    if cred.kind == "sts-session":
        if cred.expires_at is None:
            return CredentialStatus(cred, "unknown", "no expiration recorded")
        state = "expired" if cred.expires_at <= now else "valid"
        return CredentialStatus(cred, state, f"expires {cred.expires_at}")
    if cred.kind == "console-session":
        end = format_ts(parse_ts(cred.created_at) + timedelta(hours=CONSOLE_SESSION_HOURS))
        state = "expired" if end <= now else "valid"
        return CredentialStatus(cred, state, f"assumed to end {end}")
    key_state = snapshot.access_key_status(cred.id)
    if key_state is None:
        known = "not in IAM snapshot"
        return CredentialStatus(cred, "removed" if cred.depth else "unknown", known)
    if key_state == "Active":
        return CredentialStatus(cred, "present", "key is Active")
    return CredentialStatus(cred, "removed", f"key is {key_state}")


def persistence_status(item: PersistenceItem, snapshot: IamSnapshot) -> PersistenceStatus:
    name = item.event_name
    if name == "CreateAccessKey":
        state = snapshot.access_key_status(item.resource)
        if state == "Active":
            return PersistenceStatus(item, "present", "key is Active")
        if state is None:
            return PersistenceStatus(item, "removed", "key not in snapshot")
        return PersistenceStatus(item, "removed", f"key is {state}")
    if name in ("CreateLoginProfile", "UpdateLoginProfile"):
        found = snapshot.has_login_profile(item.resource)
        return PersistenceStatus(
            item,
            "present" if found else "removed",
            "login profile exists" if found else "no login profile",
        )
    if name == "CreateUser":
        found = snapshot.has_user(item.resource)
        return PersistenceStatus(
            item, "present" if found else "removed", "user exists" if found else "user absent"
        )
    if name.startswith("Attach"):
        found = snapshot.has_attached_policy(
            item.resource_type, item.resource, item.detail.get("policy_arn", "")
        )
        return PersistenceStatus(
            item,
            "present" if found else "removed",
            "policy attached" if found else "policy detached",
        )
    if name == "PutUserPolicy":
        found = snapshot.has_inline_policy(item.resource, item.detail.get("policy_name", ""))
        return PersistenceStatus(
            item,
            "present" if found else "removed",
            "inline policy exists" if found else "inline policy deleted",
        )
    if name == "UpdateAssumeRolePolicy":
        current = snapshot.assume_role_policy(item.resource)
        found = current == item.detail.get("document")
        return PersistenceStatus(
            item,
            "present" if found else "removed",
            "trust policy still as the attacker set it" if found else "trust policy differs",
        )
    if name == "PutBucketPolicy":
        current = snapshot.bucket_policy(item.resource)
        found = current == item.detail.get("document")
        return PersistenceStatus(
            item,
            "present" if found else "removed",
            "bucket policy still as the attacker set it" if found else "bucket policy differs",
        )
    found = snapshot.has_function(item.resource)
    return PersistenceStatus(
        item, "present" if found else "removed", "function exists" if found else "function absent"
    )


def _action_for_credential(status: CredentialStatus) -> str:
    cred = status.credential
    if cred.kind == "access-key":
        return f"Deactivate and rotate leaked access key {cred.id} ({cred.user or 'unknown user'})"
    if cred.kind == "sts-session":
        return f"Revoke {cred.label} {cred.id} (deny-before policy on the issuer)"
    return f"End {cred.label} {cred.id}"


def _action_for_item(status: PersistenceStatus) -> str:
    item = status.item
    name = item.event_name
    if name == "CreateAccessKey":
        return f"Delete access key {item.resource} of user {item.detail.get('user', '?')}"
    if name in ("CreateLoginProfile", "UpdateLoginProfile"):
        return f"Delete the console login profile of user {item.resource}"
    if name == "CreateUser":
        return f"Delete user {item.resource}"
    if name.startswith("Attach"):
        return (
            f"Detach {item.detail.get('policy_arn', '?')} from {item.resource_type} {item.resource}"
        )
    if name == "PutUserPolicy":
        return f"Delete inline policy {item.detail.get('policy_name', '?')} of user {item.resource}"
    if name == "UpdateAssumeRolePolicy":
        return (
            f"Restore the trust policy of role {item.resource} (it was changed to the attacker's)"
        )
    if name == "PutBucketPolicy":
        return f"Restore the bucket policy of {item.resource}"
    return f"Delete function {item.resource}"


def assess(
    lineage: Lineage,
    persistence: list[PersistenceItem],
    snapshot: IamSnapshot,
    now: str,
) -> Containment:
    now = normalize_ts(now)
    cred_status = tuple(
        credential_status(lineage.credentials[cid], snapshot, now) for cid in lineage.seeds
    ) + tuple(credential_status(c, snapshot, now) for c in lineage.derived())
    item_status = tuple(persistence_status(item, snapshot) for item in persistence)

    rows: list[tuple[tuple, str, str, str, bool]] = []
    covered = {s.item.resource for s in item_status if s.item.event_name == "CreateAccessKey"}
    for cs in cred_status:
        if cs.credential.kind == "access-key" and cs.credential.id in covered:
            continue  # reported once, as the persistence item that created it
        severity = SEED_SEVERITY if cs.credential.depth == 0 else SESSION_SEVERITY
        live = cs.status in LIVE_STATUSES
        rows.append(
            (
                (0 if live else 1, severity, cs.credential.created_at, cs.credential.id),
                cs.status,
                _action_for_credential(cs),
                cs.detail,
                live,
            )
        )
    for ps in item_status:
        live = ps.status in LIVE_STATUSES
        rows.append(
            (
                (
                    0 if live else 1,
                    SEVERITY.get(ps.item.event_name, 3),
                    ps.item.time,
                    ps.item.event_id,
                ),
                ps.status,
                _action_for_item(ps),
                ps.detail,
                live,
            )
        )
    rows.sort(key=lambda row: row[0])
    checklist = tuple(
        ChecklistEntry(rank=i, status=status, action=action, detail=detail, open=live)
        for i, (_, status, action, detail, live) in enumerate(rows, 1)
    )
    return Containment(
        now=now, credentials=cred_status, persistence=item_status, checklist=checklist
    )
