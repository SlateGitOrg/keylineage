"""What a set of events read, and what persistence they left behind."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote

from keylineage.lineage import target_user

ATTACH_EVENTS = ("AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy")
PERSISTENCE_EVENTS = (
    "CreateUser",
    "CreateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    *ATTACH_EVENTS,
    "PutUserPolicy",
    "UpdateAssumeRolePolicy",
    "PutBucketPolicy",
    "CreateFunction",
)


def canonical_document(value: object) -> str:
    """Canonical JSON text of a policy document given as a dict or a (maybe URL-encoded) string."""
    if isinstance(value, str):
        text = unquote(value) if value.startswith("%7B") else value
        try:
            value = json.loads(text)
        except json.JSONDecodeError:
            return text
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class DataAccess:
    objects: dict[str, tuple[str, ...]]
    denied: dict[str, tuple[str, ...]]
    listings: dict[str, int]
    secrets: tuple[str, ...]
    kms_decrypts: dict[str, int]

    def object_count(self, bucket: str) -> int:
        return len(self.objects.get(bucket, ()))


def summarize_data_access(events: Iterable[dict]) -> DataAccess:
    objects: dict[str, set[str]] = {}
    denied: dict[str, set[str]] = {}
    listings: dict[str, int] = {}
    secrets: set[str] = set()
    kms: dict[str, int] = {}
    for event in events:
        name = event.get("eventName")
        params = event.get("requestParameters") or {}
        failed = bool(event.get("errorCode"))
        if name == "GetObject":
            target = denied if failed else objects
            target.setdefault(params.get("bucketName", "?"), set()).add(params.get("key", "?"))
        elif name in ("ListObjects", "ListObjectsV2") and not failed:
            bucket = params.get("bucketName", "?")
            listings[bucket] = listings.get(bucket, 0) + 1
        elif name == "GetSecretValue" and not failed:
            secrets.add(params.get("secretId", "?"))
        elif name == "Decrypt" and event.get("eventSource") == "kms.amazonaws.com" and not failed:
            key = params.get("keyId", "unknown")
            kms[key] = kms.get(key, 0) + 1
    return DataAccess(
        objects={b: tuple(sorted(k)) for b, k in sorted(objects.items())},
        denied={b: tuple(sorted(k)) for b, k in sorted(denied.items())},
        listings=dict(sorted(listings.items())),
        secrets=tuple(sorted(secrets)),
        kms_decrypts=dict(sorted(kms.items())),
    )


@dataclass(frozen=True)
class PersistenceItem:
    event_name: str
    event_id: str
    time: str
    credential: str
    resource_type: str  # user, role, group, bucket, function, access-key
    resource: str
    detail: dict[str, str] = field(default_factory=dict)

    @property
    def description(self) -> str:
        extra = ", ".join(f"{k}={v}" for k, v in sorted(self.detail.items()) if k != "document")
        suffix = f" ({extra})" if extra else ""
        return f"{self.event_name} on {self.resource_type} {self.resource}{suffix}"


def _item(event: dict, credential: str) -> PersistenceItem | None:
    name = event.get("eventName", "")
    params = event.get("requestParameters") or {}
    response = event.get("responseElements") or {}
    base = {"event_id": event["eventID"], "time": event["eventTime"], "credential": credential}
    if name == "CreateUser":
        return PersistenceItem(
            name, resource_type="user", resource=params.get("userName", "?"), **base
        )
    if name == "CreateAccessKey":
        key = (response.get("accessKey") or {}).get("accessKeyId", "?")
        user = target_user(event)
        return PersistenceItem(
            name, resource_type="access-key", resource=key, detail={"user": user}, **base
        )
    if name in ("CreateLoginProfile", "UpdateLoginProfile"):
        return PersistenceItem(name, resource_type="user", resource=target_user(event), **base)
    if name in ATTACH_EVENTS:
        kind = name.removeprefix("Attach").removesuffix("Policy").lower()
        resource = params.get(f"{kind}Name", "?")
        return PersistenceItem(
            name,
            resource_type=kind,
            resource=resource,
            detail={"policy_arn": params.get("policyArn", "?")},
            **base,
        )
    if name == "PutUserPolicy":
        return PersistenceItem(
            name,
            resource_type="user",
            resource=params.get("userName", "?"),
            detail={"policy_name": params.get("policyName", "?")},
            **base,
        )
    if name == "UpdateAssumeRolePolicy":
        return PersistenceItem(
            name,
            resource_type="role",
            resource=params.get("roleName", "?"),
            detail={"document": canonical_document(params.get("policyDocument", ""))},
            **base,
        )
    if name == "PutBucketPolicy":
        return PersistenceItem(
            name,
            resource_type="bucket",
            resource=params.get("bucketName", "?"),
            detail={"document": canonical_document(params.get("bucketPolicy", ""))},
            **base,
        )
    if name.startswith("CreateFunction"):
        return PersistenceItem(
            name, resource_type="function", resource=params.get("functionName", "?"), **base
        )
    return None


def catalogue_persistence(
    events: Iterable[dict], event_credential: dict[str, str]
) -> list[PersistenceItem]:
    """Successful persistence-creating calls among ``events``, in time order."""
    items: list[PersistenceItem] = []
    for event in events:
        name = event.get("eventName", "")
        if event.get("errorCode"):
            continue
        if name not in PERSISTENCE_EVENTS and not name.startswith("CreateFunction"):
            continue
        item = _item(event, event_credential.get(event["eventID"], ""))
        if item is not None:
            items.append(item)
    return sorted(items, key=lambda i: (i.time, i.event_id))
