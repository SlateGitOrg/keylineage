"""End-state IAM snapshot: what exists in the account when containment is assessed.

JSON shape (every section optional)::

    {"users": {"<name>": {"access_keys": {"<id>": "Active"}, "login_profile": true,
                           "attached_policies": ["<arn>"], "inline_policies": ["<name>"]}},
     "roles": {"<name>": {"assume_role_policy": {...}, "attached_policies": ["<arn>"]}},
     "groups": {"<name>": {"attached_policies": ["<arn>"]}},
     "buckets": {"<name>": {"policy": {...}}},
     "functions": ["<name>"]}
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from keylineage.impact import canonical_document


@dataclass(frozen=True)
class IamSnapshot:
    users: dict[str, dict] = field(default_factory=dict)
    roles: dict[str, dict] = field(default_factory=dict)
    groups: dict[str, dict] = field(default_factory=dict)
    buckets: dict[str, dict] = field(default_factory=dict)
    functions: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: object) -> IamSnapshot:
        if not isinstance(data, dict):
            raise ValueError("IAM snapshot must be a JSON object")
        sections = {}
        for name in ("users", "roles", "groups", "buckets"):
            value = data.get(name, {})
            if not isinstance(value, dict):
                raise ValueError(f"IAM snapshot section {name!r} must be an object")
            for entry, body in value.items():
                if not isinstance(body, dict):
                    raise ValueError(f"IAM snapshot {name}[{entry!r}] must be an object")
            sections[name] = value
        functions = data.get("functions", [])
        if not isinstance(functions, list):
            raise ValueError("IAM snapshot section 'functions' must be a list")
        return cls(functions=tuple(functions), **sections)

    def access_key_status(self, key_id: str) -> str | None:
        for entry in self.users.values():
            status = (entry.get("access_keys") or {}).get(key_id)
            if status is not None:
                return status
        return None

    def has_user(self, name: str) -> bool:
        return name in self.users

    def has_login_profile(self, name: str) -> bool:
        return bool((self.users.get(name) or {}).get("login_profile"))

    def has_inline_policy(self, user: str, policy_name: str) -> bool:
        return policy_name in ((self.users.get(user) or {}).get("inline_policies") or [])

    def has_attached_policy(self, kind: str, name: str, arn: str) -> bool:
        table = {"user": self.users, "role": self.roles, "group": self.groups}[kind]
        return arn in ((table.get(name) or {}).get("attached_policies") or [])

    def assume_role_policy(self, role: str) -> str | None:
        document = (self.roles.get(role) or {}).get("assume_role_policy")
        return None if document is None else canonical_document(document)

    def bucket_policy(self, bucket: str) -> str | None:
        document = (self.buckets.get(bucket) or {}).get("policy")
        return None if document is None else canonical_document(document)

    def has_function(self, name: str) -> bool:
        return name in self.functions


def load_snapshot(path: str | Path) -> IamSnapshot:
    with open(path, encoding="utf-8") as handle:
        return IamSnapshot.from_dict(json.load(handle))
