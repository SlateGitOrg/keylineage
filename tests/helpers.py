"""Builders for small hand-made CloudTrail events."""

from __future__ import annotations

import gzip
import itertools
import json
from pathlib import Path

ACCOUNT = "111122223333"
_counter = itertools.count(1)


def user_ident(name: str, key: str | None = None, created: str | None = None) -> dict:
    ident = {
        "type": "IAMUser",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
        "accountId": ACCOUNT,
        "userName": name,
    }
    if key:
        ident["accessKeyId"] = key
    if created:
        ident["sessionContext"] = {"attributes": {"creationDate": created}}
    return ident


def role_ident(role: str, key: str, created: str = "2026-01-01T00:00:00Z") -> dict:
    return {
        "type": "AssumedRole",
        "arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/s",
        "accountId": ACCOUNT,
        "accessKeyId": key,
        "sessionContext": {"attributes": {"creationDate": created}},
    }


def ev(when: str, name: str, ident: dict, eid: str | None = None, **extra) -> dict:
    event = {
        "eventTime": when,
        "eventID": eid or f"e{next(_counter):06d}",
        "eventName": name,
        "eventSource": extra.pop("source", "x.amazonaws.com"),
        "userIdentity": ident,
        "sourceIPAddress": extra.pop("ip", "198.51.100.9"),
        "userAgent": extra.pop("agent", "curl/8"),
        "recipientAccountId": ACCOUNT,
        "requestParameters": extra.pop("params", None),
        "responseElements": extra.pop("resp", None),
    }
    event.update(extra)
    return event


def assume(when: str, ident: dict, role: str, session_key: str, expires: str, **kw) -> dict:
    return ev(
        when,
        "AssumeRole",
        ident,
        params={"roleArn": f"arn:aws:iam::{ACCOUNT}:role/{role}"},
        resp={
            "credentials": {"accessKeyId": session_key, "expiration": expires},
            "assumedRoleUser": {"arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/{role}/s"},
        },
        **kw,
    )


def write_trail_file(root: Path, name: str, events: list[dict], region: str = "us-east-1") -> Path:
    folder = root / "AWSLogs" / ACCOUNT / "CloudTrail" / region / "2026" / "03" / "06"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / name
    path.write_bytes(gzip.compress(json.dumps({"Records": events}).encode(), mtime=0))
    return path
