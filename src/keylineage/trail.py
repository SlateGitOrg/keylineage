"""Reader for CloudTrail files in the S3 delivery layout.

``AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/*.json.gz``, each file a JSON object with a
``Records`` list. Redelivered files repeat events, so records are deduplicated by ``eventID`` and
returned sorted by ``(eventTime, eventID)``, which makes the order independent of file order.
"""

from __future__ import annotations

import gzip
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from keylineage.timeutil import is_canonical


class TrailError(ValueError):
    """A trail file or directory could not be read."""


@dataclass(frozen=True)
class Trail:
    events: tuple[dict, ...]
    files: int
    duplicates: int


def find_trail_files(root: str | Path) -> list[Path]:
    base = Path(root)
    if not base.is_dir():
        raise TrailError(f"trail directory not found: {base}")
    found = [
        path
        for path in base.rglob("*.json.gz")
        if "CloudTrail" in path.relative_to(base).parts[:-1]
    ]
    if not found:
        raise TrailError(f"no CloudTrail *.json.gz files under {base}")
    return sorted(found)


def read_records(path: Path) -> list[dict]:
    try:
        with gzip.open(path, "rb") as handle:
            document = json.load(handle)
    except (OSError, EOFError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise TrailError(f"cannot read {path}: {exc}") from exc
    records = document.get("Records") if isinstance(document, dict) else None
    if not isinstance(records, list):
        raise TrailError(f"{path} has no Records list")
    return records


def _check(record: object, path: Path) -> dict:
    if not isinstance(record, dict):
        raise TrailError(f"{path}: record is not an object")
    if not record.get("eventID"):
        raise TrailError(f"{path}: record without eventID")
    if not is_canonical(record.get("eventTime")):
        raise TrailError(
            f"{path}: eventTime {record.get('eventTime')!r} is not YYYY-MM-DDTHH:MM:SSZ"
        )
    return record


def load_files(paths: Iterable[Path]) -> Trail:
    """Read the given files (in the given order), deduplicate and sort."""
    seen: dict[str, dict] = {}
    duplicates = 0
    count = 0
    for path in paths:
        count += 1
        for record in read_records(path):
            event = _check(record, path)
            if event["eventID"] in seen:
                duplicates += 1
                continue
            seen[event["eventID"]] = event
    ordered = sorted(seen.values(), key=lambda e: (e["eventTime"], e["eventID"]))
    return Trail(events=tuple(ordered), files=count, duplicates=duplicates)


def load_trail(root: str | Path) -> Trail:
    return load_files(find_trail_files(root))
