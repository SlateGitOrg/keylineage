"""The two naive scoping filters, and scoring any scope against labelled events."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from keylineage.timeutil import normalize_ts


def key_only(events: Iterable[dict], seeds: list[str], leak_time: str) -> list[dict]:
    """Events made with one of the seed access keys at or after the leak time."""
    leak = normalize_ts(leak_time)
    wanted = set(seeds)
    return [
        e
        for e in events
        if e["eventTime"] >= leak and (e.get("userIdentity") or {}).get("accessKeyId") in wanted
    ]


def seed_principals(events: Iterable[dict], seeds: list[str]) -> set[str]:
    wanted = set(seeds)
    found = set()
    for e in events:
        identity = e.get("userIdentity") or {}
        if identity.get("accessKeyId") in wanted and identity.get("arn"):
            found.add(identity["arn"])
    return found


def principal_only(events: Iterable[dict], seeds: list[str], leak_time: str) -> list[dict]:
    """Events by any principal that owns a seed key, at or after the leak time."""
    leak = normalize_ts(leak_time)
    events = list(events)
    principals = seed_principals(events, seeds)
    return [
        e
        for e in events
        if e["eventTime"] >= leak and (e.get("userIdentity") or {}).get("arn") in principals
    ]


@dataclass(frozen=True)
class Score:
    name: str
    selected: int
    true_positives: int
    false_positives: int
    false_negatives: int
    false_positives_by_label: dict[str, int]

    @property
    def precision(self) -> float:
        return self.true_positives / self.selected if self.selected else 1.0

    @property
    def recall(self) -> float:
        truth = self.true_positives + self.false_negatives
        return self.true_positives / truth if truth else 1.0


def load_labels(path: str | Path) -> dict[str, str]:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("labels file must be a JSON object of eventID -> label")
    return data


def score(
    name: str, selected: Iterable[dict], labels: dict[str, str], attacker_label: str = "attacker"
) -> Score:
    """Score a selection against the generator's labels (unlabelled events are ``background``)."""
    chosen = {e["eventID"] for e in selected}
    truth = {eid for eid, label in labels.items() if label == attacker_label}
    wrong: dict[str, int] = {}
    for eid in chosen - truth:
        label = labels.get(eid, "background")
        wrong[label] = wrong.get(label, 0) + 1
    return Score(
        name=name,
        selected=len(chosen),
        true_positives=len(chosen & truth),
        false_positives=len(chosen - truth),
        false_negatives=len(truth - chosen),
        false_positives_by_label=dict(sorted(wrong.items())),
    )
