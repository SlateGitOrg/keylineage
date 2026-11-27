"""Run the whole pipeline: lineage, attribution, impact and containment."""

from __future__ import annotations

from dataclasses import dataclass

from keylineage import baseline
from keylineage.attribution import Attribution, TrustedSources, attribute
from keylineage.containment import Containment, assess
from keylineage.impact import (
    DataAccess,
    PersistenceItem,
    catalogue_persistence,
    summarize_data_access,
)
from keylineage.lineage import Lineage, derive
from keylineage.snapshot import IamSnapshot
from keylineage.timeutil import normalize_ts
from keylineage.trail import Trail


@dataclass(frozen=True)
class Analysis:
    trail: Trail
    seeds: tuple[str, ...]
    leak_time: str
    now: str
    lineage: Lineage
    attribution: Attribution
    data_access: DataAccess
    persistence: tuple[PersistenceItem, ...]
    containment: Containment


def analyze(
    trail: Trail,
    seeds: list[str],
    leak_time: str,
    trusted: TrustedSources,
    snapshot: IamSnapshot,
    now: str,
) -> Analysis:
    lineage = derive(trail.events, seeds, leak_time)
    attribution = attribute(lineage.scoped_events, trusted)
    # Impact covers every in-scope event: a tainted credential's persistence call or object read
    # counts even when it came from a trusted address and user agent.
    access = summarize_data_access(lineage.scoped_events)
    persistence = catalogue_persistence(lineage.scoped_events, lineage.event_credential)
    containment = assess(lineage, persistence, snapshot, now)
    return Analysis(
        trail=trail,
        seeds=lineage.seeds,
        leak_time=lineage.leak_time,
        now=normalize_ts(now),
        lineage=lineage,
        attribution=attribution,
        data_access=access,
        persistence=tuple(persistence),
        containment=containment,
    )


@dataclass(frozen=True)
class ScopeComparison:
    score: baseline.Score
    missed_from_derived: int


def compare_scopes(analysis: Analysis, labels: dict[str, str]) -> list[ScopeComparison]:
    """Score the two naive filters and the lineage scope (before and after attribution)."""
    events = analysis.trail.events
    seeds = list(analysis.seeds)
    leak = analysis.leak_time
    lineage = analysis.lineage
    derived_events = {
        eid for eid, cid in lineage.event_credential.items() if cid not in set(lineage.seeds)
    }
    selections = [
        ("key-only filter", baseline.key_only(events, seeds, leak)),
        ("principal-only filter", baseline.principal_only(events, seeds, leak)),
        ("lineage scope, before attribution", list(lineage.scoped_events)),
        ("lineage scope + attribution", list(analysis.attribution.attacker)),
    ]
    truth = {eid for eid, label in labels.items() if label == "attacker"}
    rows = []
    for name, selected in selections:
        score = baseline.score(name, selected, labels)
        chosen = {e["eventID"] for e in selected}
        missed = len((truth - chosen) & derived_events)
        rows.append(ScopeComparison(score=score, missed_from_derived=missed))
    return rows
