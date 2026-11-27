"""Markdown rendering. Output is a pure function of the analysis, so it is byte-stable."""

from __future__ import annotations

from collections import Counter

from keylineage.analysis import Analysis, ScopeComparison


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines += ["| " + " | ".join(row) + " |" for row in rows]
    return lines


def _by_name(events: tuple[dict, ...]) -> list[list[str]]:
    counts = Counter(e["eventName"] for e in events)
    return [
        [f"`{name}`", str(n)] for name, n in sorted(counts.items(), key=lambda p: (-p[1], p[0]))
    ]


def render_tree_block(analysis: Analysis) -> str:
    return analysis.lineage.render_tree()


def render_comparison(rows: list[ScopeComparison]) -> str:
    table = []
    for row in rows:
        s = row.score
        wrong = ", ".join(f"{k}: {v}" for k, v in s.false_positives_by_label.items()) or "none"
        table.append(
            [
                s.name,
                str(s.selected),
                str(s.true_positives),
                str(s.false_positives),
                str(s.false_negatives),
                f"{s.precision:.4f}",
                f"{s.recall:.4f}",
                str(row.missed_from_derived),
                wrong,
            ]
        )
    headers = [
        "scope",
        "events",
        "TP",
        "FP",
        "FN",
        "precision",
        "recall",
        "FN from derived",
        "FP by label",
    ]
    return "\n".join(_table(headers, table))


def render_markdown(analysis: Analysis, comparison: list[ScopeComparison] | None = None) -> str:
    lin = analysis.lineage
    att = analysis.attribution
    con = analysis.containment
    out: list[str] = ["# Key lineage report", ""]
    out += [
        f"- Seed keys: {', '.join(f'`{s}`' for s in analysis.seeds)}",
        f"- Leak time: {analysis.leak_time}",
        f"- Assessed at: {analysis.now}",
        f"- Trail: {len(analysis.trail.events)} events from {analysis.trail.files} files "
        f"({analysis.trail.duplicates} duplicate records dropped)",
        "",
        "## Summary",
        "",
        f"- Derived credentials: {len(lin.derived())} (lineage depth {lin.max_depth()})",
        f"- Attacker events: {len(att.attacker)}",
        f"- Owner-likely events (in scope, listed separately): {len(att.owner_likely)}",
        f"- Persistence items: {len(con.persistence)}, "
        f"{sum(1 for p in con.persistence if p.status == 'present')} still present",
        f"- Credentials that still work: {len(con.still_working())}",
        "",
        "## Lineage tree",
        "",
        "```text",
        lin.render_tree(),
        "```",
        "",
        "## Attacker activity by credential",
        "",
    ]
    per_cred: dict[str, list[dict]] = {}
    for event in att.attacker:
        per_cred.setdefault(lin.event_credential[event["eventID"]], []).append(event)
    rows = []
    for cid in [*lin.seeds, *(c.id for c in lin.derived())]:
        events = per_cred.get(cid, [])
        if not events:
            continue
        cred = lin.credentials[cid]
        ips = sorted({e.get("sourceIPAddress", "") for e in events})
        rows.append(
            [
                f"`{cid}`",
                cred.label,
                str(len(events)),
                events[0]["eventTime"],
                events[-1]["eventTime"],
                ", ".join(ips),
            ]
        )
    out += _table(["credential", "what it is", "events", "first", "last", "source IPs"], rows)
    out += ["", "## Owner-likely activity (still in scope)", ""]
    if att.owner_likely:
        out += _table(["event", "count"], _by_name(att.owner_likely))
    else:
        out.append("None.")

    access = analysis.data_access
    out += ["", "## Data access (all in-scope events)", ""]
    rows = [
        [f"`{b}`", str(len(keys)), str(access.listings.get(b, 0))]
        for b, keys in access.objects.items()
    ]
    out += _table(["bucket", "objects read", "list calls"], rows)
    if access.denied:
        denied = ", ".join(f"`{b}`: {len(k)}" for b, k in access.denied.items())
        out += ["", f"Denied reads (not counted above): {denied}"]
    secrets = ", ".join(f"`{s}`" for s in access.secrets) or "none"
    kms = ", ".join(f"`{k}` x{n}" for k, n in access.kms_decrypts.items()) or "none"
    out += ["", f"Secrets read: {secrets}", f"KMS Decrypt calls: {kms}"]
    for bucket, keys in access.objects.items():
        out += ["", f"Objects read from `{bucket}` ({len(keys)}):", "", "```text", *keys, "```"]

    out += ["", f"## Credential status at {con.now}", ""]
    rows = [
        [f"`{s.credential.id}`", s.credential.label, s.status, s.detail] for s in con.credentials
    ]
    out += _table(["credential", "what it is", "status", "detail"], rows)
    out += ["", "## Persistence catalogue", ""]
    rows = [[p.item.time, p.item.description, p.status, p.detail] for p in con.persistence]
    out += _table(["time", "change", "status", "detail"], rows) if rows else ["None."]
    out += ["", "## Containment checklist", ""]
    for entry in con.checklist:
        mark = "OPEN" if entry.open else "closed"
        out.append(f"{entry.rank}. [{mark}] {entry.action} [{entry.status}: {entry.detail}]")
    if comparison is not None:
        out += ["", "## Comparison with the naive filters", "", render_comparison(comparison)]
    return "\n".join(out) + "\n"
