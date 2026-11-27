"""Command line interface: scope, tree, compare, synth and demo."""

from __future__ import annotations

import argparse
import sys
import tempfile
from pathlib import Path

from keylineage import synth
from keylineage.analysis import analyze, compare_scopes
from keylineage.attribution import TrustedSources, load_trusted_sources
from keylineage.baseline import load_labels
from keylineage.lineage import derive
from keylineage.report import render_comparison, render_markdown
from keylineage.snapshot import IamSnapshot, load_snapshot
from keylineage.timeutil import normalize_ts
from keylineage.trail import load_trail


def _timestamp(text: str) -> str:
    try:
        return normalize_ts(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _add_scope_args(sub: argparse.ArgumentParser, *, full: bool) -> None:
    sub.add_argument(
        "--seed",
        action="append",
        required=True,
        metavar="KEY",
        help="leaked access key id (repeat for several keys)",
    )
    sub.add_argument(
        "--leak-time",
        type=_timestamp,
        required=True,
        metavar="TS",
        help="when the key leaked, e.g. 2026-03-06T06:00:00Z",
    )
    sub.add_argument("--trail", required=True, metavar="DIR", help="CloudTrail S3-layout directory")
    if full:
        sub.add_argument(
            "--trusted", metavar="YAML", help="trusted-sources file (CI CIDRs, user agents)"
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="keylineage",
        description="Scope a leaked AWS access key by following credential lineage in CloudTrail.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    scope = commands.add_parser("scope", help="full Markdown scoping report")
    _add_scope_args(scope, full=True)
    scope.add_argument(
        "--iam-snapshot", required=True, metavar="JSON", help="end-state IAM snapshot"
    )
    scope.add_argument(
        "--now",
        type=_timestamp,
        required=True,
        metavar="TS",
        help="instant containment is assessed at",
    )
    scope.add_argument(
        "--labels", metavar="JSON", help="add a comparison section from generator labels"
    )
    scope.add_argument("--output", metavar="FILE", help="write the report here instead of stdout")

    tree = commands.add_parser("tree", help="print the credential lineage tree")
    _add_scope_args(tree, full=False)

    compare = commands.add_parser("compare", help="compare lineage scope with the naive filters")
    _add_scope_args(compare, full=True)
    compare.add_argument(
        "--labels", required=True, metavar="JSON", help="labels.json from the generator"
    )

    gen = commands.add_parser("synth", help="write the seeded synthetic trail")
    gen.add_argument("--out", required=True, metavar="DIR")
    gen.add_argument("--rng-seed", type=int, default=synth.DEFAULT_SEED)

    demo = commands.add_parser("demo", help="generate the synthetic incident and analyse it")
    demo.add_argument("--out", metavar="DIR", help="keep the generated files here")
    demo.add_argument("--rng-seed", type=int, default=synth.DEFAULT_SEED)
    return parser


def _trusted(path: str | None) -> TrustedSources:
    return load_trusted_sources(path) if path else TrustedSources()


def _run_demo(out_dir: Path, rng_seed: int) -> str:
    result = synth.generate(out_dir, rng_seed)
    trail = load_trail(result.trail_dir)
    analysis = analyze(
        trail,
        [result.seed_key],
        result.leak_time,
        load_trusted_sources(result.trusted_path),
        load_snapshot(result.snapshot_path),
        result.now,
    )
    comparison = compare_scopes(analysis, load_labels(result.labels_path))
    lines = [
        "# keylineage demo",
        "",
        f"Generated {result.event_count} events (seed {rng_seed}); "
        f"leaked key {result.seed_key} at {result.leak_time}, assessed at {result.now}.",
        "",
        "## keylineage tree",
        "",
        analysis.lineage.render_tree(),
        "",
        "## Containment checklist",
        "",
    ]
    for entry in analysis.containment.checklist:
        mark = "OPEN" if entry.open else "closed"
        lines.append(f"{entry.rank}. [{mark}] {entry.action} [{entry.status}: {entry.detail}]")
    lines += ["", "## keylineage compare", "", render_comparison(comparison), ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "synth":
            result = synth.generate(args.out, args.rng_seed)
            print(f"wrote {result.event_count} events under {result.trail_dir}")
            print(f"seed key:  {result.seed_key}")
            print(f"leak time: {result.leak_time}")
            print(f"now:       {result.now}")
            return 0
        if args.command == "demo":
            if args.out:
                print(_run_demo(Path(args.out), args.rng_seed))
            else:
                with tempfile.TemporaryDirectory() as tmp:
                    print(_run_demo(Path(tmp), args.rng_seed))
            return 0
        trail = load_trail(args.trail)
        if args.command == "tree":
            print(derive(trail.events, args.seed, args.leak_time).render_tree())
            return 0
        snapshot = IamSnapshot()
        now = args.leak_time
        if args.command == "scope":
            snapshot, now = load_snapshot(args.iam_snapshot), args.now
        analysis = analyze(trail, args.seed, args.leak_time, _trusted(args.trusted), snapshot, now)
        if args.command == "compare":
            print(render_comparison(compare_scopes(analysis, load_labels(args.labels))))
            return 0
        comparison = compare_scopes(analysis, load_labels(args.labels)) if args.labels else None
        report = render_markdown(analysis, comparison)
        if args.output:
            Path(args.output).write_text(report, encoding="utf-8")
        else:
            sys.stdout.write(report)
        return 0
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
