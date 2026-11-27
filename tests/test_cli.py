from __future__ import annotations

import re

from keylineage.cli import main


def _norm(text: str) -> str:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    return re.sub(r"[ \t]+", " ", text)


def _scope_args(incident, *extra):
    return [
        "scope",
        "--seed", incident.seed_key,
        "--leak-time", incident.leak_time,
        "--trail", str(incident.trail_dir),
        "--trusted", str(incident.trusted_path),
        "--iam-snapshot", str(incident.snapshot_path),
        "--now", incident.now,
        *extra,
    ]  # fmt: skip


def test_scope_report_is_byte_identical_across_runs(incident, capsys):
    assert main(_scope_args(incident, "--labels", str(incident.labels_path))) == 0
    first = capsys.readouterr().out
    assert main(_scope_args(incident, "--labels", str(incident.labels_path))) == 0
    second = capsys.readouterr().out
    assert first == second
    assert "Key lineage report" in first
    assert "finance-exports" in first and "db-backups" in first


def test_scope_writes_the_report_to_a_file(incident, tmp_path, capsys):
    target = tmp_path / "report.md"
    assert main(_scope_args(incident, "--output", str(target))) == 0
    written = target.read_text()
    assert main(_scope_args(incident)) == 0
    assert written == capsys.readouterr().out.replace("\r\n", "\n")
    assert "user19" in written


def test_tree_lists_the_six_derived_credentials(incident, capsys):
    argv = [
        "tree", "--seed", incident.seed_key, "--leak-time", incident.leak_time,
        "--trail", str(incident.trail_dir),
    ]  # fmt: skip
    assert main(argv) == 0
    out = _norm(capsys.readouterr().out)
    assert out.count("via AssumeRole") == 3
    assert out.count("via CreateAccessKey") == 1
    assert out.count("via GetSessionToken") == 1
    assert out.count("via ConsoleLogin") == 1


def test_compare_reports_both_baselines(incident, capsys):
    argv = [
        "compare", "--seed", incident.seed_key, "--leak-time", incident.leak_time,
        "--trail", str(incident.trail_dir), "--trusted", str(incident.trusted_path),
        "--labels", str(incident.labels_path),
    ]  # fmt: skip
    assert main(argv) == 0
    out = _norm(capsys.readouterr().out)
    assert "key-only filter" in out and "principal-only filter" in out
    assert "lineage scope + attribution" in out


def test_demo_runs_offline_and_is_stable(capsys):
    assert main(["demo"]) == 0
    first = capsys.readouterr().out
    assert main(["demo"]) == 0
    second = capsys.readouterr().out
    assert first == second
    assert "Containment checklist" in first
    assert "[closed] Delete the console login profile of user user19" in first


def test_missing_trail_directory_is_a_clean_error(tmp_path, capsys):
    argv = [
        "tree", "--seed", "AKIAEXAMPLEEXAMPLE00", "--leak-time", "2026-03-06T06:00:00Z",
        "--trail", str(tmp_path / "nope"),
    ]  # fmt: skip
    assert main(argv) != 0
    assert "nope" in capsys.readouterr().err
