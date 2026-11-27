import gzip
import random

import pytest

from keylineage.trail import TrailError, find_trail_files, load_files, load_trail
from tests.helpers import ev, user_ident, write_trail_file

U = user_ident("alice", "AKIA1")


def test_events_are_sorted_by_time_then_event_id(tmp_path):
    events = [
        ev("2026-03-06T10:00:00Z", "A", U, eid="b"),
        ev("2026-03-06T09:00:00Z", "B", U, eid="z"),
        ev("2026-03-06T10:00:00Z", "C", U, eid="a"),
    ]
    write_trail_file(tmp_path, "f.json.gz", events)
    got = load_trail(tmp_path).events
    assert [e["eventID"] for e in got] == ["z", "a", "b"]


def test_duplicates_across_files_are_counted_once(tmp_path):
    e1 = ev("2026-03-06T10:00:00Z", "A", U, eid="one")
    e2 = ev("2026-03-06T10:01:00Z", "B", U, eid="two")
    write_trail_file(tmp_path, "a.json.gz", [e1, e2])
    write_trail_file(tmp_path, "b.json.gz", [e2], region="eu-west-1")
    trail = load_trail(tmp_path)
    assert [e["eventID"] for e in trail.events] == ["one", "two"]
    assert trail.duplicates == 1
    assert trail.files == 2


def test_file_order_does_not_change_the_result(tmp_path):
    paths = [
        write_trail_file(
            tmp_path, f"{i}.json.gz", [ev(f"2026-03-06T10:{i:02d}:00Z", "A", U, eid=f"id{i}")]
        )
        for i in range(8)
    ]
    expected = load_files(paths).events
    shuffled = list(paths)
    random.Random(3).shuffle(shuffled)
    assert shuffled != paths
    assert load_files(shuffled).events == expected


def test_digest_files_are_ignored(tmp_path):
    write_trail_file(tmp_path, "a.json.gz", [ev("2026-03-06T10:00:00Z", "A", U, eid="x")])
    digest = tmp_path / "AWSLogs" / "1" / "CloudTrail-Digest" / "r"
    digest.mkdir(parents=True)
    (digest / "d.json.gz").write_bytes(gzip.compress(b"not json"))
    assert len(find_trail_files(tmp_path)) == 1


def test_missing_directory_and_empty_directory_are_errors(tmp_path):
    with pytest.raises(TrailError, match="not found"):
        load_trail(tmp_path / "nope")
    with pytest.raises(TrailError, match="no CloudTrail"):
        load_trail(tmp_path)


def test_corrupt_file_is_reported_with_its_path(tmp_path):
    folder = tmp_path / "AWSLogs" / "1" / "CloudTrail" / "us-east-1"
    folder.mkdir(parents=True)
    (folder / "bad.json.gz").write_bytes(b"definitely not gzip")
    with pytest.raises(TrailError, match="bad.json.gz"):
        load_trail(tmp_path)


def test_file_without_records_is_an_error(tmp_path):
    folder = tmp_path / "AWSLogs" / "1" / "CloudTrail" / "us-east-1"
    folder.mkdir(parents=True)
    (folder / "x.json.gz").write_bytes(gzip.compress(b'{"other": []}'))
    with pytest.raises(TrailError, match="Records"):
        load_trail(tmp_path)


def test_record_with_non_canonical_time_is_rejected(tmp_path):
    write_trail_file(tmp_path, "a.json.gz", [ev("2026-03-06 10:00:00", "A", U, eid="x")])
    with pytest.raises(TrailError, match="eventTime"):
        load_trail(tmp_path)


def test_record_without_event_id_is_rejected(tmp_path):
    event = ev("2026-03-06T10:00:00Z", "A", U)
    del event["eventID"]
    write_trail_file(tmp_path, "a.json.gz", [event])
    with pytest.raises(TrailError, match="eventID"):
        load_trail(tmp_path)
