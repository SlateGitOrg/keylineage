"""The planted incident: the generator's facts against what the analysis recovers."""

import gzip
import json
from collections import Counter

from keylineage import synth
from keylineage.analysis import compare_scopes
from keylineage.baseline import key_only, principal_only, score
from keylineage.lineage import derive
from keylineage.trail import load_files, load_trail


def test_generator_shape(incident, trail, snapshot):
    assert incident.event_count == synth.TOTAL_EVENTS == len(trail.events)
    assert len(snapshot.users) == 25
    assert len(snapshot.roles) == 8
    assert len(snapshot.buckets) == 3
    assert {e["awsRegion"] for e in trail.events} == set(synth.REGIONS)
    days = {e["eventTime"][:10] for e in trail.events}
    assert len(days) == 10
    assert max(e["eventTime"] for e in trail.events) < incident.now


def test_redelivered_file_is_counted_once(trail):
    assert trail.duplicates == synth.CHUNK
    assert len({e["eventID"] for e in trail.events}) == len(trail.events)


def test_generator_is_byte_deterministic(tmp_path, incident):
    again = synth.generate(tmp_path / "again")
    assert again.seed_key == incident.seed_key
    first = {
        p.relative_to(incident.out_dir): p.read_bytes()
        for p in incident.out_dir.rglob("*")
        if p.is_file()
    }
    second = {
        p.relative_to(again.out_dir): p.read_bytes()
        for p in again.out_dir.rglob("*")
        if p.is_file()
    }
    assert first == second


def test_a_different_rng_seed_gives_a_different_trail(tmp_path, incident):
    other = synth.generate(tmp_path / "other", seed=7)
    assert other.seed_key != incident.seed_key


def test_lineage_contains_exactly_the_six_planted_credentials(analysis, incident):
    facts = incident.facts
    lin = analysis.lineage
    expected = {
        *facts["ops_admin_sessions"],
        facts["data_reader_session"],
        facts["backup_key"],
        facts["session_token"],
        facts["console_session"],
    }
    assert {c.id for c in lin.derived()} == expected
    assert len(lin.derived()) == 6
    assert lin.max_depth() == 3
    roles = Counter(c.label for c in lin.derived())
    assert roles["role session ops-admin"] == 2
    assert roles["role session data-reader"] == 1
    assert roles["access key for backup-svc"] == 1
    assert roles["session token for backup-svc"] == 1
    assert roles["console session user19"] == 1


def test_lineage_parents_match_the_story(analysis, incident):
    facts = incident.facts
    cred = analysis.lineage.credentials
    first_session, second_session = facts["ops_admin_sessions"]
    assert cred[first_session].parent == incident.seed_key
    assert cred[second_session].parent == incident.seed_key
    assert cred[facts["data_reader_session"]].parent == first_session
    assert cred[facts["backup_key"]].parent == first_session
    assert cred[facts["console_session"]].parent == first_session
    assert cred[facts["session_token"]].parent == facts["backup_key"]


def test_decoys_are_not_tainted_and_not_persistence(analysis, incident, trail):
    lin = analysis.lineage
    assert incident.facts["oncall_session"] not in lin.credentials
    assert incident.facts["admin_decoy_key"] not in lin.credentials
    resources = {p.resource for p in analysis.persistence}
    assert incident.facts["admin_decoy_key"] not in resources
    scoped_ids = {e["eventID"] for e in lin.scoped_events}
    oncall_events = [
        e
        for e in trail.events
        if e["userIdentity"].get("accessKeyId") == incident.facts["oncall_session"]
    ]
    assert len(oncall_events) == 7
    assert not scoped_ids & {e["eventID"] for e in oncall_events}


def test_other_ops_admin_sessions_exist_but_are_not_tainted(trail, analysis):
    sessions = {
        e["responseElements"]["credentials"]["accessKeyId"]
        for e in trail.events
        if e["eventName"] == "AssumeRole"
        and e["requestParameters"]["roleArn"].endswith("/ops-admin")
    }
    tainted = {c.id for c in analysis.lineage.derived()}
    assert len(sessions) >= 5
    assert len(sessions & tainted) == 2


def test_no_lineage_edge_points_backwards_in_time(analysis, incident):
    lin = analysis.lineage
    assert len(lin.edges) == 6
    for edge in lin.edges:
        assert edge.time >= lin.credentials[edge.parent].created_at >= incident.leak_time
        assert lin.credentials[edge.child].created_at == edge.time
    for event in lin.scoped_events:
        cred = lin.credentials[lin.event_credential[event["eventID"]]]
        assert event["eventTime"] >= cred.created_at


def test_attribution_is_exact_against_the_labels(analysis, labels):
    final = compare_scopes(analysis, labels)[-1]
    assert final.score.precision == 1.0
    assert final.score.recall == 1.0
    assert final.score.selected == sum(1 for v in labels.values() if v == "attacker")


def test_owner_likely_events_are_the_ci_deploys_with_the_leaked_key(analysis, labels, incident):
    owner = analysis.attribution.owner_likely
    assert owner
    assert {labels.get(e["eventID"]) for e in owner} == {"ci"}
    assert {e["userIdentity"]["accessKeyId"] for e in owner} == {incident.seed_key}


def test_key_only_filter_misses_exactly_the_derived_credential_events(analysis, labels):
    rows = {r.score.name: r for r in compare_scopes(analysis, labels)}
    key = rows["key-only filter"]
    assert key.score.false_negatives == key.missed_from_derived > 0
    attackers = {eid for eid, label in labels.items() if label == "attacker"}
    derived_ids = {
        eid for eid, cid in analysis.lineage.event_credential.items() if cid != analysis.seeds[0]
    }
    chosen = {
        e["eventID"]
        for e in key_only(analysis.trail.events, list(analysis.seeds), analysis.leak_time)
    }
    assert attackers - chosen == attackers & derived_ids


def test_principal_only_filter_includes_every_ci_deploy_event(analysis, labels, trail):
    chosen = {
        e["eventID"] for e in principal_only(trail.events, list(analysis.seeds), analysis.leak_time)
    }
    ci_after_leak = {
        e["eventID"]
        for e in trail.events
        if labels.get(e["eventID"]) == "ci" and e["eventTime"] >= analysis.leak_time
    }
    assert ci_after_leak and ci_after_leak <= chosen
    s = score("principal-only", [e for e in trail.events if e["eventID"] in chosen], labels)
    assert s.false_positives_by_label == {"ci": len(ci_after_leak)}
    assert s.recall < 1.0


def test_lineage_before_attribution_has_full_recall_but_sweeps_in_ci(analysis, labels):
    row = compare_scopes(analysis, labels)[2]
    assert row.score.recall == 1.0
    assert row.score.precision < 1.0
    assert set(row.score.false_positives_by_label) == {"ci"}


def test_data_access_counts(analysis):
    access = analysis.data_access
    assert access.object_count("finance-exports") == 40
    assert access.object_count("db-backups") == 12
    assert set(access.objects) == {"finance-exports", "db-backups"}
    assert access.denied == {"db-backups": ("db/prod-2026-03-05.dump",)}
    assert access.secrets == ("prod/api-signing-key", "prod/db-password")
    assert access.kms_decrypts == {"alias/app-data": 1}


def test_persistence_catalogue_lists_the_three_planted_changes(analysis, incident):
    got = [(p.event_name, p.resource_type, p.resource) for p in analysis.persistence]
    assert got == [
        ("CreateAccessKey", "access-key", incident.facts["backup_key"]),
        ("CreateLoginProfile", "user", "user19"),
        ("UpdateAssumeRolePolicy", "role", "analytics-ro"),
    ]


def test_containment_at_day_ten_noon(analysis, incident):
    con = analysis.containment
    status = {s.credential.id: s.status for s in con.credentials}
    for cid in (*incident.facts["ops_admin_sessions"], incident.facts["data_reader_session"],
                incident.facts["session_token"]):  # fmt: skip
        assert status[cid] == "expired"
    assert status[incident.facts["console_session"]] == "expired"
    assert status[incident.facts["backup_key"]] == "present"
    items = {p.item.event_name: p.status for p in con.persistence}
    assert items == {
        "CreateAccessKey": "present",
        "CreateLoginProfile": "removed",
        "UpdateAssumeRolePolicy": "present",
    }
    assert con.still_working() == [incident.seed_key, incident.facts["backup_key"]]
    open_actions = [e.action for e in con.checklist if e.open]
    assert len(open_actions) == 3
    assert "analytics-ro" in open_actions[1]


def test_session_token_is_still_valid_earlier_in_the_incident(
    analysis, trail, trusted, snapshot, incident
):
    from keylineage.analysis import analyze

    early = analyze(
        trail, [incident.seed_key], incident.leak_time, trusted, snapshot, "2026-03-08T11:00:00Z"
    )
    status = {s.credential.id: s.status for s in early.containment.credentials}
    assert status[incident.facts["session_token"]] == "valid"
    assert status[incident.facts["ops_admin_sessions"][0]] == "expired"


def test_shuffled_file_order_gives_identical_analysis(incident, trail):
    paths = sorted(incident.trail_dir.rglob("*.json.gz"), reverse=True)
    reloaded = load_files(paths)
    assert reloaded.events == trail.events
    assert reloaded.duplicates == trail.duplicates
    seed = [incident.seed_key]
    assert (
        derive(reloaded.events, seed, incident.leak_time).render_tree()
        == derive(trail.events, seed, incident.leak_time).render_tree()
    )


def test_trail_files_use_the_cloudtrail_layout(incident):
    first = next(incident.trail_dir.rglob("*.json.gz"))
    parts = first.relative_to(incident.trail_dir).parts
    assert parts[0] == "AWSLogs" and parts[1] == synth.ACCOUNT and parts[2] == "CloudTrail"
    assert parts[3] in synth.REGIONS
    document = json.loads(gzip.decompress(first.read_bytes()))
    assert isinstance(document["Records"], list)
    assert len(load_trail(incident.trail_dir).events) == synth.TOTAL_EVENTS


def test_trusted_source_activity_by_a_tainted_credential_still_counts_as_impact():
    from keylineage.analysis import analyze
    from keylineage.attribution import parse_trusted_sources
    from keylineage.snapshot import IamSnapshot
    from keylineage.trail import Trail
    from tests.helpers import ev, user_ident

    ident = user_ident("ci-deploy", "AKIALEAK")
    trusted_src = {"ip": "192.0.2.5", "agent": "ci-runner/4"}
    events = [
        ev("2026-03-06T09:00:00Z", "ListUsers", ident, ip="198.51.100.9"),
        ev(
            "2026-03-06T09:05:00Z",
            "CreateUser",
            ident,
            params={"userName": "backdoor"},
            **trusted_src,
        ),
        ev(
            "2026-03-06T09:06:00Z",
            "GetObject",
            ident,
            params={"bucketName": "vault", "key": "dump.csv"},
            **trusted_src,
        ),
    ]
    trust = parse_trusted_sources({"cidrs": ["192.0.2.0/28"], "user_agents": ["ci-runner"]})
    result = analyze(
        Trail(events=tuple(events), files=1, duplicates=0),
        ["AKIALEAK"],
        "2026-03-06T06:00:00Z",
        trust,
        IamSnapshot(),
        "2026-03-10T12:00:00Z",
    )
    assert len(result.attribution.owner_likely) == 2
    assert result.data_access.objects == {"vault": ("dump.csv",)}
    assert [p.resource for p in result.persistence] == ["backdoor"]
    assert any("backdoor" in entry.action for entry in result.containment.checklist)
