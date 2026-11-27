import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from keylineage.lineage import credential_id, derive
from tests.helpers import assume, ev, role_ident, user_ident

LEAK = "2026-03-06T06:00:00Z"
SEED = "AKIASEED"
ME = user_ident("ci", SEED)


def ids(lineage):
    return {c.id for c in lineage.derived()}


def test_assume_role_after_leak_taints_the_session():
    events = [
        assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z"),
        ev("2026-03-06T09:05:00Z", "ListUsers", role_ident("ops", "ASIA1")),
    ]
    lin = derive(events, [SEED], LEAK)
    assert ids(lin) == {"ASIA1"}
    cred = lin.credentials["ASIA1"]
    assert (cred.parent, cred.depth, cred.expires_at) == (SEED, 1, "2026-03-06T10:00:00Z")
    assert [e["eventName"] for e in lin.scoped_events] == ["AssumeRole", "ListUsers"]


def test_session_created_before_the_leak_is_never_tainted():
    early = assume("2026-03-05T09:00:00Z", ME, "ops", "ASIAOLD", "2026-03-05T10:00:00Z")
    use = ev("2026-03-06T09:30:00Z", "ListUsers", role_ident("ops", "ASIAOLD"))
    lin = derive([early, use], [SEED], LEAK)
    assert ids(lin) == set()
    assert lin.scoped_events == ()


def test_session_for_the_same_role_made_by_another_credential_is_not_tainted():
    other = user_ident("oncall", "AKIAOTHER")
    mine = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIAMINE", "2026-03-06T10:00:00Z")
    theirs = assume("2026-03-06T09:01:00Z", other, "ops", "ASIATHEIRS", "2026-03-06T10:01:00Z")
    use = ev("2026-03-06T09:05:00Z", "ListUsers", role_ident("ops", "ASIATHEIRS"))
    lin = derive([mine, theirs, use], [SEED], LEAK)
    assert ids(lin) == {"ASIAMINE"}
    assert all(e["userIdentity"].get("accessKeyId") != "ASIATHEIRS" for e in lin.scoped_events)


def test_a_later_leak_time_leaves_earlier_derivations_out():
    first = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z")
    chained = assume(
        "2026-03-06T09:10:00Z", role_ident("ops", "ASIA1"), "data", "ASIA2", "2026-03-06T10:10:00Z"
    )
    assert ids(derive([first, chained], [SEED], "2026-03-06T09:05:00Z")) == set()


def test_role_chaining_increases_depth():
    first = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z")
    second = assume(
        "2026-03-06T09:10:00Z", role_ident("ops", "ASIA1"), "data", "ASIA2", "2026-03-06T10:10:00Z"
    )
    lin = derive([second, first], [SEED], LEAK)
    assert lin.credentials["ASIA2"].parent == "ASIA1"
    assert lin.max_depth() == 2


def test_failed_grant_mints_nothing():
    denied = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z")
    denied["errorCode"] = "AccessDenied"
    denied["responseElements"] = None
    assert ids(derive([denied], [SEED], LEAK)) == set()


def test_create_access_key_taints_the_new_key_and_its_session_token():
    create = ev(
        "2026-03-06T09:00:00Z",
        "CreateAccessKey",
        ME,
        params={"userName": "backup"},
        resp={"accessKey": {"accessKeyId": "AKIANEW"}},
    )
    token = ev(
        "2026-03-07T09:00:00Z",
        "GetSessionToken",
        user_ident("backup", "AKIANEW"),
        resp={"credentials": {"accessKeyId": "ASIATOK", "expiration": "2026-03-07T21:00:00Z"}},
    )
    lin = derive([create, token], [SEED], LEAK)
    assert ids(lin) == {"AKIANEW", "ASIATOK"}
    assert lin.credentials["AKIANEW"].user == "backup"
    assert lin.credentials["ASIATOK"].depth == 2


def test_login_profile_then_console_login_links_console_actions():
    grant = ev("2026-03-06T09:00:00Z", "CreateLoginProfile", ME, params={"userName": "dormant"})
    login = ev(
        "2026-03-07T10:00:00Z",
        "ConsoleLogin",
        user_ident("dormant"),
        resp={"ConsoleLogin": "Success"},
    )
    action = ev(
        "2026-03-07T10:05:00Z", "ListUsers", user_ident("dormant", created="2026-03-07T10:00:00Z")
    )
    stranger = ev(
        "2026-03-07T10:06:00Z", "ListUsers", user_ident("dormant", created="2026-03-05T10:00:00Z")
    )
    lin = derive([grant, login, action, stranger], [SEED], LEAK)
    (cred,) = lin.derived()
    assert cred.kind == "console-session"
    assert cred.granted_by == grant["eventID"]
    scoped = {e["eventID"] for e in lin.scoped_events}
    assert {login["eventID"], action["eventID"], grant["eventID"]} <= scoped
    assert stranger["eventID"] not in scoped


def test_failed_console_login_and_other_users_are_not_tainted():
    grant = ev("2026-03-06T09:00:00Z", "UpdateLoginProfile", ME, params={"userName": "dormant"})
    failed = ev(
        "2026-03-07T10:00:00Z",
        "ConsoleLogin",
        user_ident("dormant"),
        resp={"ConsoleLogin": "Failure"},
    )
    other = ev(
        "2026-03-07T10:01:00Z",
        "ConsoleLogin",
        user_ident("someone"),
        resp={"ConsoleLogin": "Success"},
    )
    assert ids(derive([grant, failed, other], [SEED], LEAK)) == set()


def test_deleting_the_login_profile_stops_later_logins_from_being_tainted():
    grant = ev("2026-03-06T09:00:00Z", "CreateLoginProfile", ME, params={"userName": "dormant"})
    delete = ev(
        "2026-03-06T12:00:00Z",
        "DeleteLoginProfile",
        user_ident("admin", "AKIAADM"),
        params={"userName": "dormant"},
    )
    login = ev(
        "2026-03-07T10:00:00Z",
        "ConsoleLogin",
        user_ident("dormant"),
        resp={"ConsoleLogin": "Success"},
    )
    assert ids(derive([grant, delete, login], [SEED], LEAK)) == set()


def test_login_profile_made_by_an_untainted_credential_taints_nothing():
    grant = ev(
        "2026-03-06T09:00:00Z",
        "CreateLoginProfile",
        user_ident("admin", "AKIAADM"),
        params={"userName": "dormant"},
    )
    login = ev(
        "2026-03-07T10:00:00Z",
        "ConsoleLogin",
        user_ident("dormant"),
        resp={"ConsoleLogin": "Success"},
    )
    assert ids(derive([grant, login], [SEED], LEAK)) == set()


def test_events_before_the_leak_are_out_of_scope_even_for_the_seed():
    old = ev("2026-03-05T09:00:00Z", "ListUsers", ME)
    new = ev("2026-03-06T09:00:00Z", "ListUsers", ME)
    scoped = derive([old, new], [SEED], LEAK).scoped_events
    assert [e["eventID"] for e in scoped] == [new["eventID"]]


def test_same_second_ordering_does_not_lose_the_child_events():
    # The child's first use sorts ahead of the grant that created it (same second, lower eventID).
    child_use = ev("2026-03-06T09:00:00Z", "ListUsers", role_ident("ops", "ASIA1"), eid="a-first")
    grant = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z", eid="z-last")
    lin = derive([child_use, grant], [SEED], LEAK)
    assert {e["eventID"] for e in lin.scoped_events} == {"a-first", "z-last"}


def test_credential_id_ignores_unidentifiable_events():
    assert credential_id({"userIdentity": {"type": "AWSService"}, "eventName": "X"}) is None


def test_tree_rendering_is_ascii_and_ordered():
    a = assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z")
    b = assume("2026-03-06T08:00:00Z", ME, "data", "ASIA0", "2026-03-06T09:00:00Z")
    text = derive([a, b], [SEED], "2026-03-06T07:00:00Z").render_tree()
    lines = text.splitlines()
    assert lines[0].startswith(f"{SEED}  leaked key (ci)")
    assert lines[1].startswith("|-- ASIA0")
    assert lines[2].startswith("`-- ASIA1")
    assert text.isascii()


def test_seed_is_required():
    with pytest.raises(ValueError):
        derive([], [], LEAK)


def _scenario():
    keys = ["ASIA1", "ASIA2", "ASIA3"]
    return [
        assume("2026-03-06T09:00:00Z", ME, "ops", keys[0], "2026-03-06T10:00:00Z"),
        assume(
            "2026-03-06T09:10:00Z",
            role_ident("ops", keys[0]),
            "data",
            keys[1],
            "2026-03-06T10:10:00Z",
        ),
        assume("2026-03-06T08:00:00Z", ME, "old", keys[2], "2026-03-06T09:00:00Z"),
        ev("2026-03-06T09:15:00Z", "ListUsers", role_ident("data", keys[1])),
        ev("2026-03-06T09:16:00Z", "ListUsers", role_ident("old", keys[2])),
        ev("2026-03-05T09:15:00Z", "ListUsers", ME),
    ]


@settings(max_examples=60, deadline=None)
@given(st.randoms(use_true_random=False))
def test_derivation_ignores_input_order_and_edges_never_point_backwards(rnd):
    events = _scenario()
    baseline = derive(events, [SEED], LEAK)
    shuffled = list(events)
    rnd.shuffle(shuffled)
    again = derive(shuffled, [SEED], LEAK)
    assert again.render_tree() == baseline.render_tree()
    assert [e["eventID"] for e in again.scoped_events] == [
        e["eventID"] for e in baseline.scoped_events
    ]
    for edge in again.edges:
        parent = again.credentials[edge.parent]
        assert edge.time >= parent.created_at >= LEAK
        assert again.credentials[edge.child].created_at == edge.time


def test_shuffled_planted_trail_gives_the_same_tree(trail, incident):
    events = list(trail.events)
    random.Random(7).shuffle(events)
    shuffled = derive(events, [incident.seed_key], incident.leak_time).render_tree()
    assert shuffled == derive(trail.events, [incident.seed_key], incident.leak_time).render_tree()


def test_every_login_after_a_tainted_login_profile_grant_is_tainted():
    # Known limitation (README, Design decisions): the grant is not consumed by the first login.
    ops = role_ident("ops", "ASIA1")
    events = [
        assume("2026-03-06T09:00:00Z", ME, "ops", "ASIA1", "2026-03-06T10:00:00Z"),
        ev("2026-03-06T09:10:00Z", "CreateLoginProfile", ops, params={"userName": "dormant"}),
        _login("2026-03-07T10:00:00Z", "dormant", "2026-03-07T10:00:00Z"),
        _login("2026-03-08T10:00:00Z", "dormant", "2026-03-08T10:00:00Z"),
    ]
    consoles = [c for c in derive(events, [SEED], LEAK).derived() if c.kind == "console-session"]
    assert len(consoles) == 2


def _login(when, name, created):
    ident = user_ident(name, created=created)
    return ev(when, "ConsoleLogin", ident, resp={"ConsoleLogin": "Success"})
