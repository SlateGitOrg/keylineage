import pytest

from keylineage.containment import assess, credential_status, persistence_status
from keylineage.impact import PersistenceItem
from keylineage.lineage import Credential, derive
from keylineage.snapshot import IamSnapshot
from tests.helpers import assume, ev, user_ident

NOW = "2026-03-10T12:00:00Z"


def item(name, resource_type, resource, **detail):
    return PersistenceItem(
        name, "e1", "2026-03-06T09:00:00Z", "AKIA1", resource_type, resource, detail
    )


def session(expires):
    return Credential(
        "ASIA1", "sts-session", "role session x", "arn", "AKIA0", "2026-03-06T09:00:00Z",
        "AssumeRole", "e", 1, expires_at=expires,
    )  # fmt: skip


def test_sts_session_expiry_is_compared_with_the_injected_now():
    snap = IamSnapshot()
    assert credential_status(session("2026-03-10T11:59:59Z"), snap, NOW).status == "expired"
    assert credential_status(session("2026-03-10T12:00:00Z"), snap, NOW).status == "expired"
    assert credential_status(session("2026-03-10T12:00:01Z"), snap, NOW).status == "valid"
    assert credential_status(session(None), snap, NOW).status == "unknown"


def test_console_sessions_end_after_the_console_default():
    cred = Credential(
        "console:a@t", "console-session", "console session u", "arn", "AKIA0",
        "2026-03-10T00:00:00Z", "ConsoleLogin", "e", 1,
    )  # fmt: skip
    assert credential_status(cred, IamSnapshot(), "2026-03-10T11:59:59Z").status == "valid"
    assert credential_status(cred, IamSnapshot(), "2026-03-10T12:00:00Z").status == "expired"


def test_access_key_status_follows_the_snapshot():
    snap = IamSnapshot.from_dict(
        {"users": {"u": {"access_keys": {"AKIA1": "Active", "AKIA2": "Inactive"}}}}
    )
    assert (
        persistence_status(item("CreateAccessKey", "access-key", "AKIA1", user="u"), snap).status
        == "present"
    )
    inactive = persistence_status(item("CreateAccessKey", "access-key", "AKIA2", user="u"), snap)
    assert (inactive.status, inactive.detail) == ("removed", "key is Inactive")
    assert (
        persistence_status(item("CreateAccessKey", "access-key", "AKIA3", user="u"), snap).status
        == "removed"
    )


def test_each_persistence_kind_is_checked_against_the_snapshot():
    snap = IamSnapshot.from_dict(
        {
            "users": {
                "u": {
                    "login_profile": True,
                    "inline_policies": ["p"],
                    "attached_policies": ["arn:a"],
                }
            },
            "roles": {"r": {"assume_role_policy": {"x": 1}, "attached_policies": []}},
            "buckets": {"b": {"policy": {"y": 2}}},
            "functions": ["fn"],
        }
    )
    checks = [
        (item("CreateLoginProfile", "user", "u"), "present"),
        (item("CreateLoginProfile", "user", "gone"), "removed"),
        (item("CreateUser", "user", "u"), "present"),
        (item("CreateUser", "user", "gone"), "removed"),
        (item("AttachUserPolicy", "user", "u", policy_arn="arn:a"), "present"),
        (item("AttachRolePolicy", "role", "r", policy_arn="arn:a"), "removed"),
        (item("PutUserPolicy", "user", "u", policy_name="p"), "present"),
        (item("PutUserPolicy", "user", "u", policy_name="q"), "removed"),
        (item("UpdateAssumeRolePolicy", "role", "r", document='{"x":1}'), "present"),
        (item("UpdateAssumeRolePolicy", "role", "r", document='{"x":9}'), "removed"),
        (item("PutBucketPolicy", "bucket", "b", document='{"y":2}'), "present"),
        (item("PutBucketPolicy", "bucket", "b", document="{}"), "removed"),
        (item("CreateFunction20150331", "function", "fn"), "present"),
        (item("CreateFunction20150331", "function", "other"), "removed"),
    ]
    for it, expected in checks:
        assert persistence_status(it, snap).status == expected, it


def test_checklist_puts_live_items_first_most_dangerous_first():
    seed = user_ident("ci", "AKIASEED")
    create = ev(
        "2026-03-06T09:00:00Z", "CreateAccessKey", seed, params={"userName": "u"},
        resp={"accessKey": {"accessKeyId": "AKIANEW"}},
    )  # fmt: skip
    sess = assume("2026-03-06T09:01:00Z", seed, "ops", "ASIA1", "2026-03-06T10:00:00Z")
    lin = derive([create, sess], ["AKIASEED"], "2026-03-06T06:00:00Z")
    snap = IamSnapshot.from_dict(
        {
            "users": {
                "ci": {"access_keys": {"AKIASEED": "Active"}},
                "u": {"access_keys": {"AKIANEW": "Active"}},
            }
        }
    )
    items = [item("CreateAccessKey", "access-key", "AKIANEW", user="u")]
    result = assess(lin, items, snap, NOW)
    assert [e.rank for e in result.checklist] == [1, 2, 3]
    assert [e.open for e in result.checklist] == [True, True, False]
    assert "AKIASEED" in result.checklist[0].action
    assert "AKIANEW" in result.checklist[1].action
    assert result.still_working() == ["AKIASEED", "AKIANEW"]


@pytest.mark.parametrize("section", ["users", "roles", "groups", "buckets"])
def test_snapshot_entries_must_be_objects(section):
    with pytest.raises(ValueError, match=section):
        IamSnapshot.from_dict({section: {"x": "not-an-object"}})
