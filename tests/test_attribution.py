import pytest

from keylineage.attribution import (
    ATTACKER,
    OWNER_LIKELY,
    TrustedSources,
    attribute,
    load_trusted_sources,
    parse_trusted_sources,
)
from tests.helpers import ev, user_ident

U = user_ident("ci", "AKIA1")
CI = parse_trusted_sources({"cidrs": ["192.0.2.0/28"], "user_agents": ["ci-runner"]})


def event(ip, agent):
    return ev("2026-03-06T09:00:00Z", "ListUsers", U, ip=ip, agent=agent)


def test_owner_likely_needs_trusted_ip_and_agent():
    assert CI.is_trusted(event("192.0.2.5", "go-sdk ci-runner/4"))
    assert not CI.is_trusted(event("198.51.100.9", "go-sdk ci-runner/4"))
    assert not CI.is_trusted(event("192.0.2.5", "python-requests/2.31"))
    assert not CI.is_trusted(event("192.0.2.16", "go-sdk ci-runner/4"))  # just outside the /28


def test_one_list_alone_is_enough_when_the_other_is_empty():
    only_cidr = parse_trusted_sources({"cidrs": ["192.0.2.0/28"]})
    only_agent = parse_trusted_sources({"user_agents": ["ci-runner"]})
    assert only_cidr.is_trusted(event("192.0.2.5", "anything"))
    assert only_agent.is_trusted(event("203.0.113.1", "x ci-runner"))


def test_empty_trust_list_trusts_nothing():
    assert not TrustedSources().is_trusted(event("192.0.2.5", "ci-runner"))


def test_non_ip_source_is_untrusted():
    assert not CI.is_trusted(event("lambda.amazonaws.com", "ci-runner"))


def test_ipv6_ranges_work_without_matching_ipv4():
    v6 = parse_trusted_sources({"cidrs": ["2001:db8::/32"]})
    assert v6.is_trusted(event("2001:db8::7", "x"))
    assert not v6.is_trusted(event("192.0.2.5", "x"))


def test_attribute_splits_and_reports_verdicts():
    mine = event("192.0.2.5", "go ci-runner")
    theirs = event("198.51.100.9", "curl")
    result = attribute([mine, theirs], CI)
    assert result.owner_likely == (mine,)
    assert result.attacker == (theirs,)
    assert result.verdicts() == {mine["eventID"]: OWNER_LIKELY, theirs["eventID"]: ATTACKER}


@pytest.mark.parametrize(
    "document",
    [["not", "a", "mapping"], {"cidrs": "192.0.2.0/28"}, {"cidr": []}, {"cidrs": ["nope"]},
     {"user_agents": [""]}],
)  # fmt: skip
def test_bad_trusted_sources_documents_are_rejected(document):
    with pytest.raises(ValueError):
        parse_trusted_sources(document)


def test_yaml_file_loads(tmp_path):
    path = tmp_path / "t.yaml"
    path.write_text("cidrs:\n  - 10.0.0.0/8\nuser_agents:\n  - runner\n")
    trusted = load_trusted_sources(path)
    assert trusted.user_agents == ("runner",)
    assert trusted.is_trusted(event("10.1.2.3", "my runner"))


def test_owner_likely_derived_credential_is_in_scope_but_split_from_the_attacker():
    from keylineage.lineage import derive
    from tests.helpers import assume, role_ident

    seed = user_ident("ci", "AKIASEED")
    events = [
        assume("2026-03-06T09:00:00Z", seed, "deploy", "ASIACI", "2026-03-06T10:00:00Z",
               ip="192.0.2.5", agent="go ci-runner/4"),
        ev("2026-03-06T09:05:00Z", "ListUsers", role_ident("deploy", "ASIACI"),
           ip="192.0.2.5", agent="go ci-runner/4"),
        ev("2026-03-06T09:06:00Z", "ListRoles", role_ident("deploy", "ASIACI"),
           ip="198.51.100.9", agent="curl/8"),
    ]  # fmt: skip
    lineage = derive(events, ["AKIASEED"], "2026-03-06T06:00:00Z")
    assert {c.id for c in lineage.derived()} == {"ASIACI"}
    result = attribute(lineage.scoped_events, CI)
    assert [e["eventName"] for e in result.owner_likely] == ["AssumeRole", "ListUsers"]
    assert [e["eventName"] for e in result.attacker] == ["ListRoles"]
