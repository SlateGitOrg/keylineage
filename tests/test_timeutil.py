import pytest

from keylineage.timeutil import format_ts, normalize_ts, parse_expiry, parse_ts


def test_parse_and_format_round_trip():
    assert format_ts(parse_ts("2026-03-06T06:00:00Z")) == "2026-03-06T06:00:00Z"


def test_utc_offset_is_normalised():
    assert normalize_ts("2026-03-06T06:00:00+00:00") == "2026-03-06T06:00:00Z"


@pytest.mark.parametrize("bad", ["2026-03-06", "2026-03-06 06:00:00", "2026-03-06T06:00:00+02:00"])
def test_non_utc_or_malformed_timestamps_are_rejected(bad):
    with pytest.raises(ValueError):
        parse_ts(bad)


def test_cloudtrail_style_expiry_is_canonicalised():
    assert parse_expiry("Mar 6, 2026, 10:12:03 PM") == "2026-03-06T22:12:03Z"
    assert parse_expiry("Mar 6, 2026, 12:05:00 AM") == "2026-03-06T00:05:00Z"
    assert parse_expiry("2026-03-06T10:12:03Z") == "2026-03-06T10:12:03Z"


def test_unparseable_expiry_is_none():
    assert parse_expiry("tomorrow") is None
    assert parse_expiry(None) is None
    assert parse_expiry("Foo 6, 2026, 10:12:03 PM") is None
