from datetime import datetime

from core import timeutil


def test_chrome_time_converts_to_utc_iso():
    assert timeutil.chrome_to_iso(13412628600000000) == "2026-01-11T18:10:00Z"


def test_chrome_epoch_formula_matches_specification():
    unix_seconds = 1796236200
    chrome_value = (unix_seconds + 11644473600) * 1000000
    assert timeutil.chrome_to_iso(chrome_value) == timeutil.unix_seconds_to_iso(unix_seconds)


def test_zero_and_invalid_values_give_empty_string():
    assert timeutil.chrome_to_iso(0) == ""
    assert timeutil.chrome_to_iso("abc") == ""
    assert timeutil.unix_seconds_to_iso(None) == ""
    assert timeutil.unix_ms_to_iso("x") == ""
    assert timeutil.unix_us_to_iso(None) == ""
    assert timeutil.datetime_to_iso(None) == ""


def test_unix_seconds_and_milliseconds():
    assert timeutil.unix_seconds_to_iso(1796236200) == "2026-12-02T18:30:00Z"
    assert timeutil.unix_ms_to_iso(1796236200000) == "2026-12-02T18:30:00Z"


def test_guess_detects_each_unit():
    expected = "2026-12-02T18:30:00Z"
    assert timeutil.guess_to_iso(1796236200) == expected
    assert timeutil.guess_to_iso(1796236200000) == expected
    assert timeutil.guess_to_iso(1796236200000000) == expected
    assert timeutil.guess_to_iso((1796236200 + 11644473600) * 1000000) == expected
    assert timeutil.guess_to_iso(str(1796236200)) == expected
    assert timeutil.guess_to_iso("2026-12-02T18:30:00.123Z") == expected
    assert timeutil.guess_to_iso("2026-12-02T20:30:00+02:00") == expected
    assert timeutil.guess_to_iso(datetime(2026, 12, 2, 18, 30)) == expected


def test_guess_rejects_non_times():
    assert timeutil.guess_to_iso(True) == ""
    assert timeutil.guess_to_iso(42) == ""
    assert timeutil.guess_to_iso("hello") == ""
    assert timeutil.guess_to_iso("2026-13-45") == ""
    assert timeutil.guess_to_iso([1]) == ""


def test_now_helpers_have_fixed_format():
    assert timeutil.now_utc_iso().endswith("Z")
    assert len(timeutil.now_utc_stamp()) == 16
