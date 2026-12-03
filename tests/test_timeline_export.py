import json

from core.case import ANALYSIS_FILE, read_json
from core.custody import read_entries
from core.report import generate_report
from core.timeline_export import (
    COLUMNS,
    CSV_FILE,
    JSONL_FILE,
    TIMESKETCH_FIELDS,
    run_timeline_export,
)

EXAMINER = "Examiner One"


def test_jsonl_lines_carry_timesketch_fields(analysed_case):
    case_dir, _ = analysed_case
    run_timeline_export(case_dir, EXAMINER)
    lines = (case_dir / JSONL_FILE).read_text(encoding="utf-8").splitlines()
    assert lines
    for line in lines:
        obj = json.loads(line)
        assert set(obj) == set(COLUMNS)
        for field in TIMESKETCH_FIELDS:
            assert obj[field] != "" or field == "message"
        assert obj["datetime"].endswith("Z")


def test_re_export_is_byte_identical(analysed_case):
    case_dir, _ = analysed_case
    run_timeline_export(case_dir, EXAMINER)
    first = (case_dir / JSONL_FILE).read_bytes()
    first_csv = (case_dir / CSV_FILE).read_bytes()
    run_timeline_export(case_dir, EXAMINER)
    assert (case_dir / JSONL_FILE).read_bytes() == first
    assert (case_dir / CSV_FILE).read_bytes() == first_csv


def test_rows_are_ordered_by_datetime_then_hash(analysed_case):
    case_dir, _ = analysed_case
    run_timeline_export(case_dir, EXAMINER)
    rows = [json.loads(line) for line in (case_dir / JSONL_FILE).read_text(encoding="utf-8").splitlines()]
    keys = [(r["datetime"], r["record_sha256"]) for r in rows]
    assert keys == sorted(keys)


def test_export_is_hashed_into_custody_and_leaves_evidence_hash(analysed_case):
    case_dir, _ = analysed_case
    before = read_json(case_dir / ANALYSIS_FILE)["evidence_set_sha256"]
    document = run_timeline_export(case_dir, EXAMINER)
    entries = read_entries(case_dir)
    exported = [e for e in entries if e["action"] == "TIMELINE_EXPORTED"]
    assert exported and exported[-1]["details"]["jsonl_sha256"] == document["jsonl_sha256"]
    assert document["excluded_from_evidence_set_hash"] is True
    assert read_json(case_dir / ANALYSIS_FILE)["evidence_set_sha256"] == before


def test_csv_header_matches_columns(analysed_case):
    case_dir, _ = analysed_case
    run_timeline_export(case_dir, EXAMINER)
    header = (case_dir / CSV_FILE).read_text(encoding="utf-8").splitlines()[0]
    assert header == ",".join(COLUMNS)


def test_report_describes_interoperability_honestly(analysed_case):
    case_dir, _ = analysed_case
    run_timeline_export(case_dir, EXAMINER)
    output = generate_report(case_dir, EXAMINER)
    html = (output["folder"] / "report.html").read_text(encoding="utf-8")
    assert "Timesketch" in html
    assert "downstream consumer only" in html
    assert "CASE/UCO" in html and "future work" in html


def test_export_requires_analysis_first(acquired_case):
    import pytest
    from core.case import CaseError
    with pytest.raises(CaseError):
        run_timeline_export(acquired_case, EXAMINER)
