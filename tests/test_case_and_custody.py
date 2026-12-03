import json

import pytest

from core.acquire import acquire
from core.analyze import run_analysis
from core.case import CaseError, StageOrderError, completed_stages, create_case, list_cases, load_case, resume_case
from core.custody import append_entry, log_path, read_entries, verify_chain
from core.identify import save_inventory, scan
from core.report import generate_report

EXAMINER = "Examiner One"


def test_case_setup_creates_folders_metadata_and_log(case_dir):
    for folder in ("acquired", "reports", "logs"):
        assert (case_dir / folder).is_dir()
    case = load_case(case_dir)
    assert case["case_id"] == "CASE-001"
    assert case["examiner"] == EXAMINER
    assert case["opened_utc"].endswith("Z")
    assert read_entries(case_dir)[0]["action"] == "CASE_OPENED"
    assert completed_stages(case_dir) == {1}


@pytest.mark.parametrize("case_id, examiner, label", [
    ("", EXAMINER, "x"), ("bad id!", EXAMINER, "x"), ("../escape", EXAMINER, "x"),
    ("OK-1", "  ", "x"), ("OK-1", EXAMINER, ""),
])
def test_invalid_case_inputs_are_refused(tmp_path, case_id, examiner, label):
    with pytest.raises(CaseError):
        create_case(tmp_path, case_id, examiner, label)


def test_existing_case_is_never_overwritten(tmp_path):
    create_case(tmp_path, "C1", EXAMINER, "label")
    with pytest.raises(CaseError):
        create_case(tmp_path, "C1", "Someone Else", "other")
    assert load_case(tmp_path / "C1")["examiner"] == EXAMINER
    assert list_cases(tmp_path) == ["C1"]
    assert list_cases(tmp_path / "missing") == []


def test_resume_case_is_logged(case_dir):
    resume_case(case_dir, EXAMINER)
    assert read_entries(case_dir)[-1]["action"] == "CASE_RESUMED"
    with pytest.raises(CaseError):
        load_case(case_dir.parent / "nope")


def test_stages_cannot_run_out_of_order(case_dir, subject_home):
    with pytest.raises(StageOrderError):
        acquire(case_dir, [], EXAMINER, confirmed=True)
    with pytest.raises(StageOrderError):
        run_analysis(case_dir, EXAMINER)
    with pytest.raises(StageOrderError):
        generate_report(case_dir, EXAMINER)
    save_inventory(case_dir, scan(subject_home), EXAMINER)
    with pytest.raises(StageOrderError):
        run_analysis(case_dir, EXAMINER)
    with pytest.raises(StageOrderError):
        generate_report(case_dir, EXAMINER)


def test_identification_requires_a_case(tmp_path, subject_home):
    with pytest.raises(StageOrderError):
        save_inventory(tmp_path / "no_case", scan(subject_home), EXAMINER)


def test_custody_log_is_append_only_and_hash_chained(case_dir):
    append_entry(case_dir, "CASE-001", EXAMINER, "TEST_ACTION", {"n": 1})
    append_entry(case_dir, "CASE-001", EXAMINER, "TEST_ACTION", {"n": 2})
    entries = read_entries(case_dir)
    assert [e["sequence"] for e in entries] == [1, 2, 3]
    assert all(e["time_utc"].endswith("Z") and e["actor"] == EXAMINER for e in entries)
    assert verify_chain(case_dir)[0]


def test_custody_tampering_is_detected(case_dir):
    append_entry(case_dir, "CASE-001", EXAMINER, "TEST_ACTION", {"n": 1})
    path = log_path(case_dir)
    lines = path.read_text().splitlines()
    first = json.loads(lines[0])
    first["actor"] = "Intruder"
    lines[0] = json.dumps(first, sort_keys=True, separators=(",", ":"))
    path.write_text("\n".join(lines) + "\n")
    ok, message = verify_chain(case_dir)
    assert not ok and "entry 2" in message
