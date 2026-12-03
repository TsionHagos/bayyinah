import json
import shutil

from core.acquire import acquire
from core.analyze import run_analysis
from core.case import create_case
from core.custody import read_entries
from core.evidence import COLUMNS, evidence_set_hash, find_event_time, to_jsonable, value_to_text
from core.identify import save_inventory, scan
from tests.conftest import EXAMINER, all_item_ids
from tests.fixtures import DELETED_TITLE, KEPT_TITLE, SECRET_COOKIE, SECRET_PASSWORD


def by_type(result, app, artifact_type):
    return [r for r in result["records"] if r["source_app"] == app and r["artifact_type"] == artifact_type]


def test_every_artifact_type_is_extracted(analysed_case):
    _, result = analysed_case
    types = {(r["source_app"], r["artifact_type"]) for r in result["records"]}
    expected = {"history_visit", "history_url", "download", "search_term", "cookie", "saved_login", "autofill",
                "bookmark", "preference", "preference_account", "preference_extension", "local_storage"}
    assert expected <= {t for app, t in types if app == "Chrome"}
    assert ("Claude", "local_storage") in types
    assert all(set(r) == set(COLUMNS) for r in result["records"])


def test_timestamps_are_converted_per_field(analysed_case):
    _, result = analysed_case
    visit = next(r for r in by_type(result, "Chrome", "history_visit") if "claude.ai" in r["origin_or_url"])
    assert visit["event_time_utc"] == "2026-12-01T10:00:00Z"
    autofill = by_type(result, "Chrome", "autofill")[0]
    assert autofill["event_time_utc"] == "2026-10-01T09:00:00Z"
    download = by_type(result, "Chrome", "download")[0]
    assert download["origin_or_url"] == "https://example.org/report.pdf"
    assert "end_time_utc=2026-11-30T08:06:00Z" in download["content_or_value"]


def test_passwords_and_cookie_values_are_never_extracted(analysed_case):
    case_dir, result = analysed_case
    text = json.dumps(result)
    assert SECRET_PASSWORD.decode() not in text and SECRET_COOKIE.decode() not in text
    login = by_type(result, "Chrome", "saved_login")[0]
    assert "subject@example.com" in login["content_or_value"]
    assert "password_not_extracted_by_design" in login["flags"]
    assert "value_not_decrypted_by_design" in by_type(result, "Chrome", "cookie")[0]["flags"]


def test_deleted_conversation_is_labelled_possibly_deleted(analysed_case):
    _, result = analysed_case
    claude = by_type(result, "Claude", "local_storage")
    deleted = [r for r in claude if DELETED_TITLE in r["content_or_value"]]
    kept = [r for r in claude if KEPT_TITLE in r["content_or_value"]]
    assert deleted and all(r["status"] == "possibly_deleted" and "key_deleted" in r["flags"] for r in deleted)
    assert kept and kept[0]["status"] == "live"
    assert deleted[0]["event_time_utc"] == "2026-12-01T10:05:00Z"


def test_superseded_value_is_possibly_deleted_and_commit_time_used(analysed_case):
    _, result = analysed_case
    theme = {r["content_or_value"]: r for r in by_type(result, "Chrome", "local_storage")}
    assert theme["theme=light"]["status"] == "possibly_deleted"
    assert "superseded_version" in theme["theme=light"]["flags"]
    assert theme["theme=dark"]["status"] == "live"
    assert theme["theme=dark"]["event_time_utc"] == "2026-11-30T08:01:00Z"
    assert "time_from_storage_commit" in theme["theme=dark"]["flags"]


def test_rerun_produces_identical_evidence_set_hash(analysed_case):
    case_dir, first = analysed_case
    second = run_analysis(case_dir, EXAMINER)
    assert second["records"] == first["records"]
    assert second["evidence_set_sha256"] == first["evidence_set_sha256"]
    assert second["pivot_links"] == first["pivot_links"]
    assert second["correlations"] == first["correlations"]
    assert second["leveldb_audit"] == first["leveldb_audit"]
    expected = evidence_set_hash(first["records"], first["correlations"], first["pivot_links"], first["leveldb_audit"])
    assert expected == first["evidence_set_sha256"]
    assert evidence_set_hash(first["records"]) != first["evidence_set_sha256"]


def test_same_evidence_on_another_machine_gives_same_hash(analysed_case, subject_home, tmp_path):
    _, first = analysed_case
    moved = tmp_path / "elsewhere" / "different_name"
    shutil.copytree(subject_home, moved)
    other = create_case(tmp_path / "other_cases", "CASE-999", "Different Examiner", "Other label")
    save_inventory(other, scan(moved), "Different Examiner")
    acquire(other, all_item_ids(other), "Different Examiner", confirmed=True)
    assert run_analysis(other, "Different Examiner")["evidence_set_sha256"] == first["evidence_set_sha256"]


def test_records_are_sorted_and_traced_to_source_hash(analysed_case):
    case_dir, result = analysed_case
    keys = [(r["source_app"], r["source_file"], r["event_time_utc"], r["record_key"]) for r in result["records"]]
    assert keys == sorted(keys)
    files = json.loads((case_dir / "logs" / "acquisition.json").read_text())["files"]
    acquired = {f["relative_path"]: f["copy_sha256"] for f in files}
    for record in result["records"]:
        assert record["source_file_sha256"] == acquired[record["source_file"]]


def test_correlation_links_browser_visit_to_ai_app_record(analysed_case):
    _, result = analysed_case
    link = result["correlations"][0]
    assert link["browser_app"] == "Chrome" and link["ai_app"] == "Claude"
    assert link["gap_seconds"] == 300 and link["same_service"] is True


def test_corrupt_sources_are_reported_not_fatal(analysed_case):
    _, result = analysed_case
    notes = " ".join(result["problems"])
    assert "Profile 1/History: could not be read as SQLite" in notes
    assert "Profile 1/Bookmarks: is not valid JSON" in notes
    assert result["integrity"] == {"before": True, "after": True}


def test_tampered_copy_is_excluded_from_analysis(acquired_case):
    state = json.loads((acquired_case / "logs" / "acquisition.json").read_text())
    target = next(f for f in state["files"] if f["relative_path"].endswith("Default/Preferences"))
    copy = acquired_case / target["acquired_path"]
    copy.chmod(0o644)
    copy.write_text("{}")
    result = run_analysis(acquired_case, EXAMINER)
    assert any(e["item_id"].endswith("Default/Preferences") for e in result["items_excluded"])
    assert not any(r["artifact_type"] == "preference" and "Default" in r["source_file"] for r in result["records"])
    assert result["integrity"]["before"] is False


def test_analysis_logs_each_artifact_type(analysed_case):
    case_dir, _ = analysed_case
    actions = [e["action"] for e in read_entries(case_dir)]
    assert actions.count("ANALYZED") >= 10 and "ANALYSIS_COMPLETE" in actions


def test_value_normalisation_is_deterministic():
    class Thing:
        pass

    text = value_to_text({"b": b"\x00\xff", "s": {3, 1}, "f": float("nan"), "o": Thing()})
    assert "0x" not in text and "binary 2 bytes" in text and '"s":[1,3]' in text
    assert to_jsonable((1, 2)) == [1, 2]
    assert find_event_time('{"updatedAt": "2026-12-01T10:00:00Z"}') == "2026-12-01T10:00:00Z"
    assert find_event_time("not json") == ""
