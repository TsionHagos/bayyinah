import csv
import json
import re

import pytest

from core.analyze import run_analysis
from core.evidence import RECORD_STATES, make_record, status_for
from core.explain import explain_record
from core.processing_log import LOG_FILE
from core.report import generate_report
from tests.conftest import EXAMINER

PARSER_FORMAT = re.compile(r"^[a-z_]+@\d+\.\d+( > [a-z_]+/v\d+)?$")


@pytest.fixture
def reported(analysed_case):
    case_dir, analysis = analysed_case
    return case_dir, analysis, generate_report(case_dir, EXAMINER)


def test_every_record_traces_to_an_exact_location(analysed_case):
    _, result = analysed_case
    for record in result["records"]:
        assert record["source_file"] and record["source_location"], record["record_key"]
        assert PARSER_FORMAT.match(record["parser"]), record["parser"]
        assert record["record_state"] in RECORD_STATES
        assert record["status"] == status_for(record["record_state"])


def test_make_record_rejects_unknown_state():
    with pytest.raises(ValueError, match="state"):
        make_record(source_app="a", artifact_type="t", record_key="k", origin_or_url="", content_or_value="",
                    event_time_utc="", source_file="f", source_file_sha256="", source_location="l", parser="p@1.0",
                    record_state="gone")


def find(result, **wanted):
    return next(r for r in result["records"] if all(r[k] == v for k, v in wanted.items()))


def test_explain_sqlite_row_gives_a_runnable_check(analysed_case):
    _, result = analysed_case
    visit = find(result, source_app="Safari", artifact_type="history_visit", record_key="visit:3")
    info = explain_record(visit)
    assert info["source_location"] == "table=history_visits rowid=3; joined history_items rowid=2"
    assert info["state"] == "live" and "current" in info["state_meaning"]
    assert info["verify_steps"][0].startswith("shasum -a 256 'acquired/Library/Safari/History.db'")
    assert visit["source_file_sha256"] in info["verify_steps"][0]
    assert 'SELECT rowid, * FROM history_visits WHERE rowid = 3;' in info["verify_steps"][1]


def test_explain_chained_parser_cookie_and_plist(analysed_case):
    _, result = analysed_case
    turn = find(result, source_app="Safari", artifact_type="ai_turn")
    info = explain_record(turn)
    assert len(info["parser_steps"]) == 2 and "claude_chat_messages/v1" in info["parser_steps"][1]
    assert any("follow chat_messages[" in step for step in info["verify_steps"])
    cookie = explain_record(find(result, source_app="Safari", artifact_type="cookie"))
    assert cookie["flags"][0]["flag"] == "value_not_extracted_by_design"
    assert any(step.startswith("xxd -s ") for step in cookie["verify_steps"])
    plist = explain_record(find(result, source_app="Safari", artifact_type="top_site"))
    assert any("plutil -p" in step and "TopSites[0]" in step for step in plist["verify_steps"])
    tombstone = explain_record(find(result, artifact_type="history_tombstone"))
    assert tombstone["state"] == "deleted" and "tombstone" in tombstone["state_meaning"]
    unknown = explain_record({**turn, "flags": "made_up_flag"})
    assert unknown["flags"][0]["meaning"].startswith("See the README")


def test_leveldb_audit_separates_live_superseded_and_deleted(analysed_case):
    _, result = analysed_case
    audit = result["leveldb_audit"]
    assert {row["state"] for row in audit} == {"live", "superseded", "deleted"}
    markers = [row for row in audit if row["entry_kind"] == "deletion_marker"]
    assert markers and all(row["state"] == "deleted" for row in markers)
    claude = {(c["store"], c["state"]): c["count"] for c in result["audit_counts"] if c["source_app"] == "Claude"}
    assert claude[("indexeddb", "deleted")] == 2 and claude[("local_storage", "superseded")] == 1
    assert all(row["value_sha256"] or row["value_size"] == 0 for row in audit)


def test_processing_log_records_every_parse_step_and_is_append_only(analysed_case):
    case_dir, result = analysed_case
    first = (case_dir / LOG_FILE).read_text()
    assert first.count("=== Analysis run") == 1
    assert first.count("[") >= len(result["items_analysed"])
    assert "kind=safari_history parser=core.analyze_safari.parse_safari_history" in first
    assert f"evidence_set_sha256 {result['evidence_set_sha256']}" in first
    assert "7 record(s) (live 6, superseded 0, deleted 1)" in first
    run_analysis(case_dir, EXAMINER)
    second = (case_dir / LOG_FILE).read_text()
    assert second.startswith(first) and second.count("=== Analysis run") == 2


def test_report_writes_audit_log_and_conversation_exports(reported):
    case_dir, analysis, result = reported
    folder = result["folder"]
    with open(folder / "leveldb_audit.csv", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == len(analysis["leveldb_audit"]) and rows[0]["state"]
    assert (folder / "processing_log.txt").read_text() == (case_dir / LOG_FILE).read_text()
    assert "processing_log.txt" in result["outputs"] and "leveldb_audit.csv" in result["outputs"]
    document = json.loads((folder / "conversations" / "Safari-Claude-c10.json").read_text())
    assert (document["thread_id"], document["title"], document["updated_utc"]) == ("c10", "IDB chat 中文",
                                                                                  "2026-12-02T10:02:00Z")
    assert [m["role"] for m in document["messages"]] == ["Human", "Assistant"]
    assert document["messages"][1]["text"] == "Done — 中文 summary"
    assert document["messages"][0]["provenance"]["source_location"].endswith("value path=chat_messages[0]")
    transcript = (folder / "conversations" / "Safari-Claude-c10.txt").read_text()
    assert "[1] 2026-12-02T10:00:00Z  Human" in transcript and "[attachment] notes.csv" in transcript


def test_report_html_shows_provenance_and_audit(reported):
    _, _, result = reported
    html = (result["folder"] / "report.html").read_text()
    assert "LevelDB record audit" in html and "Superseded and deleted LevelDB entries" in html
    assert "table=history_visits rowid=3; joined history_items rowid=2" in html
    assert "parser analyze_safari@1.0" in html and "Safari — " in html
