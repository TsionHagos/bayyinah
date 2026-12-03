import hashlib
import json
import stat

import pytest

from core import carve_cache
from core.analyze import run_analysis
from core.analyze_ai import StoreEntry, entries_to_records
from core.case import CaseError, create_case, load_case, read_json, write_json
from core.carve_cache import detect_type, url_from_key
from core.correlate import PIVOT_COLUMNS, extract_indicators, find_pivots
from core.custody import read_entries
from core.report import generate_report
from tests.cache_writer import JSON_TEXT, PDF_BYTES, PNG_BYTES
from tests.conftest import EXAMINER
from tests.fixtures import CHATGPT_PROMPT


def records_of(result, app, artifact_type):
    return [r for r in result["records"] if r["source_app"] == app and r["artifact_type"] == artifact_type]


def turns_of(result, app):
    return sorted((json.loads(r["content_or_value"]) | {"_status": r["status"], "_flags": r["flags"],
                                                         "_time": r["event_time_utc"]}
                   for r in records_of(result, app, "ai_turn")), key=lambda t: t["turn"])


def store_entry(value_text, app="Claude", origin="app://claude", key="k"):
    return StoreEntry(source_app=app, artifact_type="local_storage", record_key=key, origin=origin,
                      value=value_text, value_text=value_text, event_time="", state="live", flags="",
                      source_file="Local Storage/leveldb", source_file_sha256="0" * 64,
                      location="leveldb user_key=0x00 seq=1", parser="test@1")


def test_chatgpt_mapping_is_rebuilt_in_order(analysed_case):
    _, result = analysed_case
    turns = turns_of(result, "ChatGPT")
    assert [t["message_id"] for t in turns] == ["sys", "ci", "u1", "a1b", "a1", "u2", "a2"]
    assert [t["role"] for t in turns] == ["System", "Custom instructions", "User", "Assistant", "Assistant",
                                          "User", "Assistant"]
    assert turns[2]["text"] == CHATGPT_PROMPT and turns[2]["_time"] == "2026-11-30T08:10:00Z"
    assert "Be brief" in turns[1]["text"] and "I am a student" in turns[1]["text"]
    assert [t["exchange"] for t in turns] == [0, 0, 1, 1, 1, 2, 2]
    assert all(t["conversation_id"] == "chat1" and t["title"] == "Report help" for t in turns)


def test_chatgpt_models_and_alternate_branch(analysed_case):
    _, result = analysed_case
    turns = {t["message_id"]: t for t in turns_of(result, "ChatGPT")}
    assert turns["a1"]["model"] == "gpt-4o" and turns["a1"]["branch"] == "main"
    assert turns["a1b"]["model"] == "gpt-4o-mini" and turns["a1b"]["branch"] == "alternate"
    assert "alternate_branch" in turns["a1b"]["_flags"]
    conversation = json.loads(records_of(result, "ChatGPT", "ai_conversation")[0]["content_or_value"])
    assert conversation["model"] == "gpt-4o" and conversation["turn_count"] == 7


def test_claude_chat_messages_follow_index_and_keep_attachments(analysed_case):
    _, result = analysed_case
    turns = [t for t in turns_of(result, "Claude") if t["conversation_id"] == "c3"]
    assert [t["message_id"] for t in turns] == ["m1", "m2", "m3", "m4"]
    assert [t["role"] for t in turns] == ["Human", "Assistant", "Human", "Assistant"]
    assert turns[1]["text"] == "The contract looks fine." and turns[1]["model"] == "claude-sonnet-4-5"
    attachment = turns[0]["attachments"][0]
    assert attachment["file_name"] == "contract.docx" and attachment["file_type"] == "docx"
    assert attachment["text_snippet"].startswith("This agreement")


def test_deletion_is_marked_per_turn(analysed_case):
    _, result = analysed_case
    status = {t["message_id"]: (t["_status"], t["_flags"]) for t in turns_of(result, "Claude")}
    assert status["m1"] == ("live", "") and status["m2"] == ("live", "")
    assert status["m3"] == ("possibly_deleted", "superseded_version")
    assert status["m4"] == ("possibly_deleted", "superseded_version")
    versions = sorted(r["status"] for r in records_of(result, "Claude", "ai_conversation"))
    assert versions == ["live", "possibly_deleted"]


def test_unknown_ai_records_are_kept_raw_and_flagged(analysed_case):
    _, result = analysed_case
    legacy = [r for r in records_of(result, "Claude", "local_storage") if "conversation-2" in r["record_key"]]
    assert legacy and "schema_unrecognized" in legacy[0]["flags"]
    assert '"title": "Conversation still present"' in legacy[0]["content_or_value"]


def test_corrupt_ai_json_is_preserved_verbatim():
    broken = '{"mapping": {"root": '
    records = entries_to_records([store_entry(broken)])
    assert len(records) == 1
    assert records[0]["content_or_value"] == broken and records[0]["flags"] == "schema_unrecognized"


def test_non_ai_store_entries_are_not_flagged():
    records = entries_to_records([store_entry("plain", app="Chrome", origin="https://example.org")])
    assert records[0]["flags"] == ""


def test_conversation_without_id_gets_stable_content_id():
    value = json.dumps({"name": "No id", "chat_messages": [{"sender": "human", "text": "hi", "index": 0}]})
    first = entries_to_records([store_entry(value)])
    second = entries_to_records([store_entry(value)])
    assert first == second
    conversation = [r for r in first if r["artifact_type"] == "ai_conversation"][0]
    assert len(json.loads(conversation["content_or_value"])["conversation_id"]) == 16


def test_indicator_extraction_is_deterministic():
    text = "Open https://example.org/a/report.pdf, then check news.example.com and notes.docx or data.CSV."
    found = extract_indicators(text, ["contract.docx"])
    assert found.urls == ("https://example.org/a/report.pdf",)
    assert found.domains == ("example.org", "news.example.com")
    assert found.files == ("contract.docx", "data.csv", "notes.docx")
    assert extract_indicators(text, ["contract.docx"]) == found


def test_pivot_links_match_urls_downloads_and_domains(analysed_case):
    _, result = analysed_case
    pivots = result["pivot_links"]
    kinds = {(p["pivot_type"], p["indicator"], p["time_delta_seconds"]) for p in pivots}
    assert ("url_match", "https://example.org/report.pdf", -300) in kinds
    assert ("download_match", "report.pdf", -300) in kinds
    assert ("domain_proximity", "example.org", -600) in kinds
    assert all(tuple(p) == PIVOT_COLUMNS for p in pivots)
    chrome = [p for p in pivots if p["browser_app"] == "Chrome"]
    safari = [p for p in pivots if p["browser_app"] == "Safari"]
    assert len(chrome) == 3 and all(p["ai_app"] == "ChatGPT" for p in chrome)
    assert {(p["ai_app"], p["pivot_type"], p["time_delta_seconds"]) for p in safari} == {("Claude", "url_match", 300)}
    order = [(p["ai_time_utc"], p["indicator"], p["ai_record_sha256"]) for p in pivots]
    assert order == sorted(order)


def test_pivots_respect_the_window(analysed_case):
    _, result = analysed_case
    assert find_pivots(result["records"], window=60) == []
    assert len(find_pivots(result["records"], window=1800)) == len(result["pivot_links"])


def test_window_is_stored_in_case_and_validated(tmp_path):
    case_dir = create_case(tmp_path, "W1", EXAMINER, "Exhibit", window_minutes=5)
    assert load_case(case_dir)["correlation_window_seconds"] == 300
    for bad in (0, 1441, 2.5):
        with pytest.raises(CaseError, match="Correlation window"):
            create_case(tmp_path, f"W{bad}".replace(".", "_"), EXAMINER, "Exhibit", window_minutes=bad)


def test_analysis_uses_the_case_window(analysed_case):
    case_dir, _ = analysed_case
    case = read_json(case_dir / "case.json")
    write_json(case_dir / "case.json", {**case, "correlation_window_seconds": 60})
    result = run_analysis(case_dir, EXAMINER)
    assert result["correlation_window_seconds"] == 60 and result["pivot_links"] == []


def test_cache_entries_are_carved_by_magic_bytes(analysed_case):
    case_dir, result = analysed_case
    carved = {r["record_key"]: (r, json.loads(r["content_or_value"])) for r in records_of(result, "Claude", "cached_file")}
    assert sorted(carved) == ["carved:00000000000000a1_0", "carved:00000000000000a2_0", "carved:f_000001"]
    png_record, png = carved["carved:00000000000000a1_0"]
    assert png["detected_mime"] == "image/png" and png["sha256"] == hashlib.sha256(PNG_BYTES).hexdigest()
    assert png["carved_path"] == f"carved/Claude/{png['sha256']}.png"
    assert png_record["origin_or_url"] == "https://claude.ai/files/diagram.png"
    assert png_record["event_time_utc"] == "2026-12-01T12:00:30Z"
    _, gz = carved["carved:00000000000000a2_0"]
    assert gz["detected_mime"] == "application/json" and gz["content_encoding"] == "gzip"
    assert (case_dir / gz["carved_path"]).read_text() == JSON_TEXT
    _, pdf = carved["carved:f_000001"]
    assert pdf["detected_mime"] == "application/pdf" and pdf["sha256"] == hashlib.sha256(PDF_BYTES).hexdigest()


def test_carved_files_are_read_only_and_outside_acquired(analysed_case):
    case_dir, result = analysed_case
    files = sorted((case_dir / "carved").rglob("*.*"))
    assert len(list((case_dir / "carved" / "Claude").iterdir())) == 3
    assert len(list((case_dir / "carved" / "Safari").iterdir())) == 3
    for path in files:
        assert hashlib.sha256(path.read_bytes()).hexdigest() == path.stem
        assert not path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    assert not list((case_dir / "acquired").rglob("carved"))
    assert result["integrity"]["before"] and result["integrity"]["after"]


def test_corrupt_and_unknown_cache_entries_are_logged(analysed_case):
    case_dir, result = analysed_case
    problems = " ".join(result["problems"])
    assert "00000000000000a3_0: skipped, not a readable cache entry" in problems
    assert "1 cache entr(ies) were not carved" in problems
    actions = [e["action"] for e in read_entries(case_dir)]
    assert "CARVED_FILES" in actions and "PIVOTS_FOUND" in actions


def test_oversized_cache_entries_are_skipped(analysed_case, monkeypatch):
    case_dir, _ = analysed_case
    monkeypatch.setattr(carve_cache, "MAX_CARVE_BYTES", 40)
    result = run_analysis(case_dir, EXAMINER)
    assert records_of(result, "Claude", "cached_file") == []
    assert sum("carving limit" in p for p in result["problems"]) == 4


@pytest.mark.parametrize("payload, mime", [
    (b"\xff\xd8\xff\xe0data", "image/jpeg"), (b"GIF89a....", "image/gif"), (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "image/webp"),
    (b"PK\x03\x04zip", "application/zip"), (b"%PDF-1.4", "application/pdf"), (b"hello", "text/plain"),
    (b'[1, 2]', "application/json"), (b"\x00\x01\x02", None),
])
def test_detect_type_by_magic_bytes(payload, mime):
    detected = detect_type(payload)
    assert (detected[0] if detected else None) == mime


def test_url_from_cache_key():
    assert url_from_key("1/0/_dk_app://claude app://claude https://claude.ai/x.png") == "https://claude.ai/x.png"
    assert url_from_key("1/0/https://example.org/a") == "https://example.org/a"
    assert url_from_key("https://example.org/b") == "https://example.org/b"


def test_rerun_is_byte_identical_for_7a_outputs(analysed_case):
    case_dir, first = analysed_case
    carved_before = {p.name: p.read_bytes() for p in (case_dir / "carved").rglob("*.*")}
    second = run_analysis(case_dir, EXAMINER)
    ai_types = ("ai_conversation", "ai_turn", "cached_file")
    pick = [r for r in first["records"] if r["artifact_type"] in ai_types]
    assert json.dumps(pick) == json.dumps([r for r in second["records"] if r["artifact_type"] in ai_types])
    assert json.dumps(second["pivot_links"]) == json.dumps(first["pivot_links"])
    assert {p.name: p.read_bytes() for p in (case_dir / "carved").rglob("*.*")} == carved_before
    assert second["evidence_set_sha256"] == first["evidence_set_sha256"]


def test_report_shows_transcripts_pivots_and_carved_files(analysed_case):
    case_dir, _ = analysed_case
    result = generate_report(case_dir, EXAMINER)
    html = (result["folder"] / "report.html").read_text()
    assert "AI-to-Browser Pivots" in html and "Carved Cache Artifacts" in html
    assert 'class="transcript"' in html and "Report help" in html and "Contract review" in html
    assert "gpt-4o-mini" in html and "contract.docx" in html
    assert "https://claude.ai/files/diagram.png" in html
    pivot_csv = (result["folder"] / "pivot_links.csv").read_text().splitlines()
    assert pivot_csv[0] == ",".join(PIVOT_COLUMNS) and len(pivot_csv) == 6
