import json
import os
import shutil
import stat

import pytest

from core.analyze_webkit_cache import parse_webkit_cache
from core.analyze_webkit_storage import legacy_origin, parse_webkit_indexeddb
from core.identify import scan
from core.parse_context import ParseContext
from tests.safari_fixtures import DELETED_URL, SAFARI_BASE, SAFARI_CONTAINER, WEBKIT_DATA


def safari(result, artifact_type):
    return [r for r in result["records"] if r["source_app"] == "Safari" and r["artifact_type"] == artifact_type]


def test_safari_sources_found_in_classic_and_container_paths(subject_home):
    inventory = scan(subject_home)
    kinds = {(i["kind"], i["relative_path"]) for i in inventory["items"] if i["app"] == "Safari"}
    assert ("safari_history", f"{SAFARI_BASE}/History.db") in kinds
    assert ("binarycookies", f"{SAFARI_CONTAINER}/Cookies/Cookies.binarycookies") in kinds
    assert ("webkit_cache", f"{SAFARI_CONTAINER}/Caches/com.apple.Safari/WebKitCache") in kinds
    assert {k for k, _ in kinds} >= {"safari_plist", "webkit_local_storage", "webkit_indexeddb"}
    idb = next(i for i in inventory["items"] if i["kind"] == "webkit_indexeddb")
    assert idb["origin_relative_path"].endswith("/origin") and idb["origin_relative_path"] in idb["file_paths"]
    assert inventory["access_problems"] == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_unreadable_safari_folder_gives_full_disk_access_hint(subject_home):
    folder = subject_home / SAFARI_BASE
    folder.chmod(0)
    try:
        inventory = scan(subject_home)
    finally:
        folder.chmod(stat.S_IRWXU)
    problem = inventory["access_problems"][0]
    assert problem["app"] == "Safari" and "Full Disk Access" in problem["message"]
    assert str(folder) in problem["message"]


def test_safari_history_visits_and_tombstones(analysed_case):
    _, result = analysed_case
    visits = {r["origin_or_url"]: r for r in safari(result, "history_visit")}
    report = visits["https://example.org/report.pdf"]
    assert report["event_time_utc"] == "2026-12-02T10:05:00Z" and "title=Quarterly report" in report["content_or_value"]
    assert report["source_location"] == "table=history_visits rowid=3; joined history_items rowid=2"
    assert report["parser"] == "analyze_safari@1.0"
    assert visits["https://news.example.com/"]["flags"] == "icloud_synced_visit"
    tombstone = safari(result, "history_tombstone")[0]
    assert tombstone["origin_or_url"] == DELETED_URL and tombstone["record_state"] == "deleted"
    assert tombstone["status"] == "possibly_deleted" and tombstone["event_time_utc"] == "2026-12-01T23:59:59Z"


def test_safari_plists(analysed_case):
    _, result = analysed_case
    bookmark = safari(result, "bookmark")[0]
    assert bookmark["origin_or_url"] == "https://claude.ai/" and "folder=/BookmarksBar" in bookmark["content_or_value"]
    assert bookmark["source_location"] == "plist key path=Children[0].Children[0]"
    reading = safari(result, "reading_list")[0]
    assert reading["event_time_utc"] == "2026-12-02T08:00:00Z" and "Quarterly numbers" in reading["content_or_value"]
    tabs = sorted(safari(result, "session_tab"), key=lambda r: r["record_key"])
    assert tabs[0]["event_time_utc"] == "2026-12-02T10:02:00Z"
    assert tabs[1]["source_location"] == "plist key path=SessionWindows[0].TabStates[1]"
    assert safari(result, "top_site")[0]["source_location"] == "plist key path=TopSites[0]"


def test_safari_cookies_never_include_values(analysed_case):
    _, result = analysed_case
    cookies = safari(result, "cookie")
    assert {c["origin_or_url"] for c in cookies} == {"claude.ai", ".example.org"}
    assert all(c["flags"] == "value_not_extracted_by_design" for c in cookies)
    assert "abc123" not in json.dumps(result["records"])
    assert cookies[0]["source_location"].startswith("page=") and cookies[0]["parser"] == "binarycookies@1.0"


def test_safari_web_storage_and_ai_conversations(analysed_case):
    _, result = analysed_case
    conversations = {json.loads(r["content_or_value"])["conversation_id"]: r for r in safari(result, "ai_conversation")}
    c10 = json.loads(conversations["c10"]["content_or_value"])
    assert (c10["title"], c10["updated_utc"], c10["turn_count"]) == ("IDB chat 中文", "2026-12-02T10:02:00Z", 2)
    assert conversations["c10"]["parser"] == "analyze_webkit_storage@1.0 > claude_chat_messages/v1"
    assert conversations["c10"]["origin_or_url"] == "https://claude.ai"
    assert "table=Records rowid=1" in conversations["c10"]["source_location"]
    assert "table=ItemTable rowid=2; key=conversation-c9" in conversations["c9"]["source_location"]
    rich = next(r for r in safari(result, "indexeddb") if r["record_key"].endswith("/rich"))
    value = json.loads(rich["content_or_value"])
    assert value["map"] == {"$map": [["mk", 1], ["mk2", "v"]]} and value["wide"] == "中文😀"
    assert value["bigint"] == {"$bigint": "12345678901234567890"} and value["tags"] == ["a", "b", "a"]
    assert "schema_unrecognized" in rich["flags"]


def test_safari_cache_records_and_carving(analysed_case):
    case_dir, result = analysed_case
    entries = {r["origin_or_url"]: r for r in safari(result, "cache_entry")}
    data = entries["http://127.0.0.1:8765/data.json"]
    assert "content_type=application/json" in data["content_or_value"] and data["flags"] == "webkit_cache_best_effort"
    assert data["event_time_utc"] == "2026-12-02T21:46:18Z" and "inline body bytes 609-666" in data["source_location"]
    carved = {json.loads(r["content_or_value"])["detected_mime"] for r in safari(result, "cached_file")}
    assert carved == {"application/json", "text/plain", "image/png"}


def test_chatgpt_native_app_is_preserved_not_decrypted(analysed_case):
    _, result = analysed_case
    files = [r for r in result["records"] if r["artifact_type"] == "native_app_file"]
    assert {r["source_app"] for r in files} == {"ChatGPT"} and len(files) == 2
    store = next(r for r in files if r["source_file"].endswith(".data"))
    assert "encrypted_conversation_store" in store["flags"] and "native_format_not_parsed" in store["flags"]
    assert any("not decrypted by design" in p for p in result["problems"])


def test_unreadable_webkit_inputs_are_logged(tmp_path):
    cache = tmp_path / "WebKitCache" / "Version 17" / "Records" / "P" / "Resource"
    cache.mkdir(parents=True)
    (cache / "bad").write_bytes(b"\x11\x00\x00\x00garbage")
    ctx = ParseContext({"app": "Safari", "relative_path": "WebKitCache"}, tmp_path, {})
    output = parse_webkit_cache(ctx)
    assert output.records == [] and "not a readable WebKit cache record" in output.problems[0]
    db = tmp_path / "IndexedDB.sqlite3"
    db.write_bytes(b"not sqlite at all" * 20)
    idb = ParseContext({"app": "Safari", "relative_path": "IndexedDB.sqlite3", "origin_relative_path": ""}, tmp_path, {})
    assert "could not be read" in parse_webkit_indexeddb(idb).problems[0]


def test_undecodable_webkit_value_is_kept_raw(tmp_path):
    source = next(WEBKIT_DATA.rglob("IndexedDB.sqlite3")).parent
    shutil.copytree(source, tmp_path / "db")
    import sqlite3
    conn = sqlite3.connect(tmp_path / "db" / "IndexedDB.sqlite3")
    conn.execute("UPDATE Records SET value = x'0f0000000c' WHERE recordID = 4")
    conn.commit()
    conn.close()
    ctx = ParseContext({"app": "Safari", "relative_path": "db/IndexedDB.sqlite3", "origin_relative_path": ""},
                       tmp_path, {})
    output = parse_webkit_indexeddb(ctx)
    raw = next(r for r in output.records if r["record_key"].endswith("/key-string"))
    assert "ssv_undecoded" in raw["flags"] and raw["content_or_value"].startswith("<binary")
    assert "kept as raw bytes" in output.problems[0]


def test_legacy_origin_names():
    from pathlib import Path
    assert legacy_origin(Path("LocalStorage/https_claude.ai_0.localstorage")) == "https://claude.ai"
    assert legacy_origin(Path("v1/http_localhost_8080/abc/IndexedDB.sqlite3")) == "http://localhost:8080"
    assert legacy_origin(Path("unknown/file")) == ""


def test_legacy_cache_db(tmp_path):
    from core.analyze_webkit_cache import parse_safari_cache_db
    from tests.fixtures import build_sqlite
    build_sqlite(tmp_path / "Cache.db", [
        "CREATE TABLE cfurl_cache_response (entry_ID INTEGER PRIMARY KEY, version INTEGER, hash_value INTEGER, "
        "storage_policy INTEGER, request_key TEXT UNIQUE, time_stamp NOT NULL DEFAULT CURRENT_TIMESTAMP, partition TEXT)",
    ], [("INSERT INTO cfurl_cache_response (entry_ID, storage_policy, request_key, time_stamp) VALUES (?, ?, ?, ?)",
         (7, 0, "https://claude.ai/api/x", "2026-12-02 10:00:00"))])
    ctx = ParseContext({"app": "Safari", "relative_path": "Cache.db"}, tmp_path, {})
    record = parse_safari_cache_db(ctx).records[0]
    assert (record["origin_or_url"], record["event_time_utc"]) == ("https://claude.ai/api/x", "2026-12-02T10:00:00Z")
    assert record["source_location"] == "table=cfurl_cache_response rowid=7"
    (tmp_path / "Other.db").write_bytes(b"")
    empty = ParseContext({"app": "Safari", "relative_path": "Other.db"}, tmp_path, {})
    assert "not a Cache.db" in parse_safari_cache_db(empty).problems[0]


def test_corrupt_safari_files_are_reported(tmp_path):
    from core.analyze_safari import parse_safari_cookies, parse_safari_history, parse_safari_plist
    (tmp_path / "Bookmarks.plist").write_bytes(b"not a plist")
    (tmp_path / "Cookies.binarycookies").write_bytes(b"junk")
    (tmp_path / "History.db").write_bytes(b"")
    plist = ParseContext({"app": "Safari", "relative_path": "Bookmarks.plist", "artifact_type": "Bookmarks"}, tmp_path, {})
    assert "property list could not be read" in parse_safari_plist(plist).problems[0]
    cookies = ParseContext({"app": "Safari", "relative_path": "Cookies.binarycookies"}, tmp_path, {})
    assert "cookie file could not be read" in parse_safari_cookies(cookies).problems[0]
    history = ParseContext({"app": "Safari", "relative_path": "History.db"}, tmp_path, {})
    assert "not a Safari History.db" in parse_safari_history(history).problems[0]
