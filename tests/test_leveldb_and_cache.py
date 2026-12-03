from datetime import datetime
from pathlib import Path

from core import analyze_cache
from core.analyze_leveldb import decode_storage_string, nearest_commit_time
from core.leveldb_reader import assign_states, read_leveldb
from core.parse_context import ParseContext


def records_of(result, app, artifact_type):
    return [r for r in result["records"] if r["source_app"] == app and r["artifact_type"] == artifact_type]


def test_real_chromium_indexeddb_deleted_conversation_is_recovered(analysed_case):
    _, result = analysed_case
    rows = records_of(result, "Claude", "indexeddb")
    deleted = [r for r in rows if "Secret plan conversation" in r["content_or_value"]]
    kept = [r for r in rows if "Kept conversation" in r["content_or_value"]]
    assert deleted[0]["status"] == "possibly_deleted" and "key_deleted" in deleted[0]["flags"]
    assert deleted[0]["event_time_utc"] == "2025-12-02T18:35:00Z"
    assert kept[0]["status"] == "live" and kept[0]["event_time_utc"] == "2025-12-02T18:26:40Z"
    assert kept[0]["origin_or_url"] == "file__0@1"
    assert kept[0]["record_key"].startswith("conversations/chats/c1|seq=")
    assert kept[0]["source_file"].endswith("file__0.indexeddb.leveldb/000003.log")


def test_unreadable_indexeddb_and_cache_do_not_stop_the_run(analysed_case):
    _, result = analysed_case
    notes = " ".join(result["problems"])
    assert "https_broken.example_0.indexeddb.leveldb: IndexedDB structure could not be decoded" in notes
    assert "Profile 1/Cache/Cache_Data: no recognisable Chromium cache entries" in notes
    assert "/cases/" not in notes
    raw = records_of(result, "Chrome", "indexeddb_raw")
    assert raw and raw[0]["flags"] == "structure_unreadable"


def test_assign_states_rules():
    items = [("a", 1, False), ("a", 5, False), ("b", 2, False), ("b", 4, True), ("c", 7, False)]
    stated = assign_states(items, lambda i: i[0], lambda i: i[1], lambda i: i[2])
    assert [state for _, state in stated] == ["superseded", "live", "deleted", "deleted", "live"]


def test_deleted_records_carry_state_and_location(analysed_case):
    _, result = analysed_case
    rows = records_of(result, "Claude", "indexeddb")
    deleted = [r for r in rows if "Secret plan conversation" in r["content_or_value"]][0]
    assert deleted["record_state"] == "deleted"
    assert deleted["source_location"].startswith("indexeddb database=")
    assert deleted["parser"] == "analyze_leveldb@1.1"


def test_storage_string_decoding():
    assert decode_storage_string(b"") == ("", "")
    assert decode_storage_string(b"\x00" + "héllo ✓".encode("utf-16-le")) == ("héllo ✓", "")
    assert decode_storage_string(b"\x01abc") == ("abc", "")
    assert decode_storage_string(b"\x00\x00\xd8")[1] == "decode_replaced"
    text, flag = decode_storage_string(b"\x07\x01\x02")
    assert flag == "binary_value" and text.startswith("<binary 3 bytes")


def test_commit_time_lookup():
    times = [(3, "2026-01-01T00:00:00Z"), (9, "2026-01-02T00:00:00Z")]
    assert nearest_commit_time(times, 1) == "2026-01-01T00:00:00Z"
    assert nearest_commit_time(times, 5) == "2026-01-02T00:00:00Z"
    assert nearest_commit_time(times, 20) == "2026-01-02T00:00:00Z"
    assert nearest_commit_time([], 1) == ""


def test_missing_leveldb_folder_is_reported(tmp_path):
    scan = read_leveldb(tmp_path / "absent")
    assert scan.entries == [] and "could not be opened" in scan.problems[0]


class FakeMeta:
    request_time = datetime(2026, 12, 1, 10, 0, 0)
    response_time = datetime(2026, 12, 1, 10, 0, 1)
    http_header_declarations = {"HTTP/1.1 200", "x-other"}

    def get_attribute(self, name):
        return {"content-type": ["text/html"], "content-length": ["42"]}.get(name, [])


class FakeSimpleCache(analyze_cache.cache_reader.ChromiumSimpleFileCache):
    def __init__(self, folder):
        self.folder = folder

    def keys(self):
        return ["1/0/_dk_https://claude.ai https://claude.ai https://claude.ai/chat/1", "broken"]

    def get_metadata(self, key):
        if key == "broken":
            raise ValueError("bad entry")
        return [FakeMeta(), None]

    def get_file_for_key(self, key):
        return ["0011223344556677_0"]


def cache_context(tmp_path: Path) -> ParseContext:
    folder = tmp_path / "acquired" / "Cache" / "Cache_Data"
    folder.mkdir(parents=True)
    item = {"app": "Claude", "relative_path": "Cache/Cache_Data", "artifact_type": "Cache", "kind": "cache"}
    return ParseContext(item=item, acquired_root=tmp_path / "acquired",
                        hashes={"Cache/Cache_Data/0011223344556677_0": "ab" * 32})


def test_cache_entries_become_records(tmp_path, monkeypatch):
    monkeypatch.setattr(analyze_cache.cache_reader, "guess_cache_class", lambda path: FakeSimpleCache)
    output = analyze_cache.parse_cache(cache_context(tmp_path))
    record = output.records[0]
    assert len(output.records) == 1
    assert record["origin_or_url"] == "https://claude.ai/chat/1"
    assert record["event_time_utc"] == "2026-12-01T10:00:01Z"
    assert "status=HTTP/1.1 200" in record["content_or_value"]
    assert "content_type=text/html" in record["content_or_value"]
    assert record["source_file"] == "Cache/Cache_Data/0011223344556677_0"
    assert record["source_file_sha256"] == "ab" * 32
    assert record["parser"] == "analyze_cache@1.1" and "metadata index=0" in record["source_location"]
    assert "1 cache entr(ies) could not be decoded" in output.problems[0]


def test_cache_index_failure_is_reported(tmp_path, monkeypatch):
    def broken_class(path):
        raise RuntimeError("index unreadable")

    monkeypatch.setattr(analyze_cache.cache_reader, "guess_cache_class", lambda path: broken_class)
    output = analyze_cache.parse_cache(cache_context(tmp_path))
    assert output.records == [] and "index could not be read" in output.problems[0]


def test_block_file_cache_location_is_used(tmp_path):
    class Location:
        file_name = "data_1"

    class BlockCache:
        def get_location_for_metadata(self, key):
            return [Location()]

    ctx = cache_context(tmp_path)
    assert analyze_cache.cache_file_rel(ctx, BlockCache(), "k", 0) == "Cache/Cache_Data/data_1"
    assert analyze_cache.cache_file_rel(ctx, BlockCache(), "k", 5) == "Cache/Cache_Data"
