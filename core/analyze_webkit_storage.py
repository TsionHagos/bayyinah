"""Safari (WebKit) web storage: LocalStorage and IndexedDB, both SQLite databases.

LocalStorage: table ItemTable(key, value) with the value stored as UTF-16LE text.
IndexedDB:    table Records(objectStoreID, key, value, recordID); keys use WebKit's key encoding and values
              are SerializedScriptValue blobs (see core.webkit_serialized). Store names are in ObjectStoreInfo
              and the database name is in IDBDatabaseInfo.
The website origin is read from the 'origin' file next to the data, or from an older folder/file name such
as https_claude.ai_0. WebKit removes deleted rows, so only live records exist in these tables.
"""
import re
import sqlite3
from pathlib import Path
from typing import Any

from core.analyze_ai import StoreEntry, entries_to_records
from core.analyze_sqlite import row_location, table_columns, working_copy
from core.evidence import STATE_LIVE, describe_bytes, find_event_time, value_to_text
from core.parse_context import ParseContext, ParseOutput
from core.webkit_serialized import SsvError, decode_idb_key, decode_origin, decode_ssv

PARSER = "analyze_webkit_storage@1.0"
LEGACY_ORIGIN = re.compile(r"^(https?|file)_(.+?)_(\d+)(?:\.localstorage)?$")


def legacy_origin(path: Path) -> str:
    for part in (path.name, *[p.name for p in path.parents]):
        match = LEGACY_ORIGIN.match(part)
        if match:
            scheme, host, port = match.groups()
            return f"{scheme}://{host}" + (f":{port}" if port != "0" else "")
    return ""


def storage_origin(ctx: ParseContext) -> tuple[str, str]:
    origin_rel = ctx.item.get("origin_relative_path") or ""
    if origin_rel:
        try:
            top, frame = decode_origin((ctx.acquired_root / origin_rel).read_bytes())
            return frame, ""
        except (SsvError, OSError) as error:
            return legacy_origin(ctx.main_path), f"{origin_rel}: origin file could not be read ({error})."
    return legacy_origin(ctx.main_path), ""


def utf16_value(raw: Any) -> tuple[str, str]:
    if isinstance(raw, str):
        return raw, ""
    try:
        return bytes(raw).decode("utf-16-le"), ""
    except UnicodeDecodeError:
        return describe_bytes(bytes(raw)), "binary_value"


def local_storage_entry(ctx: ParseContext, origin: str, row: sqlite3.Row) -> StoreEntry:
    key = row["key"].decode("utf-8", errors="replace") if isinstance(row["key"], bytes) else str(row["key"])
    value, flag = utf16_value(row["value"])
    return StoreEntry(
        source_app=ctx.app, artifact_type="local_storage", record_key=f"{origin}|{key}", origin=origin,
        value=value, value_text=f"{key}={value}", event_time=find_event_time(value), state=STATE_LIVE, flags=flag,
        source_file=ctx.main_rel, source_file_sha256=ctx.sha_of(ctx.main_rel),
        location=f"{row_location('ItemTable', row['rowid'])}; key={key}", parser=PARSER,
    )


def parse_webkit_local_storage(ctx: ParseContext) -> ParseOutput:
    origin, origin_problem = storage_origin(ctx)
    problems = [origin_problem] if origin_problem else []
    try:
        with working_copy(ctx.main_path) as conn:
            conn.text_factory = bytes
            if not table_columns(conn, "ItemTable"):
                return ParseOutput([], problems + [f"{ctx.main_rel}: no ItemTable; not WebKit LocalStorage."])
            rows = conn.execute("SELECT rowid AS rowid, key, value FROM ItemTable ORDER BY rowid").fetchall()
            entries = [local_storage_entry(ctx, origin, row) for row in rows]
    except sqlite3.DatabaseError as error:
        return ParseOutput([], problems + [f"{ctx.main_rel}: database could not be read ({error}); copy preserved."])
    return ParseOutput(entries_to_records(entries), problems)


def text(raw: Any) -> str:
    return raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)


def database_name(conn: sqlite3.Connection) -> str:
    rows = conn.execute("SELECT key, value FROM IDBDatabaseInfo").fetchall()
    return next((text(r["value"]) for r in rows if text(r["key"]) == "DatabaseName"), "")


def store_names(conn: sqlite3.Connection) -> dict[int, str]:
    return {row["id"]: text(row["name"]) for row in conn.execute("SELECT id, name FROM ObjectStoreInfo")}


def blob_rows(conn: sqlite3.Connection) -> set[int]:
    if "objectStoreRow" not in table_columns(conn, "BlobRecords"):
        return set()
    return {row[0] for row in conn.execute("SELECT objectStoreRow FROM BlobRecords")}


def decoded_key(raw: bytes) -> tuple[Any, str]:
    try:
        return decode_idb_key(raw), ""
    except (SsvError, ValueError) as error:
        return f"0x{bytes(raw).hex()}", f"key_undecoded ({error})"


def decoded_value(raw: bytes) -> tuple[Any, str]:
    try:
        return decode_ssv(raw)[1], ""
    except (SsvError, ValueError) as error:
        return describe_bytes(bytes(raw)), f"ssv_undecoded ({error})"


def idb_entry(ctx: ParseContext, origin: str, names: tuple[str, dict[int, str]], row: sqlite3.Row,
              blobs: set[int]) -> StoreEntry:
    database, stores = names
    store = stores.get(row["objectStoreID"], f"store {row['objectStoreID']}")
    key, key_note = decoded_key(row["key"])
    value, value_note = decoded_value(row["value"])
    key_text = value_to_text(key)
    flags = [n.split(" ")[0] for n in (key_note, value_note) if n]
    flags += ["blob_reference"] if row["recordID"] in blobs else []
    return StoreEntry(
        source_app=ctx.app, artifact_type="indexeddb", record_key=f"{database}/{store}/{key_text}", origin=origin,
        value=value, value_text=value_to_text(value), event_time=find_event_time(value), state=STATE_LIVE,
        flags=";".join(flags), source_file=ctx.main_rel, source_file_sha256=ctx.sha_of(ctx.main_rel),
        location=(f"{row_location('Records', row['recordID'])}; database={database} store={store} "
                  f"(objectStoreID {row['objectStoreID']}) key={key_text}"),
        parser=PARSER,
    )


def read_idb(ctx: ParseContext, conn: sqlite3.Connection, origin: str) -> list[StoreEntry]:
    names = (database_name(conn), store_names(conn))
    blobs = blob_rows(conn)
    rows = conn.execute("SELECT objectStoreID, key, value, recordID FROM Records ORDER BY recordID").fetchall()
    return [idb_entry(ctx, origin, names, row, blobs) for row in rows]


def parse_webkit_indexeddb(ctx: ParseContext) -> ParseOutput:
    origin, origin_problem = storage_origin(ctx)
    problems = [origin_problem] if origin_problem else []
    try:
        with working_copy(ctx.main_path) as conn:
            conn.text_factory = bytes
            if not table_columns(conn, "Records"):
                return ParseOutput([], problems + [f"{ctx.main_rel}: no Records table; not WebKit IndexedDB."])
            entries = read_idb(ctx, conn, origin)
    except sqlite3.DatabaseError as error:
        return ParseOutput([], problems + [f"{ctx.main_rel}: database could not be read ({error}); copy preserved."])
    undecoded = sum(1 for e in entries if "undecoded" in e.flags)
    if undecoded:
        problems.append(f"{ctx.main_rel}: {undecoded} record(s) kept as raw bytes because they could not be decoded.")
    return ParseOutput(entries_to_records(entries), problems)
