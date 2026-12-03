import bisect
import hashlib
from typing import Any

from core.analyze_ai import StoreEntry, entries_to_records
from core.evidence import (
    STATE_DELETED,
    STATE_SUPERSEDED,
    describe_bytes,
    find_event_time,
    join_flags,
    make_record,
    value_to_text,
)
from core.leveldb_reader import (
    IdbRecord,
    IndexedDbError,
    RawEntry,
    assign_states,
    local_storage_commit_time,
    read_indexeddb,
    read_leveldb,
)
from core.parse_context import ParseContext, ParseOutput

PARSER = "analyze_leveldb@1.1"
META_PREFIX = b"META:"
RECORD_PREFIX = b"_"
LATIN1 = "iso-8859-1"
PREVIEW_CHARS = 120
STATE_FLAGS = {STATE_SUPERSEDED: "superseded_version", STATE_DELETED: "key_deleted"}


def decode_storage_string(raw: bytes) -> tuple[str, str]:
    if not raw:
        return "", ""
    prefix, body = raw[0], raw[1:]
    try:
        if prefix == 0:
            return body.decode("utf-16-le"), ""
        if prefix == 1:
            return body.decode(LATIN1), ""
    except UnicodeDecodeError:
        return body.decode("utf-16-le", errors="replace"), "decode_replaced"
    return describe_bytes(raw), "binary_value"


def split_local_storage_key(user_key: bytes) -> tuple[str, str, str] | None:
    if not user_key.startswith(RECORD_PREFIX) or b"\x00" not in user_key:
        return None
    storage_raw, script_raw = user_key[1:].split(b"\x00", 1)
    script_key, flag = decode_storage_string(script_raw)
    return storage_raw.decode(LATIN1), script_key, flag


def commit_times(entries: list[RawEntry]) -> dict[str, list[tuple[int, str]]]:
    times: dict[str, list[tuple[int, str]]] = {}
    for entry in entries:
        if entry.key.startswith(META_PREFIX) and not entry.is_deletion:
            storage_key = entry.key[len(META_PREFIX):].decode(LATIN1)
            moment = local_storage_commit_time(storage_key, entry.value, entry.seq)
            if moment:
                times.setdefault(storage_key, []).append((entry.seq, moment))
    return {key: sorted(values) for key, values in times.items()}


def nearest_commit_time(times: list[tuple[int, str]], seq: int) -> str:
    if not times:
        return ""
    seqs = [s for s, _ in times]
    index = bisect.bisect_right(seqs, seq)
    return times[index][1] if index < len(times) else times[-1][1]


def preview_text(text: str) -> str:
    return text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + "…"


def audit_row(ctx: ParseContext, store: str, rel: str, origin: str, key: str, key_hex: str, seq: int,
              state: str, kind: str, value: bytes, preview: str) -> dict[str, Any]:
    return {
        "source_app": ctx.app, "store": store, "source_folder": ctx.main_rel, "source_file": rel,
        "origin": origin, "key": key, "key_hex": key_hex, "seq": seq, "state": state, "entry_kind": kind,
        "value_size": len(value), "value_sha256": hashlib.sha256(value).hexdigest() if value else "",
        "value_preview": preview_text(preview),
    }


def local_storage_audit(ctx: ParseContext, entry: RawEntry, state: str) -> dict[str, Any]:
    parts = split_local_storage_key(entry.key)
    if entry.is_deletion:
        kind = "deletion_marker"
    else:
        kind = "value" if parts else "metadata"
    origin, key = (parts[0], parts[1]) if parts else ("", entry.key.decode(LATIN1))
    preview = decode_storage_string(entry.value)[0] if parts and not entry.is_deletion else entry.value[:48].hex()
    return audit_row(ctx, "local_storage", ctx.rel_of(entry.origin_file), origin, key, entry.key.hex(),
                     entry.seq, state, kind, entry.value, preview)


def local_storage_entry(ctx: ParseContext, entry: RawEntry, parts: tuple[str, str, str], state: str,
                        times: dict) -> StoreEntry:
    storage_key, script_key, key_flag = parts
    value, value_flag = decode_storage_string(entry.value)
    event_time = find_event_time(value)
    time_flag = ""
    if not event_time:
        event_time = nearest_commit_time(times.get(storage_key, []), entry.seq)
        time_flag = "time_from_storage_commit" if event_time else ""
    rel = ctx.rel_of(entry.origin_file)
    return StoreEntry(
        source_app=ctx.app, artifact_type="local_storage", record_key=f"{storage_key}|{script_key}|seq={entry.seq}",
        origin=storage_key, value=value, value_text=f"{script_key}={value}", event_time=event_time, state=state,
        flags=join_flags(STATE_FLAGS.get(state, ""), key_flag, value_flag, time_flag),
        source_file=rel, source_file_sha256=ctx.sha_of(rel),
        location=f"leveldb user_key=0x{entry.key.hex()} seq={entry.seq}", parser=PARSER,
    )


def parse_local_storage(ctx: ParseContext) -> ParseOutput:
    scan = read_leveldb(ctx.main_path)
    stated = assign_states(scan.entries, lambda e: e.key, lambda e: e.seq, lambda e: e.is_deletion)
    times = commit_times(scan.entries)
    entries, audit = [], []
    for entry, state in stated:
        audit.append(local_storage_audit(ctx, entry, state))
        parts = split_local_storage_key(entry.key)
        if parts and not entry.is_deletion:
            entries.append(local_storage_entry(ctx, entry, parts, state, times))
    return ParseOutput(entries_to_records(entries), scan.problems, audit)


def idb_group(record: IdbRecord) -> tuple:
    return record.database_id, record.store, record.raw_key


def idb_location(record: IdbRecord) -> str:
    return (f"indexeddb database={record.database} (id {record.database_id}) store={record.store} "
            f"key={value_to_text(record.key)} seq={record.seq}")


def idb_entry(ctx: ParseContext, record: IdbRecord, state: str) -> StoreEntry:
    rel = ctx.rel_of(record.origin_file)
    return StoreEntry(
        source_app=ctx.app, artifact_type="indexeddb",
        record_key=f"{record.database}/{record.store}/{value_to_text(record.key)}|seq={record.seq}",
        origin=record.origin, value=record.value, value_text=value_to_text(record.value),
        event_time=find_event_time(record.value), state=state, flags=STATE_FLAGS.get(state, ""),
        source_file=rel, source_file_sha256=ctx.sha_of(rel), location=idb_location(record), parser=PARSER,
    )


def idb_audit(ctx: ParseContext, record: IdbRecord, state: str) -> dict[str, Any]:
    text = "" if record.is_deletion else value_to_text(record.value)
    return audit_row(ctx, "indexeddb", ctx.rel_of(record.origin_file), record.origin,
                     f"{record.database}/{record.store}/{value_to_text(record.key)}", record.raw_key.hex(),
                     record.seq, state, "deletion_marker" if record.is_deletion else "value",
                     text.encode("utf-8"), text)


def raw_fallback(ctx: ParseContext, reason: str) -> ParseOutput:
    scan = read_leveldb(ctx.main_path)
    stated = assign_states(scan.entries, lambda e: e.key, lambda e: e.seq, lambda e: e.is_deletion)
    records, audit = [], []
    for entry, state in stated:
        rel = ctx.rel_of(entry.origin_file)
        audit.append(audit_row(ctx, "indexeddb_raw", rel, "", entry.key.hex(), entry.key.hex(), entry.seq, state,
                               "deletion_marker" if entry.is_deletion else "value", entry.value,
                               entry.value[:48].hex()))
        if not entry.is_deletion:
            records.append(make_record(
                source_app=ctx.app, artifact_type="indexeddb_raw", record_key=f"{entry.key.hex()}|seq={entry.seq}",
                origin_or_url="", content_or_value=describe_bytes(entry.value), event_time_utc="",
                source_file=rel, source_file_sha256=ctx.sha_of(rel), record_state=state,
                source_location=f"leveldb user_key=0x{entry.key.hex()} seq={entry.seq}", parser=PARSER,
                flags=join_flags("structure_unreadable", STATE_FLAGS.get(state, "")),
            ))
    note = (f"{ctx.main_rel}: IndexedDB structure could not be decoded ({reason}); "
            f"{len(records)} raw entries were kept as indexeddb_raw records.")
    return ParseOutput(records, [note] + scan.problems, audit)


def blob_folder(ctx: ParseContext):
    blob_rel = ctx.item.get("blob_relative_path") or ""
    folder = ctx.acquired_root / blob_rel if blob_rel else None
    return folder if folder is not None and folder.is_dir() else None


def parse_indexeddb(ctx: ParseContext) -> ParseOutput:
    try:
        scan = read_indexeddb(ctx.main_path, blob_folder(ctx))
    except IndexedDbError as error:
        return raw_fallback(ctx, str(error))
    if scan.database_count == 0:
        return raw_fallback(ctx, "no IndexedDB database metadata was found")
    stated = assign_states(scan.records, idb_group, lambda r: r.seq, lambda r: r.is_deletion)
    audit = [idb_audit(ctx, record, state) for record, state in stated]
    entries = [idb_entry(ctx, record, state) for record, state in stated if not record.is_deletion]
    note = f"{ctx.main_rel}: {scan.unreadable} record(s) could not be decoded and were logged as unreadable."
    return ParseOutput(entries_to_records(entries), [note] if scan.unreadable else [], audit)
