"""The only module that talks to ccl_chromium_reader for LevelDB data.

Interface:
    read_leveldb(folder)            -> LevelDbScan: every raw entry of a LevelDB folder, including old
                                       versions and deletion markers, plus readable problem notes.
    read_indexeddb(folder, blobs)   -> IndexedDbScan: every IndexedDB object-store record, all versions.
    assign_states(items, group_of)  -> the same items paired with an explicit state:
                                       "live", "superseded" or "deleted".
    local_storage_commit_time(...)  -> the commit time stored in a Local Storage META entry.

State rules, applied to all versions of one key:
    newest version holds a value          -> that version is live, older value versions are superseded
    newest version is a deletion marker   -> every version of the key is deleted
"""
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Hashable, TypeVar

from ccl_chromium_reader import ccl_chromium_indexeddb as ccl_idb
from ccl_chromium_reader.ccl_chromium_localstorage import StorageMetadata
from ccl_chromium_reader.storage_formats import ccl_leveldb

from core.evidence import STATE_DELETED, STATE_LIVE, STATE_SUPERSEDED
from core.timeutil import datetime_to_iso

T = TypeVar("T")


@dataclass(frozen=True)
class RawEntry:
    key: bytes
    value: bytes
    seq: int
    is_deletion: bool
    origin_file: Path


@dataclass(frozen=True)
class LevelDbScan:
    entries: list[RawEntry]
    problems: list[str]


@dataclass(frozen=True)
class IdbRecord:
    database: str
    database_id: int
    origin: str
    store: str
    key: Any
    raw_key: bytes
    value: Any
    seq: int
    is_deletion: bool
    origin_file: Path


@dataclass(frozen=True)
class IndexedDbScan:
    records: list[IdbRecord]
    unreadable: int
    database_count: int


class IndexedDbError(Exception):
    pass


def damage_notes(db: ccl_leveldb.RawLevelDb) -> list[str]:
    try:
        damage = db.damage
    except Exception:
        return []
    if not damage:
        return []
    return [f"{db.in_dir_path}: {len(damage)} damaged region(s) were unreadable and logged as such."]


def to_raw_entry(record: ccl_leveldb.Record) -> RawEntry:
    return RawEntry(key=bytes(record.user_key), value=bytes(record.value or b""), seq=record.seq,
                    is_deletion=record.state != ccl_leveldb.KeyState.Live, origin_file=Path(record.origin_file))


def read_leveldb(folder: Path) -> LevelDbScan:
    try:
        db = ccl_leveldb.RawLevelDb(folder)
    except Exception as error:
        return LevelDbScan([], [f"{folder}: LevelDB folder could not be opened ({error})."])
    entries: list[RawEntry] = []
    problems: list[str] = []
    try:
        for record in db.iterate_records_raw():
            entries.append(to_raw_entry(record))
    except Exception as error:
        problems.append(f"{folder}: reading stopped early ({error}); {len(entries)} readable records kept.")
    finally:
        problems.extend(damage_notes(db))
        db.close()
    return LevelDbScan(entries, problems)


def assign_states(items: list[T], group_of: Callable[[T], Hashable], seq_of: Callable[[T], int],
                  is_deletion: Callable[[T], bool]) -> list[tuple[T, str]]:
    newest: dict[Hashable, T] = {}
    for item in items:
        group = group_of(item)
        if group not in newest or seq_of(item) > seq_of(newest[group]):
            newest[group] = item
    stated = []
    for item in items:
        latest = newest[group_of(item)]
        if is_deletion(latest) or is_deletion(item):
            stated.append((item, STATE_DELETED))
        else:
            stated.append((item, STATE_LIVE if item is latest else STATE_SUPERSEDED))
    return stated


def local_storage_commit_time(storage_key: str, value: bytes, seq: int) -> str:
    try:
        return datetime_to_iso(StorageMetadata.from_protobuff(storage_key, value, seq).timestamp)
    except Exception:
        return ""


def open_indexeddb(folder: Path, blob_folder: Path | None) -> ccl_idb.WrappedIndexDB:
    try:
        return ccl_idb.WrappedIndexDB(folder, blob_folder)
    except Exception as error:
        raise IndexedDbError(str(error)) from error


def to_idb_record(db_id: Any, store_name: str, record: Any) -> IdbRecord:
    return IdbRecord(
        database=db_id.name, database_id=db_id.dbid_no, origin=db_id.origin, store=store_name,
        key=record.key.value, raw_key=bytes(record.key.raw_key), value=record.value, seq=record.ldb_seq_no,
        is_deletion=record.value is None or not record.is_live, origin_file=Path(record.origin_file),
    )


def collect_records(wrapped: ccl_idb.WrappedIndexDB) -> tuple[list[IdbRecord], int]:
    records: list[IdbRecord] = []
    unreadable = [0]

    def on_bad_record(key: Any, data: Any) -> None:
        unreadable[0] += 1

    for db_id in sorted(wrapped.database_ids, key=lambda d: d.dbid_no):
        for store in wrapped[db_id.dbid_no]:
            for record in store.iterate_records(live_only=False, bad_deserializer_data_handler=on_bad_record):
                records.append(to_idb_record(db_id, store.name, record))
    return records, unreadable[0]


def read_indexeddb(folder: Path, blob_folder: Path | None) -> IndexedDbScan:
    wrapped = open_indexeddb(folder, blob_folder)
    try:
        count = wrapped.database_count
        records, unreadable = collect_records(wrapped)
    except Exception as error:
        raise IndexedDbError(str(error)) from error
    finally:
        wrapped.close()
    return IndexedDbScan(records, unreadable, count)
