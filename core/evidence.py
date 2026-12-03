import dataclasses
import enum
import hashlib
import json
import math
import re
from datetime import datetime
from typing import Any

from core.hashing import canonical_json, sha256_canonical
from core.timeutil import datetime_to_iso, guess_to_iso

COLUMNS = (
    "source_app",
    "artifact_type",
    "record_key",
    "origin_or_url",
    "content_or_value",
    "event_time_utc",
    "status",
    "record_state",
    "flags",
    "source_file",
    "source_location",
    "source_file_sha256",
    "parser",
    "record_sha256",
)

STATUS_LIVE = "live"
STATUS_POSSIBLY_DELETED = "possibly_deleted"
STATE_LIVE = "live"
STATE_SUPERSEDED = "superseded"
STATE_DELETED = "deleted"
RECORD_STATES = (STATE_LIVE, STATE_SUPERSEDED, STATE_DELETED)
MAX_BINARY_PREVIEW = 4096
MEMORY_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")

TIME_KEYS = (
    "create_time", "created_at", "createdAt", "created", "creation_time", "createTime",
    "timestamp", "update_time", "updated_at", "updatedAt", "last_modified", "lastModified",
    "time", "date",
)


def status_for(record_state: str) -> str:
    return STATUS_LIVE if record_state == STATE_LIVE else STATUS_POSSIBLY_DELETED


def make_record(
    *,
    source_app: str,
    artifact_type: str,
    record_key: str,
    origin_or_url: str,
    content_or_value: str,
    event_time_utc: str,
    source_file: str,
    source_file_sha256: str,
    source_location: str,
    parser: str,
    record_state: str = STATE_LIVE,
    flags: str = "",
) -> dict[str, str]:
    if record_state not in RECORD_STATES:
        raise ValueError(f"Unknown record state '{record_state}'.")
    record = {
        "source_app": source_app,
        "artifact_type": artifact_type,
        "record_key": str(record_key),
        "origin_or_url": str(origin_or_url or ""),
        "content_or_value": str(content_or_value or ""),
        "event_time_utc": event_time_utc or "",
        "status": status_for(record_state),
        "record_state": record_state,
        "flags": flags,
        "source_file": source_file,
        "source_location": source_location,
        "source_file_sha256": source_file_sha256,
        "parser": parser,
    }
    return {**record, "record_sha256": sha256_canonical(record)}


def sort_key(record: dict[str, str]) -> tuple[str, ...]:
    return (
        record["source_app"],
        record["source_file"],
        record["event_time_utc"],
        record["record_key"],
        record["record_sha256"],
    )


def finalize(records: list[dict[str, str]]) -> list[dict[str, str]]:
    unique = {r["record_sha256"]: r for r in records}
    return sorted(unique.values(), key=sort_key)


def evidence_payload(records: list[dict[str, str]], correlations: list[dict[str, Any]] | None = None,
                     pivot_links: list[dict[str, Any]] | None = None,
                     leveldb_audit: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {"correlations": correlations or [], "leveldb_audit": leveldb_audit or [],
            "pivot_links": pivot_links or [], "records": records}


def evidence_set_hash(records: list[dict[str, str]], correlations: list[dict[str, Any]] | None = None,
                      pivot_links: list[dict[str, Any]] | None = None,
                      leveldb_audit: list[dict[str, Any]] | None = None) -> str:
    return sha256_canonical(evidence_payload(records, correlations, pivot_links, leveldb_audit))


def join_flags(*flags: str) -> str:
    return ";".join(sorted({f for f in flags if f}))


def safe_decode(raw: bytes, encoding: str = "utf-8") -> tuple[str, bool]:
    try:
        return raw.decode(encoding), False
    except UnicodeDecodeError:
        return raw.decode(encoding, errors="replace"), True


def describe_bytes(raw: bytes) -> str:
    preview = raw[:MAX_BINARY_PREVIEW].hex()
    suffix = "" if len(raw) <= MAX_BINARY_PREVIEW else "…"
    return f"<binary {len(raw)} bytes sha256={hashlib.sha256(raw).hexdigest()} hex={preview}{suffix}>"


def _float_value(value: float) -> Any:
    if math.isnan(value) or math.isinf(value):
        return str(value)
    return value


def to_jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return _float_value(value)
    if isinstance(value, (bytes, bytearray)):
        return describe_bytes(bytes(value))
    if isinstance(value, datetime):
        return datetime_to_iso(value)
    if isinstance(value, enum.Enum):
        return value.name
    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]
    if isinstance(value, (set, frozenset)):
        return sorted((to_jsonable(v) for v in value), key=canonical_json)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {f.name: to_jsonable(getattr(value, f.name)) for f in dataclasses.fields(value)}
    return MEMORY_ADDRESS.sub("", str(value))


def value_to_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return canonical_json(to_jsonable(value))


def _as_mapping(value: Any) -> dict | None:
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.lstrip().startswith("{"):
        try:
            parsed = json.loads(value)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def find_event_time(value: Any) -> str:
    mapping = _as_mapping(value)
    if not mapping:
        return ""
    for key in TIME_KEYS:
        if key in mapping:
            converted = guess_to_iso(mapping[key])
            if converted:
                return converted
    return ""
