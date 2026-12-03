"""Optional standard timeline export for interoperability (feature 17).

Writes the unified timeline in the field shape Timesketch ingests, as both JSON Lines and CSV. This is a separate,
additional output: it never changes the existing evidence outputs or the core evidence-set hash. The export file is
hashed into the chain of custody so the handed-off timeline is itself tamper-evident.

Honest scope:
    - Target: direct ingestion into Timesketch (the three required fields plus useful extras).
    - Plaso: a downstream consumer only. This is not a Plaso storage file and is not an import path into Plaso.
    - CASE/UCO: future work. The tool does not claim CASE/UCO compliance.
"""
import csv
import io
import json
from pathlib import Path
from typing import Any

from core.case import ANALYSIS_FILE, CaseError, load_case, read_json, require_stage, write_json
from core.correlate import build_timeline
from core.custody import append_entries
from core.hashing import sha256_bytes
from core.timeutil import now_utc_iso

MODULE = "timeline_export@1.0"
JSONL_FILE = "exports/timeline.jsonl"
CSV_FILE = "exports/timeline.csv"
SUMMARY_FILE = "logs/timeline_export.json"
EXPORT_TARGET = "Timesketch"
TIMESKETCH_FIELDS = ("message", "datetime", "timestamp_desc")
EXTRA_FIELDS = ("source_app", "artifact_type", "url", "record_sha256", "state")
COLUMNS = TIMESKETCH_FIELDS + EXTRA_FIELDS


def describe_time(record: dict[str, str]) -> str:
    return f"{record['source_app']} {record['artifact_type']} event time"


def build_message(record: dict[str, str]) -> str:
    detail = record.get("content_or_value") or record.get("origin_or_url") or record.get("record_key") or ""
    return f"{record['source_app']} {record['artifact_type']}: {detail}".strip()


def timeline_row(record: dict[str, str]) -> dict[str, str]:
    return {
        "message": build_message(record),
        "datetime": record["event_time_utc"],
        "timestamp_desc": describe_time(record),
        "source_app": record["source_app"],
        "artifact_type": record["artifact_type"],
        "url": record.get("origin_or_url", ""),
        "record_sha256": record["record_sha256"],
        "state": record.get("record_state", ""),
    }


def row_sort_key(row: dict[str, str]) -> tuple[str, str]:
    return (row["datetime"], row["record_sha256"])


def build_rows(records: list[dict[str, str]]) -> list[dict[str, str]]:
    rows = [timeline_row(record) for record in build_timeline(records)]
    return sorted(rows, key=row_sort_key)


def render_jsonl(rows: list[dict[str, str]]) -> bytes:
    lines = [json.dumps({field: row[field] for field in COLUMNS}, sort_keys=True, ensure_ascii=False)
             for row in rows]
    text = "\n".join(lines) + ("\n" if lines else "")
    return text.encode("utf-8")


def render_csv(rows: list[dict[str, str]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(COLUMNS), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow(row)
    return buffer.getvalue().encode("utf-8")


def write_export(case_dir: Path, rows: list[dict[str, str]]) -> tuple[str, str]:
    jsonl_bytes = render_jsonl(rows)
    csv_bytes = render_csv(rows)
    for relative, data in ((JSONL_FILE, jsonl_bytes), (CSV_FILE, csv_bytes)):
        path = case_dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return sha256_bytes(jsonl_bytes), sha256_bytes(csv_bytes)


def run_timeline_export(case_dir: Path, actor: str) -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 4)
    if not (case_dir / ANALYSIS_FILE).exists():
        raise CaseError("Run Stage 4 (Examination and analysis) before exporting the timeline, so there are "
                        "records to export.")
    case = load_case(case_dir)
    records = read_json(case_dir / ANALYSIS_FILE)["records"]
    rows = build_rows(records)
    jsonl_sha256, csv_sha256 = write_export(case_dir, rows)
    document = {
        "exported_utc": now_utc_iso(), "module": MODULE, "examiner": actor, "export_target": EXPORT_TARGET,
        "row_count": len(rows), "fields": list(COLUMNS),
        "jsonl_file": JSONL_FILE, "jsonl_sha256": jsonl_sha256,
        "csv_file": CSV_FILE, "csv_sha256": csv_sha256,
        "excluded_from_evidence_set_hash": True,
        "note": ("Interoperability export for Timesketch ingestion. Plaso is a downstream consumer only, not an "
                 "import path. CASE/UCO is future work; no CASE/UCO compliance is claimed."),
    }
    write_json(case_dir / SUMMARY_FILE, document)
    events = [("TIMELINE_EXPORTED", {"module": MODULE, "export_target": EXPORT_TARGET, "row_count": len(rows),
                                     "jsonl_file": JSONL_FILE, "jsonl_sha256": jsonl_sha256,
                                     "csv_file": CSV_FILE, "csv_sha256": csv_sha256})]
    append_entries(case_dir, case["case_id"], actor, events)
    return document
