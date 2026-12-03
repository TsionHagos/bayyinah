import csv
import json
import platform
import shutil
from importlib import metadata
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core import HASH_ALGORITHM, TOOL_NAME, TOOL_VERSION
from core.acquire import load_inventory
from core.branding import SHELL_CSS, footer_html, report_nav_html, top_bar_html
from core.case import ACQUISITION_FILE, ANALYSIS_FILE, STAGES, CaseError, load_case, read_json, require_stage
from core.charts import report_charts
from core.conversations import AI_TYPES, parsed_content, transcripts, write_conversations
from core.decrypt import DECRYPTION_FILE, DERIVED_COLUMNS
from core.correlate import PIVOT_COLUMNS, build_timeline
from core.custody import append_entry, log_path, read_entries, verify_chain
from core.evidence import COLUMNS
from core.hashing import sha256_file
from core.identify import APPS
from core.processing_log import log_file
from core.tested_versions import tested_environment
from core.timeline_export import SUMMARY_FILE as TIMELINE_SUMMARY_FILE
from core.timeutil import now_utc_iso, now_utc_stamp
from core.watchlist import HITS_FILE, HIT_COLUMNS

TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
TEMPLATE_NAME = "report.html.j2"
PREVIEW_CHARS = 300
LIBRARIES = ("streamlit", "Jinja2", "ccl_chromium_reader", "ccl_simplesnappy", "Brotli", "zstd")
HASH_METHOD = ("SHA-256 over the canonical JSON object {\"correlations\": [...], \"leveldb_audit\": [...], "
               "\"pivot_links\": [...], \"records\": [...]} taken from evidence.json (records sorted as in "
               "evidence.csv, keys sorted, separators ',' and ':', UTF-8, no case-metadata header).")
AUDIT_COLUMNS = ("source_app", "store", "state", "entry_kind", "origin", "key", "key_hex", "seq", "value_size",
                 "value_sha256", "value_preview", "source_folder", "source_file")
CARVED_TYPE = "cached_file"
OUTPUT_FILES = ("evidence.csv", "evidence.json", "pivot_links.csv", "leveldb_audit.csv", "report.html")

STANDARDS = (
    ("ISO/IEC 27037:2012", "Identify, collect, acquire and preserve digital evidence without altering it",
     "Sources read-only; copies made before examination; SHA-256 before and after each copy", (2, 3)),
    ("ISO/IEC 27042:2015", "Analysis and interpretation documented and repeatable",
     "Deterministic parsing; every record traced to its source file and hash", (4,)),
    ("ISO/IEC 27043:2015", "Follow a defined investigation process model",
     "Five ordered stages; a later stage cannot run before the earlier one completes", (1, 2, 3, 4, 5)),
    ("NIST SP 800-86", "Collection, examination, analysis and reporting as distinct phases",
     "Stages map to the four phases; reporting is a separate final stage", (2, 3, 4, 5)),
    ("ACPO Principles 1–4", "No change to evidence; competent person; audit trail; case officer responsible",
     "Read-only opens; guided actions; append-only chain-of-custody log; case and examiner recorded", (1, 3, 5)),
)

STAGE_ACTIONS = {1: "CASE_OPENED", 2: "IDENTIFICATION_COMPLETE", 3: "ACQUIRED", 4: "ANALYSIS_COMPLETE", 5: "REPORT_GENERATED"}


def library_versions() -> list[dict[str, str]]:
    rows = [{"name": "Python", "version": platform.python_version()},
            {"name": "Platform", "version": platform.platform()}]
    for name in LIBRARIES:
        try:
            rows.append({"name": name, "version": metadata.version(name)})
        except metadata.PackageNotFoundError:
            rows.append({"name": name, "version": "not installed"})
    return rows


def stage_times(entries: list[dict]) -> dict[int, str]:
    times = {}
    for number, action in STAGE_ACTIONS.items():
        matching = [e["time_utc"] for e in entries if e["action"] == action]
        times[number] = matching[-1] if matching else ""
    return times


def standards_rows(times: dict[int, str]) -> list[dict[str, Any]]:
    rows = []
    for name, requires, how, stages in STANDARDS:
        rows.append({
            "name": name, "requires": requires, "how": how,
            "stages": ", ".join(f"{n}. {STAGES[n - 1].name}" for n in stages),
            "satisfied": all(times.get(n) for n in stages if n != 5),
        })
    return rows


def preview(text: str) -> str:
    return text if len(text) <= PREVIEW_CHARS else text[:PREVIEW_CHARS] + " … [full value in evidence.json]"


def findings_by_app(records: list[dict[str, str]]) -> list[dict[str, Any]]:
    result = []
    for app in APPS:
        app_records = [r for r in records if r["source_app"] == app.name]
        plain = [r for r in app_records if r["artifact_type"] not in AI_TYPES]
        types = sorted({r["artifact_type"] for r in plain})
        groups = [{"artifact_type": t, "records": [r for r in plain if r["artifact_type"] == t]} for t in types]
        result.append({"app": app.name, "count": len(app_records), "groups": groups,
                       "transcripts": transcripts(records, app.name)})
    return result


def carved_rows(records: list[dict[str, str]]) -> list[dict[str, Any]]:
    rows = []
    for record in records:
        if record["artifact_type"] == CARVED_TYPE:
            rows.append({**parsed_content(record), "app": record["source_app"], "url": record["origin_or_url"],
                         "time_utc": record["event_time_utc"], "flags": record["flags"]})
    return rows


def audit_summary(audit: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    for row in audit:
        group = groups.setdefault((row["source_app"], row["store"]), {
            "source_app": row["source_app"], "store": row["store"], "live": 0, "superseded": 0, "deleted": 0})
        group[row["state"]] += 1
    return [groups[key] for key in sorted(groups)]


def case_header(case: dict[str, Any], run_time: str) -> dict[str, Any]:
    return {
        "case_id": case["case_id"], "examiner": case["examiner"],
        "evidence_source_label": case["evidence_source_label"], "notes": case.get("notes", ""),
        "tool_name": TOOL_NAME, "tool_version": TOOL_VERSION, "run_time_utc": run_time,
        "case_opened_utc": case.get("opened_utc", ""),
    }


def write_csv(path: Path, records: list[dict[str, str]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(records)


def write_rows_csv(path: Path, columns: tuple[str, ...], rows: list[dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_evidence_json(path: Path, header: dict[str, Any], analysis: dict[str, Any]) -> None:
    document = {
        "case_header": header,
        "evidence": {
            "hash_algorithm": HASH_ALGORITHM, "hash_method": HASH_METHOD,
            "evidence_set_sha256": analysis["evidence_set_sha256"],
            "correlation_window_seconds": analysis["correlation_window_seconds"],
            "record_count": analysis["record_count"], "records": analysis["records"],
            "correlations": analysis["correlations"], "pivot_links": analysis["pivot_links"],
            "leveldb_audit": analysis["leveldb_audit"],
        },
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")


def decryption_summary(case_dir: Path) -> dict[str, Any] | None:
    path = case_dir / DECRYPTION_FILE
    return read_json(path) if path.exists() else None


def hits_summary(case_dir: Path) -> dict[str, Any] | None:
    path = case_dir / HITS_FILE
    return read_json(path) if path.exists() else None


def timeline_export_summary(case_dir: Path) -> dict[str, Any] | None:
    path = case_dir / TIMELINE_SUMMARY_FILE
    return read_json(path) if path.exists() else None


def report_context(case_dir: Path, header: dict[str, Any]) -> dict[str, Any]:
    inventory = load_inventory(case_dir)
    acquisition = read_json(case_dir / ACQUISITION_FILE)
    analysis = read_json(case_dir / ANALYSIS_FILE)
    entries = read_entries(case_dir)
    times = stage_times(entries)
    chain_ok, chain_message = verify_chain(case_dir)
    links = analysis["correlations"]
    linked = {link["browser_record_sha256"] for link in links} | {link["ai_record_sha256"] for link in links}
    hits = hits_summary(case_dir)
    return {
        "charts": report_charts(analysis["records"], hits["hits"] if hits else None),
        "header": header, "standards": standards_rows(times),
        "stages": [{"stage": s, "completed": times.get(s.number, "")} for s in STAGES],
        "inventory": inventory, "acquisition": acquisition, "analysis": analysis,
        "findings": findings_by_app(analysis["records"]), "timeline": build_timeline(analysis["records"]),
        "carved": carved_rows(analysis["records"]),
        "audit_summary": audit_summary(analysis["leveldb_audit"]),
        "audit_not_live": [row for row in analysis["leveldb_audit"] if row["state"] != "live"],
        "window_minutes": analysis["correlation_window_seconds"] // 60,
        "linked": linked, "chain_ok": chain_ok, "chain_message": chain_message,
        "hash_algorithm": HASH_ALGORITHM, "hash_method": HASH_METHOD, "versions": library_versions(),
        "subject_root": inventory["subject_root"], "shell_css": SHELL_CSS,
        "tested": load_case(case_dir).get("tested_environment") or tested_environment(),
        "decryption": decryption_summary(case_dir),
        "hits": hits, "timeline_export": timeline_export_summary(case_dir),
        "top_bar": top_bar_html(report_nav_html(), header["case_id"]),
        "footer": footer_html(header["case_id"], analysis["evidence_set_sha256"]),
    }


def render_html(context: dict[str, Any]) -> str:
    environment = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=select_autoescape(["html", "j2"]))
    environment.filters["preview"] = preview
    return environment.get_template(TEMPLATE_NAME).render(**context)


def new_run_folder(case_dir: Path) -> Path:
    base = case_dir / "reports" / f"run_{now_utc_stamp()}"
    folder, counter = base, 1
    while folder.exists():
        counter += 1
        folder = base.with_name(f"{base.name}_{counter}")
    folder.mkdir(parents=True)
    return folder


def write_derived_decryption(case_dir: Path, folder: Path, header: dict[str, Any]) -> tuple[str, ...]:
    document = decryption_summary(case_dir)
    if document is None:
        return ()
    write_rows_csv(folder / "evidence_decrypted.csv", DERIVED_COLUMNS, document["records"])
    full = {"case_header": header, "decryption": {k: v for k, v in document.items() if k != "records"},
            "records": document["records"]}
    with open(folder / "evidence_decrypted.json", "w", encoding="utf-8") as handle:
        json.dump(full, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")
    return ("evidence_decrypted.csv", "evidence_decrypted.json")


def write_executive_hits(case_dir: Path, folder: Path) -> tuple[str, ...]:
    document = hits_summary(case_dir)
    if document is None:
        return ()
    write_rows_csv(folder / "executive_hits.csv", HIT_COLUMNS, document["hits"])
    return ("executive_hits.csv",)


def generate_report(case_dir: Path, actor: str) -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 5)
    case = load_case(case_dir)
    analysis = read_json(case_dir / ANALYSIS_FILE)
    if "leveldb_audit" not in analysis:
        raise CaseError("This analysis was produced by an earlier version of the tool. "
                        "Re-run Stage 4 (Examination and analysis), then generate the report again.")
    folder = new_run_folder(case_dir)
    header = case_header(case, now_utc_iso())
    write_csv(folder / "evidence.csv", analysis["records"])
    write_evidence_json(folder / "evidence.json", header, analysis)
    write_rows_csv(folder / "pivot_links.csv", PIVOT_COLUMNS, analysis["pivot_links"])
    write_rows_csv(folder / "leveldb_audit.csv", AUDIT_COLUMNS, analysis["leveldb_audit"])
    conversation_files = write_conversations(folder, analysis["records"])
    (folder / "report.html").write_text(render_html(report_context(case_dir, header)), encoding="utf-8")
    if log_file(case_dir).exists():
        shutil.copyfile(log_file(case_dir), folder / "processing_log.txt")
    derived = write_derived_decryption(case_dir, folder, header)
    hits = write_executive_hits(case_dir, folder)
    extra = ("processing_log.txt",) if (folder / "processing_log.txt").exists() else ()
    outputs = {name: sha256_file(folder / name)
               for name in OUTPUT_FILES + extra + derived + hits + tuple(conversation_files)}
    append_entry(case_dir, case["case_id"], actor, "REPORT_GENERATED", {
        "report_folder": str(folder), "output_sha256": outputs,
        "evidence_set_sha256": analysis["evidence_set_sha256"],
        "decrypted_set_sha256": decryption_summary(case_dir)["decrypted_set_sha256"] if derived else "",
    })
    shutil.copyfile(log_path(case_dir), folder / "chain_of_custody.jsonl")
    return {"folder": folder, "outputs": outputs, "evidence_set_sha256": analysis["evidence_set_sha256"]}
