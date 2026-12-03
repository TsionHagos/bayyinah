"""Human-readable, append-only log of every parse step (logs/processing_log.txt).

Each analysis run adds a header line, one block per parsed item (parser, files, hashes, record counts by
state, parser versions used, notes) and a closing line with the evidence-set hash. Earlier runs are kept.
"""
from collections import Counter
from pathlib import Path
from typing import Any

from core import TOOL_VERSION
from core.timeutil import now_utc_iso

LOG_FILE = "logs/processing_log.txt"


def log_file(case_dir: Path) -> Path:
    return Path(case_dir) / LOG_FILE


def append_lines(case_dir: Path, lines: list[str]) -> None:
    path = log_file(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def run_header(case: dict[str, Any], actor: str, usable: int, excluded: list[dict]) -> list[str]:
    lines = [f"=== Analysis run {now_utc_iso()} | case {case['case_id']} | examiner {actor} | "
             f"tool {TOOL_VERSION} | items to parse {usable} | items excluded {len(excluded)} ==="]
    lines += [f"  excluded {e['item_id']}: {e['reason']} ({', '.join(e['files']) or 'no files'})" for e in excluded]
    return lines


def state_summary(records: list[dict[str, str]]) -> str:
    counts = Counter(r["record_state"] for r in records)
    return f"live {counts['live']}, superseded {counts['superseded']}, deleted {counts['deleted']}"


def item_block(item: dict, parser_name: str, hashes: dict[str, str], records: list[dict[str, str]],
               problems: list[str], audit_rows: int) -> list[str]:
    main_sha = hashes.get(item["relative_path"], "(folder: see per-file hashes)")
    parsers = sorted({r["parser"] for r in records})
    lines = [
        f"[{now_utc_iso()}] item {item['item_id']}",
        f"  step: kind={item['kind']} parser={parser_name} files={len(item['file_paths'])} main_sha256={main_sha}",
        f"  result: {len(records)} record(s) ({state_summary(records)}); audit rows {audit_rows}",
        f"  parser versions: {', '.join(parsers) or '(none)'}",
    ]
    return lines + [f"  note: {p}" for p in problems]


def run_footer(record_count: int, evidence_hash: str) -> list[str]:
    return [f"=== Run finished {now_utc_iso()} | {record_count} record(s) | evidence_set_sha256 {evidence_hash} ===", ""]
