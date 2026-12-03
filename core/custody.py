import json
from pathlib import Path
from typing import Any

from core.hashing import canonical_json, sha256_text
from core.timeutil import now_utc_iso

LOG_NAME = "chain_of_custody.jsonl"
GENESIS_HASH = "0" * 64


def log_path(case_dir: Path) -> Path:
    return Path(case_dir) / "logs" / LOG_NAME


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    with open(path, "r", encoding="utf-8") as handle:
        return [line.rstrip("\n") for line in handle if line.strip()]


def read_entries(case_dir: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in _read_lines(log_path(case_dir))]


def append_entries(
    case_dir: Path, case_id: str, actor: str, events: list[tuple[str, dict[str, Any]]]
) -> list[dict[str, Any]]:
    path = log_path(case_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = _read_lines(path)
    previous_hash = sha256_text(lines[-1]) if lines else GENESIS_HASH
    sequence = len(lines)
    written = []
    with open(path, "a", encoding="utf-8") as handle:
        for action, details in events:
            sequence += 1
            entry = {
                "sequence": sequence,
                "time_utc": now_utc_iso(),
                "case_id": case_id,
                "actor": actor,
                "action": action,
                "details": details or {},
                "previous_entry_sha256": previous_hash,
            }
            line = canonical_json(entry)
            handle.write(line + "\n")
            previous_hash = sha256_text(line)
            written.append(entry)
    return written


def append_entry(
    case_dir: Path, case_id: str, actor: str, action: str, details: dict[str, Any] | None = None
) -> dict[str, Any]:
    return append_entries(case_dir, case_id, actor, [(action, details or {})])[0]


def verify_chain(case_dir: Path) -> tuple[bool, str]:
    lines = _read_lines(log_path(case_dir))
    expected = GENESIS_HASH
    for number, line in enumerate(lines, start=1):
        entry = json.loads(line)
        if entry.get("previous_entry_sha256") != expected or entry.get("sequence") != number:
            return False, f"Chain of custody broken at entry {number}."
        expected = sha256_text(line)
    return True, f"All {len(lines)} entries are intact and in order."
