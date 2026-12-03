import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from core import HASH_ALGORITHM, TOOL_NAME, TOOL_VERSION
from core.custody import append_entry
from core.tested_versions import tested_environment
from core.timeutil import now_utc_iso

CASE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CASE_FILE = "case.json"
INVENTORY_FILE = "logs/inventory.json"
ACQUISITION_FILE = "logs/acquisition.json"
ANALYSIS_FILE = "logs/analysis.json"
DEFAULT_WINDOW_MINUTES = 30
MAX_WINDOW_MINUTES = 1440


@dataclass(frozen=True)
class Stage:
    number: int
    name: str
    standards: str
    phase: str


STAGES = (
    Stage(1, "Case setup", "ACPO Principle 4 · ISO/IEC 27043", "Preparation"),
    Stage(2, "Identification", "ISO/IEC 27037 · NIST SP 800-86 collection", "Collection"),
    Stage(3, "Acquisition and preservation", "ISO/IEC 27037 · ACPO Principle 1", "Collection"),
    Stage(4, "Examination and analysis", "ISO/IEC 27042 · NIST SP 800-86 examination and analysis", "Examination / Analysis"),
    Stage(5, "Reporting", "NIST SP 800-86 reporting · ACPO Principle 3", "Reporting"),
)


class CaseError(Exception):
    pass


class StageOrderError(CaseError):
    pass


def read_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True, ensure_ascii=False)
        handle.write("\n")


def validate_case_inputs(case_id: str, examiner: str, source_label: str,
                         window_minutes: int = DEFAULT_WINDOW_MINUTES) -> list[str]:
    problems = []
    if not isinstance(window_minutes, int) or not 1 <= window_minutes <= MAX_WINDOW_MINUTES:
        problems.append(f"Correlation window must be a whole number of minutes from 1 to {MAX_WINDOW_MINUTES}.")
    if not CASE_ID_PATTERN.match(case_id or ""):
        problems.append(
            "Case ID must start with a letter or digit and use only letters, digits, '.', '_' or '-' (max 64)."
        )
    if not (examiner or "").strip():
        problems.append("Examiner name is required (ACPO Principle 4: the responsible person must be recorded).")
    if not (source_label or "").strip():
        problems.append("Evidence source label is required, for example 'Exhibit 01 – MacBook home folder copy'.")
    return problems


def case_dir_for(cases_root: Path, case_id: str) -> Path:
    return Path(cases_root) / case_id


def create_case(cases_root: Path, case_id: str, examiner: str, source_label: str, notes: str = "",
                window_minutes: int = DEFAULT_WINDOW_MINUTES) -> Path:
    problems = validate_case_inputs(case_id, examiner, source_label, window_minutes)
    if problems:
        raise CaseError(" ".join(problems))
    case_dir = case_dir_for(cases_root, case_id)
    if (case_dir / CASE_FILE).exists():
        raise CaseError(f"Case '{case_id}' already exists. Open it from the list instead of creating it again.")
    for folder in ("acquired", "reports", "logs"):
        (case_dir / folder).mkdir(parents=True, exist_ok=True)
    metadata = {
        "case_id": case_id,
        "examiner": examiner.strip(),
        "evidence_source_label": source_label.strip(),
        "notes": (notes or "").strip(),
        "tool_name": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "hash_algorithm": HASH_ALGORITHM,
        "correlation_window_seconds": window_minutes * 60,
        "opened_utc": now_utc_iso(),
        "tested_environment": tested_environment(),
    }
    write_json(case_dir / CASE_FILE, metadata)
    append_entry(case_dir, case_id, metadata["examiner"], "CASE_OPENED", {
        "case_folder": str(case_dir), "evidence_source_label": metadata["evidence_source_label"],
        "tool_version": TOOL_VERSION,
    })
    return case_dir


def correlation_window(case: dict[str, Any]) -> int:
    value = case.get("correlation_window_seconds", DEFAULT_WINDOW_MINUTES * 60)
    return value if isinstance(value, int) and value > 0 else DEFAULT_WINDOW_MINUTES * 60


def load_case(case_dir: Path) -> dict[str, Any]:
    path = Path(case_dir) / CASE_FILE
    if not path.exists():
        raise CaseError(f"No case.json found in {case_dir}. Create the case first.")
    return read_json(path)


def resume_case(case_dir: Path, actor: str) -> dict[str, Any]:
    metadata = load_case(case_dir)
    append_entry(case_dir, metadata["case_id"], actor or metadata["examiner"], "CASE_RESUMED", {
        "case_folder": str(case_dir),
    })
    return metadata


def list_cases(cases_root: Path) -> list[str]:
    root = Path(cases_root)
    if not root.exists():
        return []
    return sorted(p.name for p in root.iterdir() if (p / CASE_FILE).exists())


def _acquisition_has_verified_files(case_dir: Path) -> bool:
    path = case_dir / ACQUISITION_FILE
    if not path.exists():
        return False
    return any(f.get("match") for f in read_json(path).get("files", []))


def _has_report(case_dir: Path) -> bool:
    reports = case_dir / "reports"
    return reports.exists() and any((p / "report.html").exists() for p in reports.iterdir())


def completed_stages(case_dir: Path) -> set[int]:
    case_dir = Path(case_dir)
    checks = {
        1: (case_dir / CASE_FILE).exists(),
        2: (case_dir / INVENTORY_FILE).exists(),
        3: _acquisition_has_verified_files(case_dir),
        4: (case_dir / ANALYSIS_FILE).exists(),
        5: _has_report(case_dir),
    }
    done = set()
    for number in range(1, 6):
        if not checks[number]:
            break
        done.add(number)
    return done


def require_stage(case_dir: Path, stage_number: int) -> None:
    done = completed_stages(case_dir)
    for earlier in range(1, stage_number):
        if earlier not in done:
            needed = STAGES[earlier - 1].name
            wanted = STAGES[stage_number - 1].name
            raise StageOrderError(
                f"'{wanted}' cannot run yet: complete stage {earlier} ({needed}) first. "
                "ISO/IEC 27043 requires the investigation stages to run in order."
            )
