import os
import subprocess
from pathlib import Path
from typing import Any, Callable

from core.case import ACQUISITION_FILE, INVENTORY_FILE, CaseError, load_case, read_json, require_stage, write_json
from core.custody import append_entries
from core.discovery import SQLITE_KINDS
from core.hashing import CHUNK_SIZE, sha256_file
from core.timeutil import now_utc_iso

ProgressFn = Callable[[int, int, str], None]

PROCESS_NAMES = {
    "Chrome": "Google Chrome",
    "Edge": "Microsoft Edge",
    "ChatGPT": "ChatGPT",
    "Claude": "Claude",
    "Safari": "Safari",
}
READ_ONLY_MODE = 0o444


def load_inventory(case_dir: Path) -> dict[str, Any]:
    path = Path(case_dir) / INVENTORY_FILE
    if not path.exists():
        raise CaseError("No inventory found. Run Identification first.")
    return read_json(path)


def is_live_home(subject_root: str) -> bool:
    return Path(subject_root).resolve() == Path.home().resolve()


def app_is_running(app: str) -> bool:
    name = PROCESS_NAMES.get(app)
    if not name:
        return False
    try:
        result = subprocess.run(["pgrep", "-x", name], capture_output=True, check=False)
    except OSError:
        return False
    return result.returncode == 0


def is_live_companion(file_info: dict) -> bool:
    path = file_info["relative_path"]
    if path.endswith(("-wal", "-shm")):
        return True
    return path.endswith("-journal") and bool(file_info.get("size"))


def _companion_warning(item: dict) -> dict | None:
    if item["kind"] not in SQLITE_KINDS:
        return None
    names = [Path(f["relative_path"]).name for f in item.get("files", []) if is_live_companion(f)]
    if not names:
        return None
    return {
        "item_id": item["item_id"], "level": "warn",
        "message": (
            f"{item['app']} {item['artifact_type']} has companion files ({', '.join(names)}). "
            f"{item['app']} may be running or did not close cleanly. They will be copied with the database "
            "so no committed data is lost. If the app is open, close it and run Identification again."
        ),
    }


def _unreadable_warning(item: dict) -> dict | None:
    bad = [f for f in item.get("files", []) if f["error"]]
    if not bad:
        return None
    return {"item_id": item["item_id"], "level": "warn", "message": bad[0]["error"]}


def _running_block(item: dict) -> dict:
    return {
        "item_id": item["item_id"], "level": "block",
        "message": (
            f"Close {PROCESS_NAMES[item['app']]} and retry — it is running on this Mac, so its databases "
            "are in use and may be locked or still changing. The copy was not forced."
        ),
    }


def precheck(inventory: dict[str, Any], item_ids: list[str]) -> list[dict]:
    selected = [i for i in inventory["items"] if i["item_id"] in set(item_ids)]
    live = is_live_home(inventory["subject_root"])
    running = {app for app in PROCESS_NAMES if live and app_is_running(app)}
    findings = []
    for item in selected:
        if item["app"] in running:
            findings.append(_running_block(item))
        for check in (_companion_warning, _unreadable_warning):
            warning = check(item)
            if warning:
                findings.append(warning)
    return findings


def copy_read_only(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with open(source, "rb") as reader, open(destination, "xb") as writer:
        for chunk in iter(lambda: reader.read(CHUNK_SIZE), b""):
            writer.write(chunk)
    stat = source.stat()
    os.utime(destination, (stat.st_atime, stat.st_mtime))
    os.chmod(destination, READ_ONLY_MODE)


def _base_record(item: dict, file_info: dict) -> dict[str, Any]:
    return {
        "item_id": item["item_id"], "app": item["app"], "artifact_type": item["artifact_type"],
        "relative_path": file_info["relative_path"],
        "acquired_path": f"acquired/{file_info['relative_path']}",
        "size": file_info["size"], "identification_sha256": file_info["sha256"],
        "source_sha256": "", "copy_sha256": "", "match": False,
        "source_unchanged_since_identification": False,
        "status": "failed", "message": "", "time_utc": now_utc_iso(),
    }


def _existing_copy_result(record: dict, destination: Path) -> dict:
    copy_hash = sha256_file(destination)
    if copy_hash == record["source_sha256"]:
        return {**record, "copy_sha256": copy_hash, "match": True, "status": "already acquired",
                "message": "An identical copy was already acquired; it was verified, not overwritten."}
    return {**record, "copy_sha256": copy_hash, "status": "failed",
            "message": "An earlier copy with different content exists. Acquired evidence is never "
                       "overwritten; open a new case to acquire this source again."}


def acquire_file(root: Path, case_dir: Path, item: dict, file_info: dict) -> dict[str, Any]:
    record = _base_record(item, file_info)
    if file_info["error"]:
        return {**record, "message": file_info["error"]}
    source = root / file_info["relative_path"]
    destination = case_dir / record["acquired_path"]
    try:
        source_hash = sha256_file(source)
        record = {**record, "source_sha256": source_hash,
                  "source_unchanged_since_identification": source_hash == file_info["sha256"]}
        if destination.exists():
            return _existing_copy_result(record, destination)
        copy_read_only(source, destination)
        copy_hash = sha256_file(destination)
    except PermissionError:
        message = f"Permission denied reading '{source}'. Read access is needed; privileges were not elevated."
        return {**record, "message": message}
    except OSError as error:
        return {**record, "message": f"Could not copy '{source}': {error.strerror or error}. Close the app and retry."}
    match = copy_hash == source_hash
    return {**record, "copy_sha256": copy_hash, "match": match,
            "status": "acquired" if match else "failed",
            "message": "" if match else "Copy hash differs from source hash; this file is excluded from analysis."}


def _merge_files(previous: list[dict], new: list[dict]) -> list[dict]:
    merged = {f["relative_path"]: f for f in previous}
    for record in new:
        old = merged.get(record["relative_path"])
        if old is None or not old["match"]:
            merged[record["relative_path"]] = record
    return [merged[key] for key in sorted(merged)]


def _merge_items(previous: list[dict], new: list[dict]) -> list[dict]:
    merged = {i["item_id"]: i for i in previous}
    merged.update({i["item_id"]: i for i in new})
    return [merged[key] for key in sorted(merged)]


def _custody_event(record: dict, root: Path, case_dir: Path) -> tuple[str, dict]:
    action = "ACQUISITION_FAILED"
    if record["match"]:
        action = "ALREADY_ACQUIRED_VERIFIED" if record["status"] == "already acquired" else "ACQUIRED"
    return action, {
        "source_path": str(root / record["relative_path"]),
        "destination_path": str(case_dir / record["acquired_path"]),
        "size": record["size"], "identification_sha256": record["identification_sha256"],
        "source_sha256": record["source_sha256"], "copy_sha256": record["copy_sha256"],
        "match": record["match"], "status": record["status"], "message": record["message"],
    }


def acquire(
    case_dir: Path, item_ids: list[str], actor: str, confirmed: bool, progress: ProgressFn | None = None
) -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 3)
    if not confirmed:
        raise CaseError("Acquisition needs your explicit confirmation before any file is copied.")
    case = load_case(case_dir)
    inventory = load_inventory(case_dir)
    root = Path(inventory["subject_root"])
    blocked = {w["item_id"] for w in precheck(inventory, item_ids) if w["level"] == "block"}
    chosen = [i for i in inventory["items"] if i["item_id"] in set(item_ids) and i["item_id"] not in blocked]
    total = sum(len(i["files"]) for i in chosen)
    records, done = [], 0
    for item in chosen:
        for file_info in item["files"]:
            records.append(acquire_file(root, case_dir, item, file_info))
            done += 1
            if progress:
                progress(done, total, file_info["relative_path"])
    item_meta = [{k: v for k, v in i.items() if k != "files"} for i in chosen]
    previous = read_json(case_dir / ACQUISITION_FILE) if (case_dir / ACQUISITION_FILE).exists() else {}
    state = {
        "subject_root": str(root),
        "items": _merge_items(previous.get("items", []), item_meta),
        "files": _merge_files(previous.get("files", []), records),
    }
    write_json(case_dir / ACQUISITION_FILE, state)
    events = [_custody_event(r, root, case_dir) for r in records]
    events += [("ACQUISITION_BLOCKED", {"item_id": item_id}) for item_id in sorted(blocked)]
    append_entries(case_dir, case["case_id"], actor, events)
    return {"records": records, "blocked": sorted(blocked)}
