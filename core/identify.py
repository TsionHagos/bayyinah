from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.case import INVENTORY_FILE, load_case, require_stage, write_json
from core.custody import append_entries
from core.discovery import is_dir, is_file, list_files_under, make_item, relative_to, sqlite_files
from core.identify_macos import (
    CHATGPT,
    NATIVE_TYPE,
    SAFARI,
    SAFARI_TYPES,
    access_problems,
    chatgpt_native_present,
    macos_items,
    safari_present,
)
from core.hashing import sha256_file
from core.timeutil import now_utc_iso, unix_seconds_to_iso

ProgressFn = Callable[[int, int, str], None]


@dataclass(frozen=True)
class AppSource:
    name: str
    support_path: str
    cache_path: str
    engine: str = "chromium"


@dataclass(frozen=True)
class ArtifactSpec:
    artifact_type: str
    relative_path: str
    kind: str


APPS = (
    AppSource("Chrome", "Library/Application Support/Google/Chrome", "Library/Caches/Google/Chrome"),
    AppSource("Edge", "Library/Application Support/Microsoft Edge", "Library/Caches/Microsoft Edge"),
    AppSource("ChatGPT", "Library/Application Support/ChatGPT", "Library/Caches/ChatGPT"),
    AppSource("Claude", "Library/Application Support/Claude", "Library/Caches/Claude"),
    AppSource(SAFARI, "Library/Safari", "Library/Caches/com.apple.Safari", "webkit"),
)
CHROMIUM_APPS = tuple(app for app in APPS if app.engine == "chromium")

ARTIFACTS = (
    ArtifactSpec("History", "History", "sqlite"),
    ArtifactSpec("Cookies", "Network/Cookies", "sqlite"),
    ArtifactSpec("Cookies", "Cookies", "sqlite"),
    ArtifactSpec("Login Data", "Login Data", "sqlite"),
    ArtifactSpec("Web Data", "Web Data", "sqlite"),
    ArtifactSpec("Bookmarks", "Bookmarks", "json"),
    ArtifactSpec("Preferences", "Preferences", "json"),
    ArtifactSpec("Local Storage", "Local Storage/leveldb", "leveldb"),
    ArtifactSpec("IndexedDB", "IndexedDB", "indexeddb"),
    ArtifactSpec("Cache", "Cache/Cache_Data", "cache"),
)

ARTIFACT_TYPES = tuple(dict.fromkeys(spec.artifact_type for spec in ARTIFACTS))
APP_ROOT_LABEL = "(app root)"


def profile_roots(base: Path) -> list[tuple[str, Path]]:
    if not is_dir(base):
        return []
    roots = [(APP_ROOT_LABEL, base)]
    default = base / "Default"
    if is_dir(default):
        roots.append(("Default", default))
    others = sorted(p for p in base.glob("Profile *") if is_dir(p))
    roots.extend((p.name, p) for p in others)
    return roots


def _make_item(app: str, profile: str, spec: ArtifactSpec, path: Path, files: list[Path], root: Path,
               **extra: str) -> dict:
    return make_item(app, profile, spec.artifact_type, spec.kind, path, files, root, **extra)


def _indexeddb_items(app: str, profile: str, spec: ArtifactSpec, folder: Path, root: Path) -> list[dict]:
    items = []
    for db_dir in sorted(folder.glob("*.indexeddb.leveldb")):
        if not is_dir(db_dir):
            continue
        blob_dir = db_dir.with_name(db_dir.name.replace(".indexeddb.leveldb", ".indexeddb.blob"))
        files = list_files_under(db_dir) + (list_files_under(blob_dir) if is_dir(blob_dir) else [])
        blob_rel = relative_to(blob_dir, root) if is_dir(blob_dir) else ""
        items.append(_make_item(app, profile, spec, db_dir, files, root, blob_relative_path=blob_rel))
    return items


def items_for_root(app: str, profile: str, folder: Path, root: Path) -> list[dict]:
    items = []
    for spec in ARTIFACTS:
        target = folder / spec.relative_path
        if spec.kind == "sqlite" and is_file(target):
            items.append(_make_item(app, profile, spec, target, sqlite_files(target), root))
        elif spec.kind == "json" and is_file(target):
            items.append(_make_item(app, profile, spec, target, [target], root))
        elif spec.kind in ("leveldb", "cache") and is_dir(target):
            items.append(_make_item(app, profile, spec, target, list_files_under(target), root))
        elif spec.kind == "indexeddb" and is_dir(target):
            items.extend(_indexeddb_items(app, profile, spec, target, root))
    return items


def app_found(root: Path, app: AppSource) -> bool:
    if app.name == SAFARI:
        return safari_present(root)
    native = app.name == CHATGPT and chatgpt_native_present(root)
    return is_dir(root / app.support_path) or native


def discover_items(root: Path) -> tuple[list[dict], list[dict]]:
    items = macos_items(root)
    apps = [{"app": app.name, "base_relative_path": app.support_path, "found": app_found(root, app)}
            for app in APPS]
    for app in CHROMIUM_APPS:
        for base in (root / app.support_path, root / app.cache_path):
            for profile, folder in profile_roots(base):
                items.extend(items_for_root(app.name, profile, folder, root))
    unique = {item["item_id"]: item for item in items}
    return [unique[key] for key in sorted(unique)], apps


def describe_file(root: Path, rel: str) -> dict[str, Any]:
    path = root / rel
    entry: dict[str, Any] = {"relative_path": rel, "size": None, "sha256": "", "mtime_utc": "", "error": ""}
    try:
        stat = path.stat()
        entry["size"] = stat.st_size
        entry["mtime_utc"] = unix_seconds_to_iso(stat.st_mtime)
        entry["sha256"] = sha256_file(path)
    except PermissionError:
        entry["error"] = (
            f"Permission denied: read access is needed to '{path}'. Grant Full Disk Access to the "
            "terminal running this tool, or work from a readable copy. Privileges were not elevated."
        )
    except OSError as error:
        entry["error"] = f"Could not read '{path}': {error.strerror or error}."
    return entry


def hash_items(root: Path, items: list[dict], progress: ProgressFn | None = None) -> list[dict]:
    total = sum(len(item["file_paths"]) for item in items)
    done = 0
    described = []
    for item in items:
        files = []
        for rel in item["file_paths"]:
            files.append(describe_file(root, rel))
            done += 1
            if progress:
                progress(done, total, rel)
        described.append({**item, "files": files})
    return described


def artifact_types_for(app: str) -> tuple[str, ...]:
    if app == SAFARI:
        return SAFARI_TYPES
    return ARTIFACT_TYPES + ((NATIVE_TYPE,) if app == CHATGPT else ())


def missing_artifacts(items: list[dict]) -> list[dict]:
    present = {(item["app"], item["artifact_type"]) for item in items}
    return [
        {"app": app.name, "artifact_type": kind, "status": "not found"}
        for app in APPS for kind in artifact_types_for(app.name) if (app.name, kind) not in present
    ]


def scan(subject_root: Path | str, progress: ProgressFn | None = None) -> dict[str, Any]:
    root = Path(subject_root).expanduser()
    if not root.is_dir():
        raise FileNotFoundError(f"The folder '{root}' does not exist or is not a folder. Choose the subject's home folder copy.")
    root = root.resolve()
    items, apps = discover_items(root)
    hashed = hash_items(root, items, progress)
    return {
        "subject_root": str(root),
        "scanned_utc": now_utc_iso(),
        "apps": apps,
        "items": hashed,
        "not_found": missing_artifacts(hashed),
        "access_problems": access_problems(root),
    }


def _custody_events(inventory: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    events: list[tuple[str, dict[str, Any]]] = []
    for item in inventory["items"]:
        for f in item["files"]:
            action = "SOURCE_UNREADABLE" if f["error"] else "SOURCE_IDENTIFIED"
            events.append((action, {
                "app": item["app"], "artifact_type": item["artifact_type"],
                "path": str(Path(inventory["subject_root"]) / f["relative_path"]),
                "size": f["size"], "sha256": f["sha256"], "mtime_utc": f["mtime_utc"], "error": f["error"],
            }))
    for missing in inventory["not_found"]:
        events.append(("SOURCE_NOT_FOUND", missing))
    for problem in inventory.get("access_problems", []):
        events.append(("SOURCE_ACCESS_DENIED", problem))
    return events


def save_inventory(case_dir: Path, inventory: dict[str, Any], actor: str) -> Path:
    require_stage(case_dir, 2)
    case = load_case(case_dir)
    path = Path(case_dir) / INVENTORY_FILE
    write_json(path, inventory)
    events = _custody_events(inventory)
    events.append(("IDENTIFICATION_COMPLETE", {
        "subject_root": inventory["subject_root"], "items": len(inventory["items"]),
        "files": sum(len(i["files"]) for i in inventory["items"]),
    }))
    append_entries(case_dir, case["case_id"], actor, events)
    return path


def summarise_items(items: list[dict]) -> list[dict[str, Any]]:
    rows = []
    for item in items:
        sizes = [f["size"] or 0 for f in item["files"]]
        rows.append({
            "item_id": item["item_id"], "app": item["app"], "profile": item["profile"],
            "artifact_type": item["artifact_type"], "path": item["relative_path"],
            "files": len(item["files"]), "bytes": sum(sizes),
            "unreadable": sum(1 for f in item["files"] if f["error"]),
        })
    return rows
