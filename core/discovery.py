import os
from pathlib import Path

SQLITE_COMPANION_SUFFIXES = ("-wal", "-shm", "-journal")
SQLITE_KINDS = ("sqlite", "safari_history", "webkit_local_storage", "webkit_indexeddb", "safari_cache_db")


def relative_to(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def list_files_under(folder: Path) -> list[Path]:
    found = []
    for current, dirs, files in os.walk(folder, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            candidate = Path(current) / name
            if candidate.is_file() and not candidate.is_symlink():
                found.append(candidate)
    return found


def sqlite_files(db_path: Path) -> list[Path]:
    companions = [db_path.with_name(db_path.name + s) for s in SQLITE_COMPANION_SUFFIXES]
    return [db_path] + [c for c in companions if c.is_file()]


def make_item(app: str, profile: str, artifact_type: str, kind: str, path: Path, files: list[Path],
              root: Path, **extra: str) -> dict:
    rel = relative_to(path, root)
    return {
        "item_id": f"{app}|{rel}",
        "app": app,
        "profile": profile,
        "artifact_type": artifact_type,
        "kind": kind,
        "relative_path": rel,
        "file_paths": [relative_to(f, root) for f in files],
        **extra,
    }


def is_file(path: Path) -> bool:
    try:
        return path.is_file()
    except OSError:
        return False


def is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False
