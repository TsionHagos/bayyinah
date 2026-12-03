"""Discovery for the macOS-native sources: Safari (WebKit) and the native ChatGPT app (com.openai.chat).

Safari keeps data in two places, and both are checked: the classic ~/Library/Safari tree and the sandbox
container ~/Library/Containers/com.apple.Safari/Data/Library. macOS protects both with Full Disk Access.
"""
import os
from pathlib import Path

from core.discovery import is_dir, is_file, list_files_under, make_item, relative_to, sqlite_files

SAFARI = "Safari"
CHATGPT = "ChatGPT"
CONTAINER = "Library/Containers/com.apple.Safari/Data/Library"
SAFARI_DATA_DIRS = ("Library/Safari", f"{CONTAINER}/Safari")
SAFARI_PLISTS = (("Bookmarks", "Bookmarks.plist"), ("Last Session", "LastSession.plist"),
                 ("Top Sites", "TopSites.plist"))
SAFARI_COOKIES = ("Library/Cookies/Cookies.binarycookies", f"{CONTAINER}/Cookies/Cookies.binarycookies")
SAFARI_STORAGE = ("Library/Safari/LocalStorage", "Library/Safari/Databases",
                  "Library/WebKit/com.apple.Safari/WebsiteData", f"{CONTAINER}/WebKit/WebsiteData")
SAFARI_CACHES = ("Library/Caches/com.apple.Safari", f"{CONTAINER}/Caches/com.apple.Safari")
SAFARI_PROTECTED = ("Library/Safari", "Library/Containers/com.apple.Safari", "Library/Cookies")
SAFARI_TYPES = ("History", "Bookmarks", "Last Session", "Top Sites", "Cookies", "Local Storage", "IndexedDB",
                "Cache")
CHATGPT_NATIVE_DIRS = ("Library/Application Support/com.openai.chat", "Library/Containers/com.openai.chat",
                       "Library/Group Containers/group.com.openai.chat", "Library/Caches/com.openai.chat",
                       "Library/HTTPStorages/com.openai.chat")
NATIVE_TYPE = "Native app data"
WEBKIT_CACHE_DIRS = ("WebKitCache", "NetworkCache")
FDA_HINT = ("exists but macOS refused to list it. Safari data is protected: grant Full Disk Access to the "
            "terminal or app running this tool (System Settings > Privacy & Security > Full Disk Access), "
            "or work from a readable copy. Privileges were not elevated.")


def safari_history_items(root: Path) -> list[dict]:
    items = []
    for folder in SAFARI_DATA_DIRS:
        db = root / folder / "History.db"
        if is_file(db):
            items.append(make_item(SAFARI, folder, "History", "safari_history", db, sqlite_files(db), root))
    return items


def safari_plist_items(root: Path) -> list[dict]:
    items = []
    for folder in SAFARI_DATA_DIRS:
        for artifact_type, name in SAFARI_PLISTS:
            path = root / folder / name
            if is_file(path):
                items.append(make_item(SAFARI, folder, artifact_type, "safari_plist", path, [path], root))
    return items


def safari_cookie_items(root: Path) -> list[dict]:
    return [make_item(SAFARI, str(Path(rel).parent), "Cookies", "binarycookies", root / rel, [root / rel], root)
            for rel in SAFARI_COOKIES if is_file(root / rel)]


def origin_file_for(path: Path, depth: int, root: Path) -> str:
    candidate = path.parents[depth] / "origin"
    return relative_to(candidate, root) if is_file(candidate) else ""


def storage_item(base: str, path: Path, root: Path) -> dict | None:
    if path.name.endswith(".localstorage"):
        return make_item(SAFARI, base, "Local Storage", "webkit_local_storage", path, sqlite_files(path), root,
                         origin_relative_path="")
    if path.name == "localstorage.sqlite3":
        origin = origin_file_for(path, 1, root)
        files = sqlite_files(path) + ([root / origin] if origin else [])
        return make_item(SAFARI, base, "Local Storage", "webkit_local_storage", path, files, root,
                         origin_relative_path=origin)
    if path.name == "IndexedDB.sqlite3":
        origin = origin_file_for(path, 2, root)
        files = list_files_under(path.parent) + ([root / origin] if origin else [])
        return make_item(SAFARI, base, "IndexedDB", "webkit_indexeddb", path, files, root,
                         origin_relative_path=origin)
    return None


def safari_storage_items(root: Path) -> list[dict]:
    items = []
    for base in SAFARI_STORAGE:
        folder = root / base
        if not is_dir(folder):
            continue
        for path in list_files_under(folder):
            item = storage_item(base, path, root)
            if item:
                items.append(item)
    return items


def safari_cache_items(root: Path) -> list[dict]:
    items = []
    for base in SAFARI_CACHES:
        folder = root / base
        db = folder / "Cache.db"
        if is_file(db):
            items.append(make_item(SAFARI, base, "Cache", "safari_cache_db", db, sqlite_files(db), root))
        for name in WEBKIT_CACHE_DIRS:
            cache_dir = folder / name
            if is_dir(cache_dir):
                items.append(make_item(SAFARI, base, "Cache", "webkit_cache", cache_dir,
                                       list_files_under(cache_dir), root))
    return items


def chatgpt_native_items(root: Path) -> list[dict]:
    items = []
    for rel in CHATGPT_NATIVE_DIRS:
        folder = root / rel
        if is_dir(folder):
            files = list_files_under(folder)
            if files:
                items.append(make_item(CHATGPT, "native app", NATIVE_TYPE, "native_files", folder, files, root))
    return items


def macos_items(root: Path) -> list[dict]:
    return (safari_history_items(root) + safari_plist_items(root) + safari_cookie_items(root)
            + safari_storage_items(root) + safari_cache_items(root) + chatgpt_native_items(root))


def safari_present(root: Path) -> bool:
    return any(os.path.lexists(root / rel) for rel in SAFARI_DATA_DIRS + (CONTAINER,))


def chatgpt_native_present(root: Path) -> bool:
    return any(is_dir(root / rel) for rel in CHATGPT_NATIVE_DIRS)


def unreadable_folder(root: Path, rel: str) -> dict | None:
    folder = root / rel
    if not os.path.lexists(folder):
        return None
    try:
        os.listdir(folder)
    except PermissionError:
        return {"app": SAFARI, "path": str(folder), "message": f"'{folder}' {FDA_HINT}"}
    except OSError:
        return None
    return None


def access_problems(root: Path) -> list[dict]:
    found = (unreadable_folder(root, rel) for rel in SAFARI_PROTECTED + SAFARI_DATA_DIRS)
    unique = {p["path"]: p for p in found if p}
    return [unique[key] for key in sorted(unique)]
