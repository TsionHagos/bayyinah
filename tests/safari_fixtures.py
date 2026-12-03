import plistlib
import shutil
from datetime import datetime, timezone
from pathlib import Path

from tests.fixtures import build_sqlite

WEBKIT_DATA = Path(__file__).resolve().parent / "data" / "webkit"
SAFARI_BASE = "Library/Safari"
SAFARI_CONTAINER = "Library/Containers/com.apple.Safari/Data/Library"
CHATGPT_NATIVE = "Library/Application Support/com.openai.chat"
MAC_EPOCH = 978307200
DELETED_URL = "https://deleted.example.net/"

HISTORY_SCHEMA = [
    "CREATE TABLE history_items (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL UNIQUE, "
    "domain_expansion TEXT NULL, visit_count INTEGER NOT NULL, daily_visit_counts BLOB NOT NULL DEFAULT x'', "
    "should_recompute_derived_visit_counts INTEGER NOT NULL DEFAULT 0, visit_count_score INTEGER NOT NULL DEFAULT 0, "
    "status_code INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE history_visits (id INTEGER PRIMARY KEY AUTOINCREMENT, history_item INTEGER NOT NULL, "
    "visit_time REAL NOT NULL, title TEXT NULL, load_successful BOOLEAN NOT NULL DEFAULT 1, "
    "http_non_get BOOLEAN NOT NULL DEFAULT 0, synthesized BOOLEAN NOT NULL DEFAULT 0, redirect_source INTEGER NULL, "
    "redirect_destination INTEGER NULL, origin INTEGER NOT NULL DEFAULT 0, generation INTEGER NOT NULL DEFAULT 0, "
    "attributes INTEGER NOT NULL DEFAULT 0, score INTEGER NOT NULL DEFAULT 0)",
    "CREATE TABLE history_tombstones (id INTEGER PRIMARY KEY AUTOINCREMENT, start_time REAL NOT NULL, "
    "end_time REAL NOT NULL, url TEXT, generation INTEGER NOT NULL DEFAULT 0)",
]


def mac_time(text: str) -> float:
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp() - MAC_EPOCH


def build_safari_history(path: Path) -> None:
    item = "INSERT INTO history_items (id, url, visit_count) VALUES (?, ?, ?)"
    visit = "INSERT INTO history_visits (id, history_item, visit_time, title, origin) VALUES (?, ?, ?, ?, ?)"
    build_sqlite(path, HISTORY_SCHEMA, [
        (item, (1, "https://claude.ai/chat/c10", 1)),
        (item, (2, "https://example.org/report.pdf", 1)),
        (item, (3, "https://news.example.com/", 1)),
        (visit, (1, 3, mac_time("2026-12-02T09:30:00"), "News front page", 1)),
        (visit, (2, 1, mac_time("2026-12-02T10:00:30"), "IDB chat - Claude", 0)),
        (visit, (3, 2, mac_time("2026-12-02T10:05:00"), "Quarterly report", 0)),
        ("INSERT INTO history_tombstones (start_time, end_time, url) VALUES (?, ?, ?)",
         (mac_time("2026-12-01T00:00:00"), mac_time("2026-12-01T23:59:59"), DELETED_URL)),
    ])


def bookmarks() -> dict:
    leaf = {"WebBookmarkType": "WebBookmarkTypeLeaf", "URLString": "https://claude.ai/",
            "URIDictionary": {"title": "Claude"}, "WebBookmarkUUID": "B-1"}
    reading = {"WebBookmarkType": "WebBookmarkTypeLeaf", "URLString": "https://example.org/report.pdf",
               "URIDictionary": {"title": "Report"}, "WebBookmarkUUID": "R-1",
               "ReadingList": {"DateAdded": datetime(2026, 12, 2, 8, 0, 0), "PreviewText": "Quarterly numbers"}}
    return {"WebBookmarkType": "WebBookmarkTypeList", "Title": "", "Children": [
        {"WebBookmarkType": "WebBookmarkTypeList", "Title": "BookmarksBar", "Children": [leaf]},
        {"WebBookmarkType": "WebBookmarkTypeList", "Title": "com.apple.ReadingList", "Children": [reading]},
    ]}


def build_safari_plists(folder: Path) -> None:
    session = {"SessionVersion": "1.0", "SessionWindows": [{"TabStates": [
        {"TabURL": "https://claude.ai/chat/c10", "TabTitle": "IDB chat", "LastVisitTime": mac_time("2026-12-02T10:02:00")},
        {"TabURL": "https://example.org/report.pdf", "TabTitle": "Report", "SessionState": b"\x00\x01"},
    ]}]}
    top = {"TopSites": [{"TopSiteURLString": "https://claude.ai/", "TopSiteTitle": "Claude"}], "BannedURLStrings": []}
    for name, data in (("Bookmarks.plist", bookmarks()), ("LastSession.plist", session), ("TopSites.plist", top)):
        (folder / name).write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))


def install_webkit_container(root: Path) -> None:
    container = root / SAFARI_CONTAINER
    shutil.copytree(WEBKIT_DATA / "WebsiteData", container / "WebKit" / "WebsiteData")
    shutil.copytree(WEBKIT_DATA / "NetworkCache", container / "Caches" / "com.apple.Safari" / "WebKitCache")
    (container / "Cookies").mkdir(parents=True)
    shutil.copyfile(WEBKIT_DATA / "Cookies.binarycookies", container / "Cookies" / "Cookies.binarycookies")


def build_chatgpt_native(root: Path) -> None:
    folder = root / CHATGPT_NATIVE / "conversations-v3-0000"
    folder.mkdir(parents=True)
    (folder / "0001.data").write_bytes(bytes(range(7, 200, 3)))
    (root / CHATGPT_NATIVE / "settings.plist").write_bytes(plistlib.dumps({"theme": "dark"}, fmt=plistlib.FMT_BINARY))


def build_safari(root: Path) -> None:
    safari = root / SAFARI_BASE
    safari.mkdir(parents=True)
    build_safari_history(safari / "History.db")
    build_safari_plists(safari)
    install_webkit_container(root)
    build_chatgpt_native(root)
