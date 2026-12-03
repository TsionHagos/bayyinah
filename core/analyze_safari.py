"""Safari parsers: History.db, Bookmarks/LastSession/TopSites property lists and Cookies.binarycookies.

Safari stores times as Mac absolute time (seconds since 2001-01-01 UTC); every time is converted to UTC.
History deletions leave rows in history_tombstones; those become records with the 'deleted' state.
"""
import plistlib
import sqlite3
from typing import Any, Iterator

from core.analyze_sqlite import as_text, row_location, table_columns, working_copy
from core.binarycookies import BinaryCookiesError, Cookie, parse_binarycookies
from core.evidence import STATE_DELETED, STATE_LIVE, join_flags, make_record
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import datetime_to_iso, mac_absolute_to_iso

PARSER = "analyze_safari@1.0"
COOKIE_PARSER = "binarycookies@1.0"
SYNCED_ORIGIN = 1
NO_VALUE = "value_not_extracted_by_design"


def safari_record(ctx: ParseContext, artifact_type: str, key: str, origin: str, content: str, time_utc: str,
                  location: str, state: str = STATE_LIVE, flags: str = "", parser: str = PARSER) -> dict[str, str]:
    return make_record(
        source_app=ctx.app, artifact_type=artifact_type, record_key=key, origin_or_url=origin,
        content_or_value=content, event_time_utc=time_utc, source_file=ctx.main_rel,
        source_file_sha256=ctx.sha_of(ctx.main_rel), source_location=location, parser=parser,
        record_state=state, flags=flags,
    )


def column_or_null(columns: set[str], name: str, alias: str) -> str:
    return f"v.{name} AS {alias}" if name in columns else f"NULL AS {alias}"


def safari_visits(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    columns = table_columns(conn, "history_visits")
    extra = ", ".join(column_or_null(columns, name, name) for name in ("load_successful", "redirect_source", "origin"))
    rows = conn.execute(
        f"SELECT v.id AS id, v.visit_time AS visit_time, v.title AS title, {extra}, i.id AS item_id, "
        "i.url AS url, i.visit_count AS visit_count FROM history_visits v "
        "JOIN history_items i ON i.id = v.history_item ORDER BY v.id"
    ).fetchall()
    records = []
    for row in rows:
        title, replaced = as_text(row["title"])
        content = (f"title={title}; visit_count={row['visit_count']}; load_successful={row['load_successful']}; "
                   f"redirect_source={row['redirect_source'] or ''}")
        flags = join_flags("decode_replaced" if replaced else "",
                           "icloud_synced_visit" if row["origin"] == SYNCED_ORIGIN else "")
        records.append(safari_record(ctx, "history_visit", f"visit:{row['id']}", as_text(row["url"])[0], content,
                                     mac_absolute_to_iso(row["visit_time"]),
                                     row_location("history_visits", row["id"], ("history_items", row["item_id"])),
                                     flags=flags))
    return records


def safari_items(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT i.id AS id, i.url AS url, i.visit_count AS visit_count, "
        "(SELECT MAX(visit_time) FROM history_visits WHERE history_item = i.id) AS last_visit "
        "FROM history_items i ORDER BY i.id"
    ).fetchall()
    return [safari_record(ctx, "history_url", f"url:{row['id']}", as_text(row["url"])[0],
                          f"visit_count={row['visit_count']}", mac_absolute_to_iso(row["last_visit"]),
                          row_location("history_items", row["id"])) for row in rows]


def safari_tombstones(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    if not table_columns(conn, "history_tombstones"):
        return []
    rows = conn.execute("SELECT rowid AS rowid, start_time, end_time, url FROM history_tombstones "
                        "ORDER BY rowid").fetchall()
    records = []
    for row in rows:
        start, end = mac_absolute_to_iso(row["start_time"]), mac_absolute_to_iso(row["end_time"])
        content = f"history deleted for range start={start}; end={end}; url={as_text(row['url'])[0] or '(all)'}"
        records.append(safari_record(ctx, "history_tombstone", f"tombstone:{row['rowid']}",
                                     as_text(row["url"])[0], content, end or start,
                                     row_location("history_tombstones", row["rowid"]), STATE_DELETED,
                                     "history_tombstone"))
    return records


def parse_safari_history(ctx: ParseContext) -> ParseOutput:
    try:
        with working_copy(ctx.main_path) as conn:
            if not table_columns(conn, "history_visits"):
                return ParseOutput([], [f"{ctx.main_rel}: no history_visits table; not a Safari History.db."])
            records = safari_visits(ctx, conn) + safari_items(ctx, conn) + safari_tombstones(ctx, conn)
    except sqlite3.DatabaseError as error:
        return ParseOutput([], [f"{ctx.main_rel}: database could not be read ({error}); copy preserved."])
    return ParseOutput(records, [])


def plist_time(value: Any) -> str:
    if hasattr(value, "year"):
        return datetime_to_iso(value)
    return mac_absolute_to_iso(value) if isinstance(value, (int, float)) else ""


def text_of(value: Any) -> str:
    return value if isinstance(value, str) else ""


def walk_bookmarks(node: Any, path: str, folder: str) -> Iterator[tuple[dict, str, str]]:
    if not isinstance(node, dict):
        return
    if node.get("WebBookmarkType") == "WebBookmarkTypeLeaf":
        yield node, path, folder
    title = text_of(node.get("Title"))
    children = node.get("Children") if isinstance(node.get("Children"), list) else []
    for index, child in enumerate(children):
        prefix = f"{path}." if path else ""
        yield from walk_bookmarks(child, f"{prefix}Children[{index}]", f"{folder}/{title}" if title else folder)


def bookmark_records(ctx: ParseContext, data: Any) -> list[dict]:
    records = []
    for node, path, folder in walk_bookmarks(data, "", ""):
        uri = node.get("URIDictionary") if isinstance(node.get("URIDictionary"), dict) else {}
        reading = node.get("ReadingList") if isinstance(node.get("ReadingList"), dict) else None
        kind = "reading_list" if reading is not None else "bookmark"
        content = f"title={text_of(uri.get('title'))}; folder={folder or '/'}"
        if reading is not None:
            content += f"; preview={text_of(reading.get('PreviewText'))}"
        time_utc = plist_time((reading or {}).get("DateAdded"))
        records.append(safari_record(ctx, kind, f"{kind}:{text_of(node.get('WebBookmarkUUID')) or path}",
                                     text_of(node.get("URLString")), content, time_utc, f"plist key path={path}"))
    return records


def session_records(ctx: ParseContext, data: Any) -> list[dict]:
    records = []
    windows = data.get("SessionWindows") if isinstance(data, dict) else None
    for w, window in enumerate(windows if isinstance(windows, list) else []):
        tabs = window.get("TabStates") if isinstance(window, dict) else None
        for t, tab in enumerate(tabs if isinstance(tabs, list) else []):
            if not isinstance(tab, dict):
                continue
            path = f"SessionWindows[{w}].TabStates[{t}]"
            content = f"title={text_of(tab.get('TabTitle'))}; window={w}; tab={t}"
            records.append(safari_record(ctx, "session_tab", f"tab:{w}:{t}", text_of(tab.get("TabURL")), content,
                                         plist_time(tab.get("LastVisitTime")), f"plist key path={path}"))
    return records


def top_site_records(ctx: ParseContext, data: Any) -> list[dict]:
    sites = data.get("TopSites") if isinstance(data, dict) else None
    return [safari_record(ctx, "top_site", f"top_site:{i}", text_of(site.get("TopSiteURLString")),
                          f"title={text_of(site.get('TopSiteTitle'))}; rank={i + 1}", "",
                          f"plist key path=TopSites[{i}]")
            for i, site in enumerate(sites if isinstance(sites, list) else []) if isinstance(site, dict)]


PLIST_READERS = {"Bookmarks": bookmark_records, "Last Session": session_records, "Top Sites": top_site_records}


def parse_safari_plist(ctx: ParseContext) -> ParseOutput:
    try:
        data = plistlib.loads(ctx.main_path.read_bytes())
    except (plistlib.InvalidFileException, ValueError, OSError) as error:
        return ParseOutput([], [f"{ctx.main_rel}: property list could not be read ({error}); copy preserved."])
    reader = PLIST_READERS.get(ctx.item["artifact_type"])
    if reader is None:
        return ParseOutput([], [f"{ctx.main_rel}: no reader for {ctx.item['artifact_type']}."])
    return ParseOutput(reader(ctx, data), [])


def cookie_record(ctx: ParseContext, cookie: Cookie) -> dict[str, str]:
    content = (f"name={cookie.name}; path={cookie.path}; secure={cookie.secure}; httponly={cookie.http_only}; "
               f"expires_utc={cookie.expires_utc}; last_access_utc={cookie.accessed_utc}; "
               f"value_length={cookie.value_length}")
    location = f"page={cookie.page} cookie={cookie.index} file offset={cookie.file_offset}"
    return safari_record(ctx, "cookie", f"cookie:{cookie.domain}|{cookie.name}|{cookie.path}", cookie.domain,
                         content, cookie.created_utc, location, flags=NO_VALUE, parser=COOKIE_PARSER)


def parse_safari_cookies(ctx: ParseContext) -> ParseOutput:
    try:
        cookies, problems = parse_binarycookies(ctx.main_path.read_bytes())
    except (BinaryCookiesError, OSError) as error:
        return ParseOutput([], [f"{ctx.main_rel}: cookie file could not be read ({error}); copy preserved."])
    return ParseOutput([cookie_record(ctx, c) for c in cookies], [f"{ctx.main_rel}: {p}" for p in problems])
