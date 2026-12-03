import shutil
import sqlite3
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

from core.evidence import join_flags, make_record, safe_decode
from core.discovery import SQLITE_COMPANION_SUFFIXES
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import chrome_to_iso, unix_seconds_to_iso

PARSER = "analyze_sqlite@1.1"
NOT_DECRYPTED = "value_not_decrypted_by_design"
NO_PASSWORD = "password_not_extracted_by_design"


@contextmanager
def working_copy(db_path: Path) -> Iterator[sqlite3.Connection]:
    with tempfile.TemporaryDirectory(prefix="forensic_work_") as tmp:
        target = Path(tmp) / db_path.name
        shutil.copyfile(db_path, target)
        for suffix in SQLITE_COMPANION_SUFFIXES:
            companion = db_path.with_name(db_path.name + suffix)
            if companion.exists():
                shutil.copyfile(companion, target.with_name(target.name + suffix))
        connection = sqlite3.connect(str(target))
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        finally:
            connection.close()


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    rows = connection.execute(f"PRAGMA table_info('{table}')").fetchall()
    return {row["name"].decode("utf-8") if isinstance(row["name"], bytes) else row["name"] for row in rows}


def as_text(value: Any) -> tuple[str, bool]:
    if value is None:
        return "", False
    if isinstance(value, bytes):
        return safe_decode(value)
    return str(value), False


def pick(columns: set[str], wanted: tuple[str, ...]) -> list[str]:
    return [c for c in wanted if c in columns]


def row_location(table: str, rowid: Any, *joined: tuple[str, Any]) -> str:
    parts = [f"table={table} rowid={rowid}"] + [f"joined {name} rowid={value}" for name, value in joined]
    return "; ".join(parts)


def _record(ctx: ParseContext, artifact_type: str, key: str, origin: str, content: str,
            time_utc: str, location: str, *flags: str) -> dict[str, str]:
    return make_record(
        source_app=ctx.app, artifact_type=artifact_type, record_key=key, origin_or_url=origin,
        content_or_value=content, event_time_utc=time_utc, source_file=ctx.main_rel,
        source_file_sha256=ctx.sha_of(ctx.main_rel), source_location=location, parser=PARSER,
        flags=join_flags(*flags),
    )


def history_visits(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT visits.id AS id, urls.id AS url_id, urls.url AS url, urls.title AS title, "
        "visits.visit_time AS visit_time, urls.visit_count AS visit_count "
        "FROM visits JOIN urls ON urls.id = visits.url ORDER BY visits.id"
    ).fetchall()
    records = []
    for row in rows:
        title, replaced = as_text(row["title"])
        url, url_replaced = as_text(row["url"])
        content = f"title={title}; visit_count={row['visit_count']}"
        records.append(_record(ctx, "history_visit", f"visit:{row['id']}", url, content,
                               chrome_to_iso(row["visit_time"]), row_location("visits", row["id"], ("urls", row["url_id"])),
                               "decode_replaced" if replaced or url_replaced else ""))
    return records


def history_orphan_urls(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    rows = conn.execute(
        "SELECT id, url, title, last_visit_time, visit_count, typed_count FROM urls "
        "WHERE id NOT IN (SELECT url FROM visits) ORDER BY id"
    ).fetchall()
    records = []
    for row in rows:
        title, replaced = as_text(row["title"])
        content = f"title={title}; visit_count={row['visit_count']}; typed_count={row['typed_count']}"
        records.append(_record(ctx, "history_url", f"url:{row['id']}", as_text(row["url"])[0], content,
                               chrome_to_iso(row["last_visit_time"]), row_location("urls", row["id"]),
                               "decode_replaced" if replaced else ""))
    return records


def _download_urls(conn: sqlite3.Connection) -> dict[int, str]:
    if not table_columns(conn, "downloads_url_chains"):
        return {}
    rows = conn.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index").fetchall()
    return {row["id"]: as_text(row["url"])[0] for row in rows}


def history_downloads(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    columns = table_columns(conn, "downloads")
    if not columns:
        return []
    wanted = pick(columns, ("id", "target_path", "start_time", "end_time", "total_bytes",
                            "received_bytes", "mime_type", "tab_url", "referrer"))
    chain = _download_urls(conn)
    records = []
    for row in conn.execute(f"SELECT {', '.join(wanted)} FROM downloads ORDER BY id").fetchall():
        data = dict(row)
        url = chain.get(data["id"]) or as_text(data.get("tab_url"))[0]
        content = "; ".join(f"{k}={as_text(data.get(k))[0]}" for k in wanted if k not in ("id", "start_time"))
        content = f"{content}; end_time_utc={chrome_to_iso(data.get('end_time'))}"
        records.append(_record(ctx, "download", f"download:{data['id']}", url, content,
                               chrome_to_iso(data.get("start_time")), row_location("downloads", data["id"])))
    return records


def history_search_terms(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    if not table_columns(conn, "keyword_search_terms"):
        return []
    rows = conn.execute(
        "SELECT k.rowid AS rowid, k.url_id AS url_id, k.term AS term, u.url AS url, "
        "u.last_visit_time AS last_visit_time "
        "FROM keyword_search_terms k LEFT JOIN urls u ON u.id = k.url_id ORDER BY k.url_id, k.term"
    ).fetchall()
    return [
        _record(ctx, "search_term", f"search:{row['url_id']}:{as_text(row['term'])[0]}",
                as_text(row["url"])[0], f"term={as_text(row['term'])[0]}", chrome_to_iso(row["last_visit_time"]),
                row_location("keyword_search_terms", row["rowid"], ("urls", row["url_id"])))
        for row in rows
    ]


def history_records(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    return (history_visits(ctx, conn) + history_orphan_urls(ctx, conn)
            + history_downloads(ctx, conn) + history_search_terms(ctx, conn))


def cookie_records(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    columns = table_columns(conn, "cookies")
    wanted = pick(columns, ("host_key", "name", "path", "creation_utc", "expires_utc",
                            "last_access_utc", "is_secure", "is_httponly"))
    records = []
    for row in conn.execute(f"SELECT rowid AS rowid, {', '.join(wanted)} FROM cookies ORDER BY rowid").fetchall():
        data = dict(row)
        content = (f"name={data.get('name', '')}; path={data.get('path', '')}; "
                   f"expires_utc={chrome_to_iso(data.get('expires_utc'))}; "
                   f"last_access_utc={chrome_to_iso(data.get('last_access_utc'))}; "
                   f"secure={data.get('is_secure', '')}; httponly={data.get('is_httponly', '')}")
        key = f"cookie:{data.get('host_key', '')}|{data.get('name', '')}|{data.get('path', '')}"
        records.append(_record(ctx, "cookie", key, data.get("host_key", ""), content,
                               chrome_to_iso(data.get("creation_utc")), row_location("cookies", data["rowid"]),
                               NOT_DECRYPTED))
    return records


def login_records(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    columns = table_columns(conn, "logins")
    wanted = pick(columns, ("origin_url", "signon_realm", "username_value", "date_created",
                            "date_last_used", "times_used"))
    records = []
    for row in conn.execute(f"SELECT rowid AS rowid, {', '.join(wanted)} FROM logins ORDER BY rowid").fetchall():
        data = dict(row)
        username, replaced = as_text(data.get("username_value"))
        content = (f"username={username}; date_last_used_utc={chrome_to_iso(data.get('date_last_used'))}; "
                   f"times_used={data.get('times_used', '')}")
        key = f"login:{data.get('origin_url', '')}|{username}"
        records.append(_record(ctx, "saved_login", key, data.get("origin_url", ""), content,
                               chrome_to_iso(data.get("date_created")), row_location("logins", data["rowid"]), NO_PASSWORD,
                               "decode_replaced" if replaced else ""))
    return records


def autofill_records(ctx: ParseContext, conn: sqlite3.Connection) -> list[dict]:
    columns = table_columns(conn, "autofill")
    wanted = pick(columns, ("name", "value", "date_created", "date_last_used", "count"))
    records = []
    for row in conn.execute(f"SELECT rowid AS rowid, {', '.join(wanted)} FROM autofill ORDER BY rowid").fetchall():
        data = dict(row)
        name, n_bad = as_text(data.get("name"))
        value, v_bad = as_text(data.get("value"))
        content = (f"field={name}; value={value}; count={data.get('count', '')}; "
                   f"last_used_utc={unix_seconds_to_iso(data.get('date_last_used'))}")
        records.append(_record(ctx, "autofill", f"autofill:{name}|{value}", "", content,
                               unix_seconds_to_iso(data.get("date_created")), row_location("autofill", data["rowid"]),
                               "decode_replaced" if n_bad or v_bad else ""))
    return records


PARSERS: dict[str, tuple[str, Callable[[ParseContext, sqlite3.Connection], list[dict]]]] = {
    "History": ("urls", history_records),
    "Cookies": ("cookies", cookie_records),
    "Login Data": ("logins", login_records),
    "Web Data": ("autofill", autofill_records),
}


def parse_sqlite(ctx: ParseContext) -> ParseOutput:
    required_table, parser = PARSERS[ctx.item["artifact_type"]]
    try:
        with working_copy(ctx.main_path) as conn:
            if not table_columns(conn, required_table):
                return ParseOutput([], [f"{ctx.main_rel}: table '{required_table}' is not present; no records of this type."])
            return ParseOutput(parser(ctx, conn), [])
    except sqlite3.DatabaseError as error:
        return ParseOutput([], [
            f"{ctx.main_rel}: could not be read as SQLite ({error}). The file may be corrupt or still locked; "
            "it was preserved but not parsed."
        ])
