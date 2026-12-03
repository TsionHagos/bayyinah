"""Safari cache: the WebKit network cache (WebKitCache/Version N/Records) and the older NSURLCache Cache.db.

A network cache record holds the cache key (partition, type, URL), the stored HTTP response (URL, MIME type,
status, header pairs) and, for small bodies, the body itself at the end of the file. Larger bodies sit in a
sibling '<record>-blob' file. The layout is undocumented, so it is decoded best-effort and every record carries
the 'webkit_cache_best_effort' flag; recognised bodies are carved with the same rules as the Chromium cache.
"""
import sqlite3
import struct
from dataclasses import dataclass
from pathlib import Path

from core.analyze_sqlite import row_location, table_columns, working_copy
from core.carve_cache import MAX_CARVE_BYTES, carve_bytes, header_time
from core.evidence import join_flags, make_record
from core.hashing import canonical_json
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import iso_text_to_iso
from core.webkit_serialized import Reader, SsvError, origin_string

PARSER = "analyze_webkit_cache@1.0"
BEST_EFFORT = "webkit_cache_best_effort"
MAX_HEADERS = 200
BLOB_SUFFIX = "-blob"


@dataclass(frozen=True)
class WebKitResponse:
    partition: str
    url: str
    mime: str
    status: str
    headers: dict[str, str]
    response_offset: int


def read_key(reader: Reader) -> tuple[str, str]:
    reader.unpack("I")
    partition, _kind, url = origin_string(reader), origin_string(reader), origin_string(reader)
    return partition, url


def read_headers(reader: Reader) -> dict[str, str]:
    count = reader.unpack("Q")
    if count > MAX_HEADERS:
        raise SsvError(f"implausible header count {count}")
    headers: dict[str, str] = {}
    for _ in range(count):
        name, value = origin_string(reader), origin_string(reader)
        headers.setdefault(name.lower(), value)
    return headers


def parse_record(data: bytes) -> WebKitResponse:
    reader = Reader(data)
    partition, url = read_key(reader)
    marker = struct.pack("<I", len(url.encode("latin-1", errors="replace"))) + b"\x01" + url.encode("latin-1", "replace")
    start = data.find(marker, reader.pos)
    if not url or start < 0:
        raise SsvError("stored response was not found after the cache key")
    reader.pos = start
    origin_string(reader)
    mime = origin_string(reader)
    reader.unpack("Q")
    origin_string(reader)
    status_text, version = origin_string(reader), origin_string(reader)
    headers = read_headers(reader)
    return WebKitResponse(partition, url, mime, f"{version} {status_text}".strip(), headers, start)


def record_body(path: Path, data: bytes, headers: dict[str, str]) -> tuple[bytes, str]:
    blob = path.with_name(path.name + BLOB_SUFFIX)
    if blob.is_file():
        return blob.read_bytes(), f"body in sibling file {blob.name}"
    length = int(headers.get("content-length", "0") or 0) if headers.get("content-length", "").isdigit() else 0
    if 0 < length <= len(data):
        return data[-length:], f"inline body bytes {len(data) - length}-{len(data)}"
    return b"", "body not found"


def record_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.rglob("*") if p.is_file() and "Records" in p.parts
                  and not p.name.endswith(BLOB_SUFFIX) and p.name != "salt")


def entry_record(ctx: ParseContext, rel: str, response: WebKitResponse, body_note: str) -> dict[str, str]:
    content = (f"status={response.status}; content_type={response.mime}; "
               f"content_length={response.headers.get('content-length', '')}; partition={response.partition}")
    return make_record(
        source_app=ctx.app, artifact_type="cache_entry", record_key=f"webkit_cache:{Path(rel).name}",
        origin_or_url=response.url, content_or_value=content, event_time_utc=header_time(response.headers),
        source_file=rel, source_file_sha256=ctx.sha_of(rel), parser=PARSER, flags=BEST_EFFORT,
        source_location=f"webkit network cache record; response starts at byte {response.response_offset}; {body_note}",
    )


def carved_entry(ctx: ParseContext, rel: str, response: WebKitResponse, body: bytes, body_note: str):
    if ctx.carved_root is None or not body or len(body) > MAX_CARVE_BYTES:
        return None, ""
    carved = carve_bytes(ctx.carved_root, ctx.app, body)
    if carved is None:
        return None, ""
    mime, sha, relative, problem = carved
    content = {"carved_path": relative, "detected_mime": mime, "size": len(body), "sha256": sha,
               "content_type_header": response.mime, "date_header": response.headers.get("date", ""),
               "cache_key": response.url}
    record = make_record(
        source_app=ctx.app, artifact_type="cached_file", record_key=f"carved:{Path(rel).name}",
        origin_or_url=response.url, content_or_value=canonical_json(content),
        event_time_utc=header_time(response.headers), source_file=rel, source_file_sha256=ctx.sha_of(rel),
        source_location=f"webkit network cache record; {body_note}", parser=PARSER, flags=join_flags(BEST_EFFORT),
    )
    return record, problem


def parse_one(ctx: ParseContext, path: Path) -> tuple[list[dict], str]:
    rel = ctx.rel_of(path)
    data = path.read_bytes()
    try:
        response = parse_record(data)
    except (SsvError, struct.error, UnicodeError) as error:
        return [], f"{rel}: not a readable WebKit cache record ({error}); copy preserved."
    body, note = record_body(path, data, response.headers)
    records = [entry_record(ctx, rel, response, note)]
    carved, problem = carved_entry(ctx, rel, response, body, note)
    return records + ([carved] if carved else []), problem


def parse_webkit_cache(ctx: ParseContext) -> ParseOutput:
    records, problems = [], []
    for path in record_files(ctx.main_path):
        found, problem = parse_one(ctx, path)
        records.extend(found)
        if problem:
            problems.append(problem)
    if not records and not problems:
        problems.append(f"{ctx.main_rel}: no WebKit cache records were found.")
    return ParseOutput(records, problems)


def cache_db_record(ctx: ParseContext, row: sqlite3.Row) -> dict[str, str]:
    stamp = str(row["time_stamp"] or "")
    return make_record(
        source_app=ctx.app, artifact_type="cache_entry", record_key=f"cache_db:{row['entry_ID']}",
        origin_or_url=str(row["request_key"] or ""), content_or_value=f"storage_policy={row['storage_policy']}",
        event_time_utc=iso_text_to_iso(stamp.replace(" ", "T") + ("Z" if stamp else "")),
        source_file=ctx.main_rel, source_file_sha256=ctx.sha_of(ctx.main_rel), parser=PARSER,
        source_location=row_location("cfurl_cache_response", row["entry_ID"]), flags=BEST_EFFORT,
    )


def parse_safari_cache_db(ctx: ParseContext) -> ParseOutput:
    try:
        with working_copy(ctx.main_path) as conn:
            if not table_columns(conn, "cfurl_cache_response"):
                return ParseOutput([], [f"{ctx.main_rel}: no cfurl_cache_response table; not a Cache.db."])
            rows = conn.execute("SELECT entry_ID, request_key, time_stamp, storage_policy "
                                "FROM cfurl_cache_response ORDER BY entry_ID").fetchall()
    except sqlite3.DatabaseError as error:
        return ParseOutput([], [f"{ctx.main_rel}: database could not be read ({error}); copy preserved."])
    return ParseOutput([cache_db_record(ctx, row) for row in rows], [])
