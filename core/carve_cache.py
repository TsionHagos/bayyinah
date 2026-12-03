import hashlib
import json
import os
import re
import struct
import zlib
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path

from core.evidence import join_flags, make_record
from core.hashing import canonical_json
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import datetime_to_iso

PARSER = "carve_cache@1.1"
SIMPLE_INITIAL_MAGIC = 0xFCFB6D1BA7725C30
SIMPLE_FINAL_MAGIC = 0xF4FA6F45970D41D8
HEADER_SIZE = 24
EOF_SIZE = 24
KEY_SHA256_SIZE = 32
FLAG_HAS_KEY_SHA256 = 2
MAX_CARVE_BYTES = 25 * 1024 * 1024
READ_ONLY_MODE = 0o444
TEXT_SAMPLE = 4096
ENTRY_NAME = re.compile(r"^(?:[0-9a-f]{16}_[01]|f_[0-9a-f]{6})$")
KEY_PREFIX = re.compile(r"^\d+/\d+/")

MAGIC_TYPES = (
    (b"\x89PNG\r\n\x1a\n", "image/png", "png"),
    (b"\xff\xd8\xff", "image/jpeg", "jpg"),
    (b"GIF87a", "image/gif", "gif"),
    (b"GIF89a", "image/gif", "gif"),
    (b"%PDF-", "application/pdf", "pdf"),
    (b"PK\x03\x04", "application/zip", "zip"),
)


class CacheFormatError(ValueError):
    pass


@dataclass(frozen=True)
class CacheEntry:
    name: str
    key: str
    payload: bytes
    headers: dict[str, str]
    stream: str
    offset: int


def read_eof(data: bytes, offset: int) -> tuple[int, int]:
    if offset < 0 or offset + 20 > len(data):
        raise CacheFormatError("end-of-stream record is outside the file")
    magic, flags, _crc, size = struct.unpack_from("<QIII", data, offset)
    if magic != SIMPLE_FINAL_MAGIC:
        raise CacheFormatError("end-of-stream magic number is wrong")
    return flags, size


def read_header(data: bytes) -> str:
    if len(data) < HEADER_SIZE:
        raise CacheFormatError("file is shorter than a Simple Cache header")
    magic, _version, key_length, _key_hash = struct.unpack_from("<QIII", data, 0)
    if magic != SIMPLE_INITIAL_MAGIC or HEADER_SIZE + key_length > len(data):
        raise CacheFormatError("Simple Cache header magic number or key length is wrong")
    return data[HEADER_SIZE:HEADER_SIZE + key_length].decode("latin-1")


def parse_http_headers(stream0: bytes) -> dict[str, str]:
    start = stream0.find(b"HTTP/")
    if start < 0:
        return {}
    headers: dict[str, str] = {}
    for line in stream0[start:].split(b"\x00")[1:]:
        if not line:
            break
        name, _, value = line.decode("latin-1").partition(":")
        if name and value:
            headers.setdefault(name.strip().lower(), value.strip())
    return headers


def parse_stream_0_file(name: str, data: bytes) -> CacheEntry:
    key = read_header(data)
    flags0, size0 = read_eof(data, len(data) - EOF_SIZE)
    stream0_end = len(data) - EOF_SIZE - (KEY_SHA256_SIZE if flags0 & FLAG_HAS_KEY_SHA256 else 0)
    stream0_start = stream0_end - size0
    eof1_offset = stream0_start - EOF_SIZE
    read_eof(data, eof1_offset)
    payload_start = HEADER_SIZE + len(key.encode("latin-1"))
    if eof1_offset < payload_start:
        raise CacheFormatError("stream sizes do not fit inside the file")
    return CacheEntry(name, key, data[payload_start:eof1_offset], parse_http_headers(data[stream0_start:stream0_end]),
                      "1", payload_start)


def parse_stream_2_file(name: str, data: bytes) -> CacheEntry:
    key = read_header(data)
    read_eof(data, len(data) - EOF_SIZE)
    payload_start = HEADER_SIZE + len(key.encode("latin-1"))
    return CacheEntry(name, key, data[payload_start:len(data) - EOF_SIZE], {}, "2", payload_start)


def parse_entry_file(path: Path) -> CacheEntry:
    data = path.read_bytes()
    if path.name.startswith("f_"):
        return CacheEntry(path.name, "", data, {}, "external", 0)
    if path.name.endswith("_1"):
        return parse_stream_2_file(path.name, data)
    return parse_stream_0_file(path.name, data)


def url_from_key(key: str) -> str:
    return key.rsplit(" ", 1)[-1] if " " in key else KEY_PREFIX.sub("", key)


def decode_body(payload: bytes, encoding: str) -> tuple[bytes, str]:
    encoding = encoding.lower()
    try:
        if encoding in ("gzip", "x-gzip"):
            return zlib.decompress(payload, 16 + zlib.MAX_WBITS), ""
        if encoding == "deflate":
            return zlib.decompress(payload), ""
    except zlib.error:
        return payload, "content_encoding_undecodable"
    if encoding and encoding != "identity":
        return payload, f"content_encoding_{encoding}_not_decoded"
    return payload, ""


def detect_text(payload: bytes) -> tuple[str, str] | None:
    if not payload or b"\x00" in payload[:TEXT_SAMPLE]:
        return None
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.lstrip()[:1] in ("{", "["):
        try:
            json.loads(text)
            return "application/json", "json"
        except ValueError:
            pass
    return "text/plain", "txt"


def detect_type(payload: bytes) -> tuple[str, str] | None:
    for magic, mime, ext in MAGIC_TYPES:
        if payload.startswith(magic):
            return mime, ext
    if payload[:4] == b"RIFF" and payload[8:12] == b"WEBP":
        return "image/webp", "webp"
    return detect_text(payload)


def header_time(headers: dict[str, str]) -> str:
    try:
        return datetime_to_iso(parsedate_to_datetime(headers.get("date", "")))
    except (TypeError, ValueError):
        return ""


def store_carved(carved_root: Path, app: str, sha: str, ext: str, payload: bytes) -> tuple[str, str]:
    relative = f"carved/{app}/{sha}.{ext}"
    target = carved_root / app / f"{sha}.{ext}"
    if target.exists():
        if hashlib.sha256(target.read_bytes()).hexdigest() != sha:
            return relative, f"{relative}: an existing carved file has different content; it was not overwritten."
        return relative, ""
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "xb") as handle:
        handle.write(payload)
    os.chmod(target, READ_ONLY_MODE)
    return relative, ""


def carved_record(ctx: ParseContext, entry: CacheEntry, mime: str, relative: str,
                  body: bytes, sha: str, flag: str) -> dict[str, str]:
    content = {
        "carved_path": relative, "detected_mime": mime, "size": len(body), "sha256": sha,
        "content_type_header": entry.headers.get("content-type", ""), "date_header": entry.headers.get("date", ""),
        "content_encoding": entry.headers.get("content-encoding", ""), "stream": entry.stream,
        "cache_key": entry.key,
    }
    source = f"{ctx.main_rel}/{entry.name}"
    return make_record(
        source_app=ctx.app, artifact_type="cached_file", record_key=f"carved:{entry.name}",
        origin_or_url=url_from_key(entry.key), content_or_value=canonical_json(content),
        event_time_utc=header_time(entry.headers), source_file=source,
        source_file_sha256=ctx.sha_of(source), source_location=payload_location(entry), parser=PARSER,
        flags=join_flags(flag),
    )


def payload_location(entry: CacheEntry) -> str:
    end = entry.offset + len(entry.payload)
    return f"simple cache stream {entry.stream}, payload bytes {entry.offset}-{end} (offset-end, decimal)"


def carve_bytes(carved_root: Path, app: str, body: bytes) -> tuple[str, str, str, str] | None:
    detected = detect_type(body)
    if detected is None:
        return None
    sha = hashlib.sha256(body).hexdigest()
    relative, problem = store_carved(carved_root, app, sha, detected[1], body)
    return detected[0], sha, relative, problem


def carve_entry(ctx: ParseContext, carved_root: Path, path: Path) -> tuple[dict | None, str, bool]:
    source = f"{ctx.main_rel}/{path.name}"
    if path.stat().st_size > MAX_CARVE_BYTES:
        return None, f"{source}: skipped, larger than the {MAX_CARVE_BYTES // (1024 * 1024)} MB carving limit.", False
    try:
        entry = parse_entry_file(path)
    except CacheFormatError as error:
        return None, f"{source}: skipped, not a readable cache entry ({error}).", False
    body, flag = decode_body(entry.payload, entry.headers.get("content-encoding", ""))
    if len(body) > MAX_CARVE_BYTES:
        return None, f"{source}: skipped, decoded body is larger than the carving limit.", False
    carved = carve_bytes(carved_root, ctx.app, body)
    if carved is None:
        return None, "", True
    mime, sha, relative, problem = carved
    return carved_record(ctx, entry, mime, relative, body, sha, flag), problem, False


def entry_files(folder: Path) -> list[Path]:
    return sorted(p for p in folder.iterdir() if p.is_file() and ENTRY_NAME.match(p.name))


def carve_cache(ctx: ParseContext) -> ParseOutput:
    if ctx.carved_root is None:
        return ParseOutput([], [f"{ctx.main_rel}: carving skipped because no case folder was given."])
    records, problems, unrecognised = [], [], 0
    for path in entry_files(ctx.main_path):
        record, problem, skipped_type = carve_entry(ctx, ctx.carved_root, path)
        if record:
            records.append(record)
        if problem:
            problems.append(problem)
        unrecognised += int(skipped_type)
    if unrecognised:
        problems.append(f"{ctx.main_rel}: {unrecognised} cache entr(ies) were not carved because their content is "
                        "not PNG, JPEG, GIF, WebP, PDF, ZIP, JSON or plain text (judged by magic bytes).")
    return ParseOutput(records, problems)
