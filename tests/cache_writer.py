import gzip
import hashlib
import struct
from pathlib import Path

INITIAL_MAGIC = 0xFCFB6D1BA7725C30
FINAL_MAGIC = 0xF4FA6F45970D41D8
FLAG_HAS_KEY_SHA256 = 2

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + bytes(range(64))
PDF_BYTES = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
JSON_TEXT = '{"conversation": "cached response", "ok": true}'


def eof_record(flags: int, size: int) -> bytes:
    return struct.pack("<QIIII", FINAL_MAGIC, flags, 0, size, 0)


def http_info(headers: list[str]) -> bytes:
    lines = ["HTTP/1.1 200 OK"] + headers
    return b"\x00" * 8 + ("\x00".join(lines) + "\x00\x00").encode("latin-1")


def simple_entry(key: str, body: bytes, headers: list[str]) -> bytes:
    raw_key = key.encode("latin-1")
    stream0 = http_info(headers)
    return (struct.pack("<QIIII", INITIAL_MAGIC, 5, len(raw_key), 0, 0) + raw_key + body
            + eof_record(0, len(body)) + stream0 + hashlib.sha256(raw_key).digest()
            + eof_record(FLAG_HAS_KEY_SHA256, len(stream0)))


def build_cache(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    date = "Date: Tue, 01 Dec 2026 12:00:30 GMT"
    entries = {
        "00000000000000a1_0": simple_entry("1/0/_dk_app://claude app://claude https://claude.ai/files/diagram.png",
                                           PNG_BYTES, ["Content-Type: image/png", date]),
        "00000000000000a2_0": simple_entry("https://claude.ai/api/conversation.json", gzip.compress(JSON_TEXT.encode(), mtime=0),
                                           ["Content-Type: application/json", "Content-Encoding: gzip", date]),
        "00000000000000a3_0": b"not a cache entry at all",
        "00000000000000a4_0": simple_entry("https://claude.ai/blob", b"\x00\x01\x02\x03binary", [date]),
        "f_000001": PDF_BYTES,
    }
    for name, data in entries.items():
        (folder / name).write_bytes(data)
    (folder / "index").write_bytes(b"\x00" * 24)
