import struct
from pathlib import Path

import pytest

from core.binarycookies import BinaryCookiesError, parse_binarycookies
from core.timeutil import mac_absolute_to_iso
from core.webkit_serialized import SsvError, decode_idb_key, decode_origin, decode_ssv

WEBKIT = Path(__file__).resolve().parent / "data" / "webkit"


def test_mac_absolute_time_conversion():
    assert mac_absolute_to_iso(0) == ""
    assert mac_absolute_to_iso(1) == "2001-01-01T00:00:01Z"
    assert mac_absolute_to_iso(786240000) == "2025-12-01T00:00:00Z"
    assert mac_absolute_to_iso("bad") == "" and mac_absolute_to_iso(None) == ""


def test_binarycookies_metadata_only():
    cookies, problems = parse_binarycookies((WEBKIT / "Cookies.binarycookies").read_bytes())
    assert problems == []
    first, second = cookies
    assert (first.domain, first.name, first.path, first.value_length) == ("claude.ai", "sid", "/", 6)
    assert first.secure and not first.http_only and first.created_utc == "2026-12-02T21:46:14Z"
    assert first.accessed_utc == "2026-12-02T21:46:14Z" and first.file_offset == 32
    assert (second.domain, second.expires_utc, second.page) == (".example.org", "2027-12-28T13:20:00Z", 1)
    assert "abc123" not in repr(cookies)


def test_binarycookies_bad_input():
    with pytest.raises(BinaryCookiesError, match="cook"):
        parse_binarycookies(b"nope")
    with pytest.raises(BinaryCookiesError, match="page table"):
        parse_binarycookies(b"cook" + struct.pack(">I", 50))
    data = b"cook" + struct.pack(">I", 1) + struct.pack(">I", 8) + b"\x00" * 8
    cookies, problems = parse_binarycookies(data)
    assert cookies == [] and "page 0" in problems[0]


def ssv(*parts: bytes) -> bytes:
    return struct.pack("<I", 15) + b"".join(parts)


def latin(text: str) -> bytes:
    return struct.pack("<I", len(text) | 0x80000000) + text.encode("latin-1")


def test_ssv_scalars_strings_and_pool():
    assert decode_ssv(ssv(b"\x05", struct.pack("<i", -7))) == (15, -7)
    assert decode_ssv(ssv(b"\x10", latin("plain string")))[1] == "plain string"
    utf16 = struct.pack("<I", 2) + "中文".encode("utf-16-le")
    assert decode_ssv(ssv(b"\x10", utf16))[1] == "中文"
    pooled = ssv(b"\x02", latin("a"), b"\x10", latin("x"), latin("b"), b"\x10", b"\xfe\xff\xff\xff\x01",
                 b"\xff\xff\xff\xff")
    assert decode_ssv(pooled)[1] == {"a": "x", "b": "x"}
    assert decode_ssv(ssv(b"\x0b", struct.pack("<d", 0)))[1] == "1970-01-01T00:00:00Z"
    assert decode_ssv(ssv(b"\x13\x00"))[1] == {"$ref": 0}


def test_ssv_errors_are_raised_not_hidden():
    with pytest.raises(SsvError, match="unsupported value tag"):
        decode_ssv(ssv(b"\x0c"))
    with pytest.raises(SsvError, match="ends early"):
        decode_ssv(ssv(b"\x10", struct.pack("<I", 0x80000010), b"ab"))
    with pytest.raises(SsvError, match="pool index"):
        decode_ssv(ssv(b"\x10", b"\xfe\xff\xff\xff\x05"))


def test_idb_keys():
    assert decode_idb_key(bytes.fromhex("006003000000630031003000")) == "c10"
    assert decode_idb_key(bytes.fromhex("00200000000000c05840")) == 99
    compound = "00a00200000000000000600800000063006f006d0070006f0075006e006400200000000000000040"
    assert decode_idb_key(bytes.fromhex(compound)) == ["compound", 2]
    assert decode_idb_key(bytes.fromhex("0040000080aa6db77942")) == "2026-01-01T00:00:00Z"
    assert decode_idb_key(bytes.fromhex("0080020000000000000001ff")) == {"$bytes": "01ff", "type": "ArrayBuffer"}
    with pytest.raises(SsvError):
        decode_idb_key(b"\x01\x60")
    with pytest.raises(SsvError, match="key type"):
        decode_idb_key(b"\x00\x99")


def test_origin_file():
    origin = next(WEBKIT.rglob("origin")).read_bytes()
    assert decode_origin(origin) == ("https://claude.ai", "https://claude.ai")
    port = struct.pack("<I", 4) + b"\x01http" + struct.pack("<I", 9) + b"\x01localhost" + b"\x01" + struct.pack("<H", 8080)
    assert decode_origin(port) == ("http://localhost:8080", "http://localhost:8080")
