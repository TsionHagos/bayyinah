"""Reader for Safari's Cookies.binarycookies file (metadata only).

File:   b"cook", page count (big-endian u32), page sizes (big-endian u32 each), pages, checksum, footer.
Page:   0x00000100 (big-endian), cookie count (little-endian u32), cookie offsets (u32), 4-byte page footer.
Cookie: little-endian u32 size, unknown, flags, unknown, then offsets to the domain, name, path and value
        strings, 8 unknown bytes, expiry and creation times (doubles, Mac absolute time = seconds since
        2001-01-01 UTC), then NUL-terminated strings, then an optional binary plist with AccessTime.

The cookie value is never returned: only its length is, by design.
"""
import plistlib
import struct
from dataclasses import dataclass

from core.timeutil import mac_absolute_to_iso

MAGIC = b"cook"
PAGE_HEADER = 0x00000100
FLAG_SECURE = 0x1
FLAG_HTTP_ONLY = 0x4
COOKIE_FIXED_SIZE = 56


class BinaryCookiesError(ValueError):
    pass


@dataclass(frozen=True)
class Cookie:
    page: int
    index: int
    file_offset: int
    domain: str
    name: str
    path: str
    value_length: int
    flags: int
    expires_utc: str
    created_utc: str
    accessed_utc: str

    @property
    def secure(self) -> bool:
        return bool(self.flags & FLAG_SECURE)

    @property
    def http_only(self) -> bool:
        return bool(self.flags & FLAG_HTTP_ONLY)


def c_string(blob: bytes, offset: int) -> str:
    if offset <= 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    return blob[offset:end if end >= 0 else len(blob)].decode("utf-8", errors="replace")


def access_time(blob: bytes) -> str:
    start = blob.find(b"bplist00")
    if start < 0:
        return ""
    try:
        data = plistlib.loads(blob[start:])
    except Exception:
        return ""
    return mac_absolute_to_iso(data.get("AccessTime")) if isinstance(data, dict) else ""


def parse_cookie(blob: bytes, page: int, index: int, file_offset: int) -> Cookie:
    if len(blob) < COOKIE_FIXED_SIZE:
        raise BinaryCookiesError(f"cookie {index} on page {page} is shorter than its fixed header")
    flags = struct.unpack_from("<I", blob, 8)[0]
    domain_off, name_off, path_off, value_off = struct.unpack_from("<4I", blob, 16)
    expiry, created = struct.unpack_from("<2d", blob, 40)
    value = c_string(blob, value_off)
    return Cookie(
        page=page, index=index, file_offset=file_offset, domain=c_string(blob, domain_off),
        name=c_string(blob, name_off), path=c_string(blob, path_off), value_length=len(value.encode("utf-8")),
        flags=flags, expires_utc=mac_absolute_to_iso(expiry), created_utc=mac_absolute_to_iso(created),
        accessed_utc=access_time(blob),
    )


def parse_page(page_data: bytes, page: int, page_offset: int) -> list[Cookie]:
    if len(page_data) < 8 or struct.unpack_from(">I", page_data, 0)[0] != PAGE_HEADER:
        raise BinaryCookiesError(f"page {page} does not start with the page header")
    count = struct.unpack_from("<I", page_data, 4)[0]
    if 8 + 4 * count > len(page_data):
        raise BinaryCookiesError(f"page {page} cookie table is larger than the page")
    cookies = []
    for index, offset in enumerate(struct.unpack_from(f"<{count}I", page_data, 8)):
        if offset + 4 > len(page_data):
            raise BinaryCookiesError(f"cookie {index} on page {page} starts outside the page")
        size = struct.unpack_from("<I", page_data, offset)[0]
        cookies.append(parse_cookie(page_data[offset:offset + size], page, index, page_offset + offset))
    return cookies


def page_sizes(data: bytes) -> list[int]:
    if data[:4] != MAGIC:
        raise BinaryCookiesError("file does not start with the 'cook' signature")
    count = struct.unpack_from(">I", data, 4)[0]
    if 8 + 4 * count > len(data):
        raise BinaryCookiesError("page table is larger than the file")
    return list(struct.unpack_from(f">{count}I", data, 8))


def parse_binarycookies(data: bytes) -> tuple[list[Cookie], list[str]]:
    sizes = page_sizes(data)
    offset = 8 + 4 * len(sizes)
    cookies, problems = [], []
    for page, size in enumerate(sizes):
        try:
            cookies.extend(parse_page(data[offset:offset + size], page, offset))
        except (BinaryCookiesError, struct.error) as error:
            problems.append(f"page {page} at byte {offset} could not be read ({error})")
        offset += size
    return cookies, problems
