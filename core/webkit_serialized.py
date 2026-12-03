"""Decoders for WebKit binary formats used by Safari storage.

decode_ssv(data)       WebKit SerializedScriptValue (the IndexedDB record value), returned as JSON-ready data.
decode_idb_key(data)   WebKit IndexedDB key encoding (the Records.key column).
decode_origin(data)    the 'origin' file WebKit writes next to each website-data folder.

JavaScript types without a JSON form are kept with a marker: {"$map": [[k, v]...]}, {"$set": [...]},
{"$bytes": hex, "type": name}, {"$bigint": text}, {"$number": "NaN"}, {"$ref": n} for a repeated object.
Dates become ISO-8601 UTC text. Anything unknown raises SsvError so the caller can keep the raw bytes.
"""
import math
import struct
from dataclasses import dataclass
from typing import Any

from core.timeutil import unix_ms_to_iso

TERMINATOR = 0xFFFFFFFF
STRING_POOL = 0xFFFFFFFE
NON_INDEX_PROPERTIES = 0xFFFFFFFD
LATIN1_FLAG = 0x80000000
MAX_DEPTH = 200
VIEW_TYPES = ("DataView", "Int8Array", "Uint8Array", "Uint8ClampedArray", "Int16Array", "Uint16Array",
              "Int32Array", "Uint32Array", "Float32Array", "Float64Array", "BigInt64Array", "BigUint64Array")
SIMPLE_TAGS = {3: None, 4: None, 6: 0, 7: 1, 8: False, 9: True, 17: ""}
TAG_ARRAY, TAG_OBJECT, TAG_INT, TAG_DOUBLE, TAG_DATE = 1, 2, 5, 10, 11
TAG_STRING, TAG_REFERENCE, TAG_BUFFER, TAG_VIEW = 16, 19, 21, 22
TAG_TRUE_OBJECT, TAG_FALSE_OBJECT, TAG_STRING_OBJECT, TAG_EMPTY_STRING_OBJECT = 24, 25, 26, 27
TAG_NUMBER_OBJECT, TAG_SET, TAG_MAP, TAG_NON_MAP, TAG_NON_SET, TAG_BIGINT = 28, 29, 30, 31, 32, 47
KEY_NUMBER, KEY_DATE, KEY_STRING, KEY_BINARY, KEY_ARRAY = 0x20, 0x40, 0x60, 0x80, 0xA0


class SsvError(ValueError):
    pass


@dataclass
class Reader:
    data: bytes
    pos: int = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.pos + size > len(self.data):
            raise SsvError(f"value ends early at byte {self.pos}")
        chunk = self.data[self.pos:self.pos + size]
        self.pos += size
        return chunk

    def unpack(self, fmt: str) -> Any:
        return struct.unpack("<" + fmt, self.take(struct.calcsize("<" + fmt)))[0]

    def peek_u32(self) -> int:
        return struct.unpack_from("<I", self.data, self.pos)[0] if self.pos + 4 <= len(self.data) else -1


def number_value(value: float) -> Any:
    if math.isnan(value):
        return {"$number": "NaN"}
    if math.isinf(value):
        return {"$number": "Infinity" if value > 0 else "-Infinity"}
    return int(value) if value.is_integer() and abs(value) < 2 ** 53 else value


def date_value(milliseconds: float) -> Any:
    if milliseconds == 0:
        return "1970-01-01T00:00:00Z"
    return unix_ms_to_iso(milliseconds) or {"$date_ms": number_value(milliseconds)}


class SsvDecoder:
    def __init__(self, data: bytes):
        self.reader = Reader(data)
        self.pool: list[str] = []
        self.objects = 0

    def index_for(self, size: int) -> int:
        if size <= 0xFF:
            return self.reader.unpack("B")
        return self.reader.unpack("H") if size <= 0xFFFF else self.reader.unpack("I")

    def string_body(self, length: int) -> str:
        if length & LATIN1_FLAG:
            text = self.reader.take(length & ~LATIN1_FLAG).decode("latin-1")
        else:
            text = self.reader.take(length * 2).decode("utf-16-le", errors="replace")
        if text:
            self.pool.append(text)
        return text

    def string_data(self, length: int | None = None) -> str:
        length = self.reader.unpack("I") if length is None else length
        if length == STRING_POOL:
            index = self.index_for(len(self.pool))
            if index >= len(self.pool):
                raise SsvError(f"string pool index {index} is out of range")
            return self.pool[index]
        return self.string_body(length)

    def properties(self, target: dict, depth: int) -> dict:
        while True:
            length = self.reader.unpack("I")
            if length == TERMINATOR:
                return target
            name = self.string_data(length)
            target[name] = self.value(depth + 1)

    def array(self, depth: int) -> Any:
        self.objects += 1
        size = self.reader.unpack("I")
        items: dict[int, Any] = {}
        while (index := self.reader.unpack("I")) != TERMINATOR:
            items[index] = self.value(depth + 1)
        if self.reader.peek_u32() == NON_INDEX_PROPERTIES:
            self.reader.take(4)
        named = self.properties({}, depth)
        values = [items.get(i) for i in range(size)] if size <= max(len(items) * 4, 1024) else items
        return {"$array": values, **named} if named else values

    def keyed_collection(self, depth: int, end_tag: int, is_map: bool) -> dict:
        self.objects += 1
        entries: list[Any] = []
        while (tag := self.reader.unpack("B")) != end_tag:
            first = self.value_for_tag(tag, depth + 1)
            entries.append([first, self.value(depth + 1)] if is_map else first)
        named = self.properties({}, depth)
        return {"$map" if is_map else "$set": entries, **named}

    def array_buffer(self) -> dict:
        self.objects += 1
        size = self.reader.unpack("Q")
        return {"$bytes": self.reader.take(size).hex(), "type": "ArrayBuffer"}

    def array_view(self, depth: int) -> dict:
        self.objects += 1
        subtag = self.reader.unpack("B")
        offset, length = self.reader.unpack("Q"), self.reader.unpack("Q")
        buffer = self.value(depth + 1)
        raw = bytes.fromhex(buffer["$bytes"]) if isinstance(buffer, dict) and "$bytes" in buffer else b""
        name = VIEW_TYPES[subtag] if subtag < len(VIEW_TYPES) else f"view_{subtag}"
        return {"$bytes": raw[offset:offset + length].hex(), "type": name}

    def bigint(self) -> dict:
        negative = self.reader.unpack("B")
        words = [self.reader.unpack("Q") for _ in range(self.reader.unpack("I"))]
        number = sum(word << (64 * i) for i, word in enumerate(words))
        return {"$bigint": str(-number if negative else number)}

    def boxed(self, value: Any) -> Any:
        self.objects += 1
        return value

    def reference(self) -> dict:
        return {"$ref": self.index_for(self.objects)}

    def value_for_tag(self, tag: int, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise SsvError("value is nested too deeply")
        if tag in SIMPLE_TAGS:
            return SIMPLE_TAGS[tag]
        handlers = {
            TAG_INT: lambda: self.reader.unpack("i"),
            TAG_DOUBLE: lambda: number_value(self.reader.unpack("d")),
            TAG_DATE: lambda: date_value(self.reader.unpack("d")),
            TAG_STRING: self.string_data,
            TAG_OBJECT: lambda: self.object(depth),
            TAG_ARRAY: lambda: self.array(depth),
            TAG_MAP: lambda: self.keyed_collection(depth, TAG_NON_MAP, True),
            TAG_SET: lambda: self.keyed_collection(depth, TAG_NON_SET, False),
            TAG_BUFFER: self.array_buffer,
            TAG_VIEW: lambda: self.array_view(depth),
            TAG_BIGINT: self.bigint,
            TAG_REFERENCE: self.reference,
            TAG_STRING_OBJECT: lambda: self.boxed(self.string_data()),
            TAG_EMPTY_STRING_OBJECT: lambda: self.boxed(""),
            TAG_NUMBER_OBJECT: lambda: self.boxed(number_value(self.reader.unpack("d"))),
            TAG_TRUE_OBJECT: lambda: self.boxed(True),
            TAG_FALSE_OBJECT: lambda: self.boxed(False),
        }
        if tag not in handlers:
            raise SsvError(f"unsupported value tag {tag} at byte {self.reader.pos - 1}")
        return handlers[tag]()

    def object(self, depth: int) -> dict:
        self.objects += 1
        return self.properties({}, depth)

    def value(self, depth: int = 0) -> Any:
        return self.value_for_tag(self.reader.unpack("B"), depth)


def decode_ssv(data: bytes) -> tuple[int, Any]:
    decoder = SsvDecoder(bytes(data))
    version = decoder.reader.unpack("I")
    value = decoder.value()
    return version, value


def decode_idb_key_part(reader: Reader, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise SsvError("key is nested too deeply")
    kind = reader.unpack("B")
    if kind == KEY_NUMBER:
        return number_value(reader.unpack("d"))
    if kind == KEY_DATE:
        return date_value(reader.unpack("d"))
    if kind == KEY_STRING:
        return reader.take(reader.unpack("I") * 2).decode("utf-16-le", errors="replace")
    if kind == KEY_BINARY:
        return {"$bytes": reader.take(reader.unpack("Q")).hex(), "type": "ArrayBuffer"}
    if kind == KEY_ARRAY:
        return [decode_idb_key_part(reader, depth + 1) for _ in range(reader.unpack("Q"))]
    raise SsvError(f"unsupported key type 0x{kind:02x}")


def decode_idb_key(data: bytes) -> Any:
    reader = Reader(bytes(data))
    if reader.unpack("B") != 0:
        raise SsvError("unknown key encoding version")
    return decode_idb_key_part(reader)


def origin_string(reader: Reader) -> str:
    length = reader.unpack("I")
    if length == TERMINATOR:
        return ""
    is_8bit = reader.unpack("B")
    raw = reader.take(length if is_8bit else length * 2)
    return raw.decode("latin-1") if is_8bit else raw.decode("utf-16-le", errors="replace")


def security_origin(reader: Reader) -> str:
    scheme, host = origin_string(reader), origin_string(reader)
    port = reader.unpack("H") if reader.unpack("B") else None
    return f"{scheme}://{host}" + (f":{port}" if port else "")


def decode_origin(data: bytes) -> tuple[str, str]:
    reader = Reader(bytes(data))
    top = security_origin(reader)
    frame = security_origin(reader) if reader.pos < len(reader.data) else top
    return top, frame
