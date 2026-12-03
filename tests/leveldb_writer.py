import struct
from pathlib import Path

BLOCK_SIZE = 32768
HEADER_SIZE = 7
FULL_RECORD = 1
CRC_MASK_DELTA = 0xA282EAD8


def _crc32c_table() -> list[int]:
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


CRC_TABLE = _crc32c_table()


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for byte in data:
        crc = CRC_TABLE[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def masked_crc(data: bytes) -> int:
    crc = crc32c(data)
    return ((((crc >> 15) | (crc << 17)) & 0xFFFFFFFF) + CRC_MASK_DELTA) & 0xFFFFFFFF


def varint(number: int) -> bytes:
    out = bytearray()
    while True:
        byte = number & 0x7F
        number >>= 7
        if number:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def batch_payload(seq: int, operations: list[tuple[bytes, bytes | None]]) -> bytes:
    body = bytearray(struct.pack("<QI", seq, len(operations)))
    for key, value in operations:
        if value is None:
            body += b"\x00" + varint(len(key)) + key
        else:
            body += b"\x01" + varint(len(key)) + key + varint(len(value)) + value
    return bytes(body)


def physical_record(payload: bytes) -> bytes:
    checksum = masked_crc(bytes([FULL_RECORD]) + payload)
    return struct.pack("<IHB", checksum, len(payload), FULL_RECORD) + payload


def write_log(path: Path, batches: list[tuple[int, list[tuple[bytes, bytes | None]]]]) -> None:
    out = bytearray()
    for seq, operations in batches:
        record = physical_record(batch_payload(seq, operations))
        remaining = BLOCK_SIZE - (len(out) % BLOCK_SIZE)
        if remaining < len(record):
            out += b"\x00" * remaining
        if len(record) > BLOCK_SIZE:
            raise ValueError("Test batches must fit in one LevelDB block.")
        out += record
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(out))


def local_storage_key(origin: str, key: str) -> bytes:
    return b"_" + origin.encode("latin-1") + b"\x00\x01" + key.encode("latin-1")


def local_storage_value(text: str) -> bytes:
    try:
        return b"\x01" + text.encode("latin-1")
    except UnicodeEncodeError:
        return b"\x00" + text.encode("utf-16-le")


def local_storage_meta(origin: str, chrome_time: int, size: int) -> tuple[bytes, bytes]:
    return b"META:" + origin.encode("latin-1"), b"\x08" + varint(chrome_time) + b"\x10" + varint(size)
