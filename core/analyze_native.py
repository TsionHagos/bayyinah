"""Detect-and-preserve parser for native (non-Chromium) app folders, such as the ChatGPT app (com.openai.chat).

Each file becomes one record describing its size, hash and detected format. Content is not interpreted:
the ChatGPT app encrypts its conversation files, and this tool does not decrypt by design.
"""
from pathlib import Path

from core.evidence import join_flags, make_record
from core.hashing import canonical_json
from core.parse_context import ParseContext, ParseOutput

PARSER = "analyze_native@1.0"
NOT_PARSED = "native_format_not_parsed"
SIGNATURES = (
    (b"SQLite format 3\x00", "sqlite"),
    (b"bplist00", "binary plist"),
    (b"<?xml", "xml or xml plist"),
    (b"\x89PNG", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"PK\x03\x04", "zip"),
)
SAMPLE = 64


def detect_format(head: bytes) -> str:
    for magic, label in SIGNATURES:
        if head.startswith(magic):
            return label
    if head.lstrip()[:1] in (b"{", b"["):
        return "json (probably)"
    return "unknown (opaque or encrypted)"


def conversation_store(path: Path) -> bool:
    return path.suffix == ".data" and any(part.startswith("conversations-") for part in path.parts)


def native_record(ctx: ParseContext, path: Path) -> dict[str, str]:
    rel = ctx.rel_of(path)
    with open(path, "rb") as handle:
        head = handle.read(SAMPLE)
    content = {"file": Path(rel).name, "size": path.stat().st_size, "detected_format": detect_format(head)}
    flags = join_flags(NOT_PARSED, "encrypted_conversation_store" if conversation_store(path) else "")
    return make_record(
        source_app=ctx.app, artifact_type="native_app_file", record_key=f"native:{rel}", origin_or_url="",
        content_or_value=canonical_json(content), event_time_utc="", source_file=rel,
        source_file_sha256=ctx.sha_of(rel), source_location="whole file", parser=PARSER, flags=flags,
    )


def parse_native_files(ctx: ParseContext) -> ParseOutput:
    files = sorted(p for p in ctx.main_path.rglob("*") if p.is_file())
    records = [native_record(ctx, path) for path in files]
    encrypted = sum(1 for r in records if "encrypted_conversation_store" in r["flags"])
    note = (f"{ctx.main_rel}: {len(records)} native app file(s) preserved and hashed; their content is not "
            "parsed" + (f", and {encrypted} encrypted conversation file(s) were not decrypted by design." if encrypted
                        else "."))
    return ParseOutput(records, [note] if records else [])
