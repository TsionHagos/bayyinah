"""Rebuild AI conversations from ai_conversation and ai_turn records and export them.

Each conversation is written twice: as structured JSON (thread id, title, created and updated times, ordered
messages with role, text and timestamp, plus the provenance of every message) and as a readable transcript.
"""
import json
import re
from pathlib import Path
from typing import Any

AI_TYPES = ("ai_conversation", "ai_turn")
SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
MAX_NAME = 80


def parsed_content(record: dict[str, str]) -> dict[str, Any]:
    try:
        value = json.loads(record["content_or_value"])
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def conversation_key(record: dict[str, str]) -> tuple[str, str, str]:
    content = parsed_content(record)
    return record["source_app"], str(content.get("ai", "")), str(content.get("conversation_id", ""))


def turn_view(record: dict[str, str]) -> dict[str, Any]:
    content = parsed_content(record)
    return {**content, "time_utc": record["event_time_utc"], "status": record["status"],
            "record_state": record["record_state"], "flags": record["flags"], "source_file": record["source_file"],
            "source_location": record["source_location"], "parser": record["parser"],
            "record_sha256": record["record_sha256"]}


def conversation_header(versions: list[dict[str, str]]) -> dict[str, Any]:
    ordered = sorted(versions, key=lambda r: (r["status"] != "live", r["record_key"]))
    head = parsed_content(ordered[0]) if ordered else {}
    return {**head, "versions": len(versions), "deleted_versions": sum(r["status"] != "live" for r in versions)}


def group_conversations(records: list[dict[str, str]], app: str | None = None) -> dict[tuple, dict[str, list]]:
    groups: dict[tuple, dict[str, list]] = {}
    for record in records:
        if (app is None or record["source_app"] == app) and record["artifact_type"] in AI_TYPES:
            bucket = groups.setdefault(conversation_key(record), {"ai_turn": [], "ai_conversation": []})
            bucket[record["artifact_type"]].append(record)
    return groups


def transcripts(records: list[dict[str, str]], app: str | None = None) -> list[dict[str, Any]]:
    result = []
    for key, bucket in sorted(group_conversations(records, app).items()):
        views = sorted((turn_view(t) for t in bucket["ai_turn"]),
                       key=lambda v: (v.get("turn", 0), v["time_utc"], v["record_sha256"]))
        result.append({"source_app": key[0], "ai": key[1], "conversation_id": key[2],
                       "header": conversation_header(bucket["ai_conversation"]), "turns": views,
                       "sources": sorted(provenance(r) for r in bucket["ai_conversation"])})
    return sorted(result, key=lambda c: (c["header"].get("created_utc", ""), c["source_app"], c["conversation_id"]))


def provenance(record: dict[str, str]) -> tuple[str, str, str, str]:
    return record["source_file"], record["source_location"], record["parser"], record["record_state"]


def message_document(turn: dict[str, Any]) -> dict[str, Any]:
    return {
        "order": turn.get("turn"), "role": turn.get("role", ""), "text": turn.get("text", ""),
        "timestamp_utc": turn["time_utc"], "model": turn.get("model", ""),
        "attachments": turn.get("attachments", []), "branch": turn.get("branch", ""),
        "message_id": turn.get("message_id", ""), "record_state": turn["record_state"],
        "provenance": {"source_file": turn["source_file"], "source_location": turn["source_location"],
                       "parser": turn["parser"], "record_sha256": turn["record_sha256"]},
    }


def conversation_document(conversation: dict[str, Any]) -> dict[str, Any]:
    header = conversation["header"]
    return {
        "source_app": conversation["source_app"], "ai": conversation["ai"],
        "thread_id": conversation["conversation_id"], "title": header.get("title", ""),
        "model": header.get("model", ""), "created_utc": header.get("created_utc", ""),
        "updated_utc": header.get("updated_utc", ""), "adapter": header.get("adapter", ""),
        "stored_versions": header.get("versions", 0), "deleted_versions": header.get("deleted_versions", 0),
        "sources": [dict(zip(("source_file", "source_location", "parser", "record_state"), s, strict=True))
                    for s in conversation["sources"]],
        "messages": [message_document(t) for t in conversation["turns"]],
    }


def attachment_line(item: dict[str, Any]) -> str:
    return f"    [attachment] {item.get('file_name', '')} ({item.get('file_type', '')}, {item.get('file_size')} bytes)"


def transcript_text(document: dict[str, Any]) -> str:
    lines = [f"{document['ai']} conversation {document['thread_id']} (found in {document['source_app']})",
             f"Title:   {document['title'] or '(untitled)'}", f"Model:   {document['model'] or '(not recorded)'}",
             f"Created: {document['created_utc'] or '(unknown)'}   Updated: {document['updated_utc'] or '(unknown)'}",
             f"Parsed by: {document['adapter']}", ""]
    for message in document["messages"]:
        state = "" if message["record_state"] == "live" else f" [{message['record_state']}]"
        lines.append(f"[{message['order']}] {message['timestamp_utc'] or 'time unknown'}  {message['role']}{state}")
        lines += [f"    {line}" for line in message["text"].splitlines() or [""]]
        lines += [attachment_line(a) for a in message["attachments"]]
        lines.append(f"    source: {message['provenance']['source_file']} | {message['provenance']['source_location']}")
        lines.append("")
    return "\n".join(lines)


def file_stem(document: dict[str, Any]) -> str:
    raw = f"{document['source_app']}-{document['ai']}-{document['thread_id']}"
    return SAFE_NAME.sub("_", raw)[:MAX_NAME]


def write_conversations(folder: Path, records: list[dict[str, str]]) -> list[str]:
    target = folder / "conversations"
    written: list[str] = []
    for conversation in transcripts(records):
        document = conversation_document(conversation)
        stem = file_stem(document)
        target.mkdir(exist_ok=True)
        (target / f"{stem}.json").write_text(json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                                             encoding="utf-8")
        (target / f"{stem}.txt").write_text(transcript_text(document) + "\n", encoding="utf-8")
        written += [f"conversations/{stem}.json", f"conversations/{stem}.txt"]
    return written
