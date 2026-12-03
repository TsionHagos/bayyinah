import json
from dataclasses import dataclass, replace
from typing import Any

from core.ai_adapters import Adapter, Conversation, Turn, adapter_for
from core.evidence import STATE_LIVE, join_flags, make_record, to_jsonable
from core.hashing import canonical_json, sha256_canonical, sha256_text

AI_APPS = ("ChatGPT", "Claude")
AI_ORIGIN_MARKERS = ("chatgpt.com", "chat.openai.com", "claude.ai")
LIST_KEYS = ("conversations", "items", "data", "results")
STATUS_FLAGS = ("superseded_version", "key_deleted")
UNRECOGNIZED = "schema_unrecognized"


@dataclass(frozen=True)
class StoreEntry:
    source_app: str
    artifact_type: str
    record_key: str
    origin: str
    value: Any
    value_text: str
    event_time: str
    state: str
    flags: str
    source_file: str
    source_file_sha256: str
    location: str
    parser: str


def in_ai_scope(entry: StoreEntry) -> bool:
    origin = entry.origin.lower()
    return entry.source_app in AI_APPS or any(marker in origin for marker in AI_ORIGIN_MARKERS)


def decoded_value(entry: StoreEntry) -> Any:
    if isinstance(entry.value, str):
        try:
            return json.loads(entry.value)
        except ValueError:
            return None
    return to_jsonable(entry.value)


def conversation_candidates(obj: Any) -> list[tuple[str, dict]]:
    if adapter_for(obj):
        return [("", obj)]
    if isinstance(obj, list):
        return [(f"[{i}].", item) for i, item in enumerate(obj) if adapter_for(item)]
    if isinstance(obj, dict):
        key = next((k for k in LIST_KEYS if isinstance(obj.get(k), list)), None)
        if key:
            return [(f"{key}[{i}].", item) for i, item in enumerate(obj[key]) if adapter_for(item)]
    return []


def parse_with(adapter: Adapter, candidate: dict, base: str) -> Conversation:
    parsed = adapter.parse(candidate, base)
    if not parsed.conversation_id:
        parsed = replace(parsed, conversation_id=sha256_canonical(candidate)[:16])
    return parsed


def parse_conversations(entry: StoreEntry) -> tuple[list[tuple[str, Conversation]], bool]:
    conversations, failed = [], False
    for base, candidate in conversation_candidates(decoded_value(entry)):
        adapter = adapter_for(candidate)
        try:
            conversations.append((base, parse_with(adapter, candidate, base)))
        except (AttributeError, KeyError, TypeError, ValueError):
            failed = True
    return conversations, failed


def status_flag(entry: StoreEntry) -> str:
    return join_flags(*(f for f in entry.flags.split(";") if f in STATUS_FLAGS))


def chained_parser(entry: StoreEntry, conv: Conversation) -> str:
    return f"{entry.parser} > {conv.adapter}"


def value_location(entry: StoreEntry, path: str) -> str:
    return f"{entry.location}; value path={path or '(whole value)'}"


def conversation_record(entry: StoreEntry, base: str, conv: Conversation) -> dict[str, str]:
    content = {
        "ai": conv.ai, "conversation_id": conv.conversation_id, "title": conv.title, "model": conv.model,
        "created_utc": conv.created_utc, "updated_utc": conv.updated_utc, "turn_count": len(conv.turns),
        "adapter": conv.adapter, "raw_value_sha256": sha256_text(entry.value_text),
        "source_record_key": entry.record_key,
    }
    return make_record(
        source_app=entry.source_app, artifact_type="ai_conversation",
        record_key=f"{conv.ai.lower()}:{conv.conversation_id}|{entry.record_key}", origin_or_url=entry.origin,
        content_or_value=canonical_json(content), event_time_utc=conv.created_utc or entry.event_time,
        source_file=entry.source_file, source_file_sha256=entry.source_file_sha256,
        source_location=value_location(entry, base.rstrip(".")), parser=chained_parser(entry, conv),
        record_state=entry.state, flags=join_flags(status_flag(entry), "partially_parsed" if conv.partial else ""),
    )


def turn_content(conv: Conversation, turn: Turn, number: int, exchange: int) -> dict[str, Any]:
    return {
        "ai": conv.ai, "conversation_id": conv.conversation_id, "title": conv.title, "turn": number,
        "exchange": exchange, "role": turn.role, "model": turn.model, "text": turn.text,
        "attachments": list(turn.attachments), "branch": turn.branch, "message_id": turn.message_id,
    }


def turn_identity(entry: StoreEntry, conv: Conversation, turn: Turn) -> str:
    return canonical_json([entry.source_app, entry.origin, conv.ai, conv.conversation_id, turn.message_id,
                           turn.role, turn.text, list(turn.attachments), turn.branch])


def turn_record(entry: StoreEntry, conv: Conversation, turn: Turn, number: int, exchange: int) -> dict[str, str]:
    return make_record(
        source_app=entry.source_app, artifact_type="ai_turn",
        record_key=f"{conv.ai.lower()}:{conv.conversation_id}|turn={number:04d}|msg={turn.message_id}",
        origin_or_url=entry.origin, content_or_value=canonical_json(turn_content(conv, turn, number, exchange)),
        event_time_utc=turn.time_utc or conv.created_utc or entry.event_time, source_file=entry.source_file,
        source_file_sha256=entry.source_file_sha256, source_location=value_location(entry, turn.location),
        parser=chained_parser(entry, conv), record_state=entry.state,
        flags=join_flags(status_flag(entry), "alternate_branch" if turn.branch == "alternate" else ""),
    )


def turn_candidates(entry: StoreEntry, conv: Conversation) -> list[tuple[str, tuple, dict[str, str]]]:
    candidates, exchange = [], 0
    for number, turn in enumerate(conv.turns, start=1):
        if turn.role in ("User", "Human"):
            exchange += 1
        preference = (entry.state != STATE_LIVE, entry.source_file, entry.record_key, number)
        candidates.append((turn_identity(entry, conv, turn), preference,
                           turn_record(entry, conv, turn, number, exchange)))
    return candidates


def raw_record(entry: StoreEntry, unrecognized: bool) -> dict[str, str]:
    return make_record(
        source_app=entry.source_app, artifact_type=entry.artifact_type, record_key=entry.record_key,
        origin_or_url=entry.origin, content_or_value=entry.value_text, event_time_utc=entry.event_time,
        source_file=entry.source_file, source_file_sha256=entry.source_file_sha256, source_location=entry.location,
        parser=entry.parser, record_state=entry.state,
        flags=join_flags(entry.flags, UNRECOGNIZED if unrecognized else ""),
    )


def entries_to_records(entries: list[StoreEntry]) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    best_turns: dict[str, tuple[tuple, dict[str, str]]] = {}
    for entry in entries:
        conversations, failed = parse_conversations(entry)
        if not conversations:
            records.append(raw_record(entry, in_ai_scope(entry) or failed))
            continue
        for base, conv in conversations:
            records.append(conversation_record(entry, base, conv))
            for identity, preference, record in turn_candidates(entry, conv):
                if identity not in best_turns or preference < best_turns[identity][0]:
                    best_turns[identity] = (preference, record)
    return records + [record for _, record in best_turns.values()]
