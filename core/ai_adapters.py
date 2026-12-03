"""Version-aware adapters that turn one stored AI conversation object into a Conversation.

Each adapter has a name, a schema version, a detect() test and a parse() function. The first adapter whose
detect() accepts an object parses it; an object no adapter accepts is left to the caller to keep raw.
"""
from dataclasses import dataclass
from typing import Any, Callable

from core.timeutil import guess_to_iso

SNIPPET_CHARS = 200
CHATGPT_ROLES = {"user": "User", "assistant": "Assistant", "system": "System", "tool": "Tool"}
CLAUDE_ROLES = {"human": "Human", "assistant": "Assistant"}


@dataclass(frozen=True)
class Turn:
    message_id: str
    role: str
    text: str
    model: str
    time_utc: str
    attachments: tuple[dict, ...]
    branch: str
    location: str


@dataclass(frozen=True)
class Conversation:
    ai: str
    conversation_id: str
    title: str
    model: str
    created_utc: str
    updated_utc: str
    turns: tuple[Turn, ...]
    partial: bool
    adapter: str


@dataclass(frozen=True)
class Adapter:
    name: str
    schema_version: str
    detect: Callable[[Any], bool]
    parse: Callable[[dict, str], Conversation]

    @property
    def label(self) -> str:
        return f"{self.name}/v{self.schema_version}"


def text_or_empty(value: Any) -> str:
    return value if isinstance(value, str) else ""


def is_chatgpt(obj: Any) -> bool:
    return isinstance(obj, dict) and isinstance(obj.get("mapping"), dict)


def is_claude(obj: Any) -> bool:
    return isinstance(obj, dict) and isinstance(obj.get("chat_messages"), list)


def chatgpt_part_text(part: Any) -> str:
    if isinstance(part, str):
        return part
    if isinstance(part, dict):
        label = part.get("content_type", "object")
        pointer = text_or_empty(part.get("asset_pointer")) or text_or_empty(part.get("text"))
        return f"[{label} {pointer}]".replace(" ]", "]")
    return ""


def chatgpt_text(content: dict) -> str:
    if content.get("content_type") == "user_editable_context":
        pieces = [("Profile", content.get("user_profile")), ("Instructions", content.get("user_instructions"))]
        return "\n".join(f"{label}: {value}" for label, value in pieces if text_or_empty(value))
    parts = content.get("parts")
    if isinstance(parts, list):
        return "\n".join(t for t in (chatgpt_part_text(p) for p in parts) if t)
    return text_or_empty(content.get("text")) or text_or_empty(content.get("result"))


def chatgpt_role(message: dict, content: dict) -> str:
    if content.get("content_type") == "user_editable_context":
        return "Custom instructions"
    author = message.get("author") if isinstance(message.get("author"), dict) else {}
    role = text_or_empty(author.get("role"))
    return CHATGPT_ROLES.get(role, role.capitalize() or "Unknown")


def chatgpt_turn(message: dict, default_model: str, on_main_path: bool, location: str) -> Turn | None:
    content = message.get("content") if isinstance(message.get("content"), dict) else {}
    text = chatgpt_text(content)
    if not text:
        return None
    role = chatgpt_role(message, content)
    metadata = message.get("metadata") if isinstance(message.get("metadata"), dict) else {}
    model = text_or_empty(metadata.get("model_slug")) or (default_model if role == "Assistant" else "")
    return Turn(
        message_id=str(message.get("id", "")), role=role, text=text, model=model,
        time_utc=guess_to_iso(message.get("create_time")), attachments=(),
        branch="main" if on_main_path else "alternate", location=location,
    )


def chatgpt_main_path(mapping: dict, current: Any) -> set[str]:
    path: set[str] = set()
    while isinstance(current, str) and current in mapping and current not in path:
        path.add(current)
        node = mapping[current]
        current = node.get("parent") if isinstance(node, dict) else None
    return path


def chatgpt_node_order(mapping: dict) -> list[str]:
    roots = sorted(k for k, n in mapping.items()
                   if not isinstance(n, dict) or n.get("parent") not in mapping)
    order: list[str] = []
    seen: set[str] = set()
    stack = list(reversed(roots))
    while stack:
        node_id = stack.pop()
        if node_id in seen:
            continue
        seen.add(node_id)
        order.append(node_id)
        node = mapping.get(node_id)
        children = node.get("children", []) if isinstance(node, dict) else []
        stack.extend(reversed([c for c in children if isinstance(c, str) and c in mapping]))
    return order


def chatgpt_turns(mapping: dict, main_path: set[str], default_model: str, base: str) -> tuple[list[Turn], bool]:
    turns, partial = [], False
    for node_id in chatgpt_node_order(mapping):
        node = mapping[node_id]
        if node is not None and not isinstance(node, dict):
            partial = True
        message = node.get("message") if isinstance(node, dict) else None
        if not isinstance(message, dict):
            continue
        turn = chatgpt_turn(message, default_model, not main_path or node_id in main_path,
                            f"{base}mapping.{node_id}.message")
        if turn:
            turns.append(turn)
    return turns, partial


def parse_chatgpt(obj: dict, base: str) -> Conversation:
    mapping = obj["mapping"]
    default_model = text_or_empty(obj.get("default_model_slug"))
    turns, partial = chatgpt_turns(mapping, chatgpt_main_path(mapping, obj.get("current_node")), default_model, base)
    models = sorted({t.model for t in turns if t.model})
    return Conversation(
        ai="ChatGPT", conversation_id=str(obj.get("conversation_id") or obj.get("id") or ""),
        title=text_or_empty(obj.get("title")), model=default_model or ", ".join(models),
        created_utc=guess_to_iso(obj.get("create_time")), updated_utc=guess_to_iso(obj.get("update_time")),
        turns=tuple(turns), partial=partial, adapter=CHATGPT_MAPPING.label,
    )


def claude_attachment(item: dict) -> dict:
    snippet = text_or_empty(item.get("extracted_content"))[:SNIPPET_CHARS]
    return {
        "file_name": text_or_empty(item.get("file_name")), "file_type": text_or_empty(item.get("file_type")),
        "file_size": item.get("file_size") if isinstance(item.get("file_size"), int) else None,
        "text_snippet": snippet,
    }


def claude_text(message: dict) -> str:
    text = text_or_empty(message.get("text"))
    if text:
        return text
    blocks = message.get("content") if isinstance(message.get("content"), list) else []
    return "\n".join(text_or_empty(b.get("text")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")


def claude_turn(message: dict, model: str, location: str) -> Turn | None:
    attachments = [a for key in ("attachments", "files") for a in (message.get(key) or []) if isinstance(a, dict)]
    text = claude_text(message)
    if not text and not attachments:
        return None
    sender = text_or_empty(message.get("sender"))
    role = CLAUDE_ROLES.get(sender, sender.capitalize() or "Unknown")
    return Turn(
        message_id=str(message.get("uuid") or message.get("id") or ""), role=role, text=text,
        model=model if role == "Assistant" else "", time_utc=guess_to_iso(message.get("created_at")),
        attachments=tuple(claude_attachment(a) for a in attachments), branch="main", location=location,
    )


def claude_order(messages: list) -> list[tuple[int, dict]]:
    indexed = [(m.get("index") if isinstance(m.get("index"), int) else position, position, m)
               for position, m in enumerate(messages) if isinstance(m, dict)]
    return [(position, m) for _, position, m in sorted(indexed, key=lambda t: (t[0], t[1]))]


def parse_claude(obj: dict, base: str) -> Conversation:
    model = text_or_empty(obj.get("model"))
    messages = obj["chat_messages"]
    turns = [claude_turn(m, model, f"{base}chat_messages[{position}]") for position, m in claude_order(messages)]
    return Conversation(
        ai="Claude", conversation_id=str(obj.get("uuid") or obj.get("conversation_uuid") or obj.get("id") or ""),
        title=text_or_empty(obj.get("name")) or text_or_empty(obj.get("title")), model=model,
        created_utc=guess_to_iso(obj.get("created_at")), updated_utc=guess_to_iso(obj.get("updated_at")),
        turns=tuple(t for t in turns if t), partial=any(not isinstance(m, dict) for m in messages),
        adapter=CLAUDE_CHAT_MESSAGES.label,
    )


CHATGPT_MAPPING = Adapter("chatgpt_mapping", "1", is_chatgpt, parse_chatgpt)
CLAUDE_CHAT_MESSAGES = Adapter("claude_chat_messages", "1", is_claude, parse_claude)
ADAPTERS = (CHATGPT_MAPPING, CLAUDE_CHAT_MESSAGES)


def adapter_for(obj: Any) -> Adapter | None:
    return next((adapter for adapter in ADAPTERS if adapter.detect(obj)), None)
