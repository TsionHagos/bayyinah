import json
from typing import Any, Iterator

from core.evidence import make_record, value_to_text
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import chrome_to_iso, guess_to_iso

PARSER = "analyze_json@1.1"
PREFERENCE_PATHS = (
    "profile.name",
    "profile.created_by_version",
    "profile.creation_time",
    "profile.exit_type",
    "profile.last_engagement_time",
    "download.default_directory",
    "savefile.default_directory",
    "homepage",
    "session.restore_on_startup",
    "intl.accept_languages",
    "google.services.last_username",
    "google.services.last_signed_in_username",
    "extensions.last_chrome_version",
)


def load_json_file(ctx: ParseContext) -> tuple[Any, str]:
    raw = ctx.main_path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text), ""
    except ValueError as error:
        return None, f"{ctx.main_rel}: is not valid JSON ({error}); it was preserved but not parsed."


def _record(ctx: ParseContext, artifact_type: str, key: str, origin: str, content: str, time_utc: str,
            json_path: str) -> dict:
    return make_record(
        source_app=ctx.app, artifact_type=artifact_type, record_key=key, origin_or_url=origin,
        content_or_value=content, event_time_utc=time_utc, source_file=ctx.main_rel,
        source_file_sha256=ctx.sha_of(ctx.main_rel), source_location=f"json path={json_path}", parser=PARSER,
    )


def walk_bookmarks(node: dict, folder: str, path: str) -> Iterator[tuple[dict, str, str]]:
    if node.get("type") == "url":
        yield node, folder, path
    for index, child in enumerate(node.get("children", []) or []):
        if isinstance(child, dict):
            child_folder = f"{folder}/{node.get('name', '')}" if node.get("type") == "folder" else folder
            yield from walk_bookmarks(child, child_folder, f"{path}.children[{index}]")


def bookmark_records(ctx: ParseContext, data: dict) -> list[dict]:
    records = []
    roots = data.get("roots", {}) if isinstance(data, dict) else {}
    for root_name in sorted(roots):
        root = roots[root_name]
        if not isinstance(root, dict):
            continue
        for node, folder, path in walk_bookmarks(root, root_name, f"roots.{root_name}"):
            content = (f"name={node.get('name', '')}; folder={folder}; "
                       f"date_last_used_utc={chrome_to_iso(node.get('date_last_used'))}")
            records.append(_record(ctx, "bookmark", f"bookmark:{node.get('id', '')}", node.get("url", ""),
                                   content, chrome_to_iso(node.get("date_added")), path))
    return records


def lookup(data: dict, dotted: str) -> Any:
    current: Any = data
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return None
        current = current[part]
    return current


def preference_time(path: str, value: Any) -> str:
    if "time" not in path:
        return ""
    return guess_to_iso(value)


def preference_records(ctx: ParseContext, data: dict) -> list[dict]:
    records = []
    for path in PREFERENCE_PATHS:
        value = lookup(data, path)
        if value is not None:
            records.append(_record(ctx, "preference", f"pref:{path}", "", f"{path}={value_to_text(value)}",
                                   preference_time(path, value), path))
    return records + account_records(ctx, data) + extension_records(ctx, data)


def account_records(ctx: ParseContext, data: dict) -> list[dict]:
    accounts = data.get("account_info") or []
    records = []
    for index, account in enumerate(accounts if isinstance(accounts, list) else []):
        if isinstance(account, dict):
            content = f"email={account.get('email', '')}; full_name={account.get('full_name', '')}"
            records.append(_record(ctx, "preference_account", f"account:{index}", "", content, "",
                                   f"account_info[{index}]"))
    return records


def extension_records(ctx: ParseContext, data: dict) -> list[dict]:
    settings = lookup(data, "extensions.settings") or {}
    records = []
    for ext_id in sorted(settings if isinstance(settings, dict) else {}):
        entry = settings[ext_id] if isinstance(settings[ext_id], dict) else {}
        manifest = entry.get("manifest") if isinstance(entry.get("manifest"), dict) else {}
        content = f"name={manifest.get('name', '')}; version={manifest.get('version', '')}; state={entry.get('state', '')}"
        records.append(_record(ctx, "preference_extension", f"extension:{ext_id}", "", content,
                               guess_to_iso(entry.get("install_time") or entry.get("first_install_time")),
                               f"extensions.settings.{ext_id}"))
    return records


def parse_json(ctx: ParseContext) -> ParseOutput:
    data, problem = load_json_file(ctx)
    if problem:
        return ParseOutput([], [problem])
    if not isinstance(data, dict):
        return ParseOutput([], [f"{ctx.main_rel}: unexpected JSON structure; preserved but not parsed."])
    if ctx.item["artifact_type"] == "Bookmarks":
        return ParseOutput(bookmark_records(ctx, data), [])
    return ParseOutput(preference_records(ctx, data), [])
