import bisect
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

AI_DOMAINS = {
    "chatgpt.com": "ChatGPT",
    "chat.openai.com": "ChatGPT",
    "openai.com": "ChatGPT",
    "claude.ai": "Claude",
    "anthropic.com": "Claude",
}
BROWSER_APPS = ("Chrome", "Edge", "Safari")
AI_APPS = ("ChatGPT", "Claude")
BROWSER_EVENT_TYPES = ("history_visit", "history_url", "search_term", "download")
PIVOT_BROWSER_TYPES = ("history_visit", "history_url", "download")
AI_CONVERSATION_TYPES = ("indexeddb", "local_storage", "ai_conversation", "ai_turn")
DEFAULT_WINDOW_SECONDS = 1800
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

FILE_EXTENSIONS = ("pdf", "docx", "doc", "xlsx", "xls", "csv", "pptx", "ppt", "png", "jpeg", "jpg", "gif",
                   "webp", "py", "zip", "txt", "json")
URL_PATTERN = re.compile(r"https?://[^\s<>\"'`)\]}]+", re.IGNORECASE)
DOMAIN_PATTERN = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
                            re.IGNORECASE)
FILE_PATTERN = re.compile(r"(?<![\w/.\\-])([\w][\w.-]*\.(?:" + "|".join(FILE_EXTENSIONS) + r"))(?![\w-])",
                          re.IGNORECASE)
TARGET_PATH = re.compile(r"target_path=([^;]*)")
TRAILING_PUNCTUATION = ".,;:!?"
STRONG_PIVOTS = ("url_match", "download_match")
PIVOT_COLUMNS = ("pivot_type", "indicator", "ai_app", "ai_time_utc", "browser_app", "browser_time_utc",
                 "time_delta_seconds", "ai_record_sha256", "browser_record_sha256")


@dataclass(frozen=True)
class Indicators:
    urls: tuple[str, ...]
    domains: tuple[str, ...]
    files: tuple[str, ...]


def to_seconds(iso_text: str) -> int:
    return int(datetime.strptime(iso_text, ISO_FORMAT).replace(tzinfo=timezone.utc).timestamp())


def host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def ai_service_for(url: str) -> str:
    host = host_of(url)
    for domain, service in AI_DOMAINS.items():
        if host == domain or host.endswith("." + domain):
            return service
    return ""


def timeline_sort_key(record: dict[str, str]) -> tuple[str, ...]:
    return (record["event_time_utc"], record["source_app"], record["source_file"],
            record["record_key"], record["record_sha256"])


def build_timeline(records: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted((r for r in records if r["event_time_utc"]), key=timeline_sort_key)


def is_browser_ai_visit(record: dict[str, str]) -> bool:
    return (record["source_app"] in BROWSER_APPS and record["artifact_type"] in BROWSER_EVENT_TYPES
            and bool(record["event_time_utc"]) and bool(ai_service_for(record["origin_or_url"])))


def is_ai_conversation(record: dict[str, str]) -> bool:
    return (record["source_app"] in AI_APPS and record["artifact_type"] in AI_CONVERSATION_TYPES
            and bool(record["event_time_utc"]))


def nearest(ai_records: list[dict[str, str]], ai_times: list[int], moment: int, window: int) -> dict[str, str] | None:
    index = bisect.bisect_left(ai_times, moment)
    candidates = [i for i in (index - 1, index) if 0 <= i < len(ai_records)]
    if not candidates:
        return None
    best = min(candidates, key=lambda i: (abs(ai_times[i] - moment), i))
    return ai_records[best] if abs(ai_times[best] - moment) <= window else None


def find_links(records: list[dict[str, str]], window: int = DEFAULT_WINDOW_SECONDS) -> list[dict[str, Any]]:
    ai_records = sorted((r for r in records if is_ai_conversation(r)), key=timeline_sort_key)
    ai_times = [to_seconds(r["event_time_utc"]) for r in ai_records]
    links = []
    for visit in sorted((r for r in records if is_browser_ai_visit(r)), key=timeline_sort_key):
        moment = to_seconds(visit["event_time_utc"])
        match = nearest(ai_records, ai_times, moment, window)
        if match is None:
            continue
        service = ai_service_for(visit["origin_or_url"])
        links.append({
            "browser_record_sha256": visit["record_sha256"], "browser_app": visit["source_app"],
            "browser_time_utc": visit["event_time_utc"], "url": visit["origin_or_url"],
            "ai_record_sha256": match["record_sha256"], "ai_app": match["source_app"],
            "ai_time_utc": match["event_time_utc"], "ai_record_key": match["record_key"],
            "gap_seconds": to_seconds(match["event_time_utc"]) - moment,
            "same_service": service == match["source_app"],
        })
    return links


def normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return url.strip()
    path = parts.path.rstrip("/")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


def extract_indicators(text: str, attachment_names: list[str] | None = None) -> Indicators:
    urls = {u.rstrip(TRAILING_PUNCTUATION) for u in URL_PATTERN.findall(text)}
    files = {f.lower() for f in FILE_PATTERN.findall(text)}
    files |= {name.lower() for name in attachment_names or [] if name}
    without_urls = URL_PATTERN.sub(" ", text)
    domains = {d.lower() for d in DOMAIN_PATTERN.findall(without_urls)
               if d.rsplit(".", 1)[-1].lower() not in FILE_EXTENSIONS}
    domains |= {host_of(u) for u in urls if host_of(u)}
    return Indicators(tuple(sorted(urls)), tuple(sorted(domains)), tuple(sorted(files)))


def turn_indicators(turn: dict[str, str]) -> Indicators:
    try:
        content = json.loads(turn["content_or_value"])
    except ValueError:
        return extract_indicators(turn["content_or_value"])
    names = [a.get("file_name", "") for a in content.get("attachments", []) if isinstance(a, dict)]
    return extract_indicators(str(content.get("text", "")), names)


def turn_ai_app(turn: dict[str, str]) -> str:
    try:
        return str(json.loads(turn["content_or_value"]).get("ai", "")) or turn["source_app"]
    except (ValueError, AttributeError):
        return turn["source_app"]


def download_names(record: dict[str, str]) -> set[str]:
    names = set()
    match = TARGET_PATH.search(record["content_or_value"])
    if match and match.group(1):
        names.add(PurePosixPath(match.group(1).strip()).name.lower())
    path_name = PurePosixPath(urlsplit(record["origin_or_url"]).path).name.lower() if record["origin_or_url"] else ""
    if path_name:
        names.add(path_name)
    return names


def domain_matches(host: str, domain: str) -> bool:
    return bool(host) and (host == domain or host.endswith("." + domain))


def pair_pivots(indicators: Indicators, browser: dict[str, str]) -> list[tuple[str, str]]:
    found = [("url_match", u) for u in indicators.urls if normalize_url(u) == normalize_url(browser["origin_or_url"])]
    if browser["artifact_type"] == "download":
        names = download_names(browser)
        found += [("download_match", f) for f in indicators.files if f in names]
    if found:
        return found
    host = host_of(browser["origin_or_url"])
    return [("domain_proximity", d) for d in indicators.domains if domain_matches(host, d)]


def pivot_row(kind: str, indicator: str, turn: dict[str, str], browser: dict[str, str]) -> dict[str, Any]:
    return {
        "pivot_type": kind, "indicator": indicator, "ai_app": turn_ai_app(turn),
        "ai_time_utc": turn["event_time_utc"], "browser_app": browser["source_app"],
        "browser_time_utc": browser["event_time_utc"],
        "time_delta_seconds": to_seconds(browser["event_time_utc"]) - to_seconds(turn["event_time_utc"]),
        "ai_record_sha256": turn["record_sha256"], "browser_record_sha256": browser["record_sha256"],
    }


def pivot_sort_key(row: dict[str, Any]) -> tuple:
    return (row["ai_time_utc"], row["indicator"], row["ai_record_sha256"], row["pivot_type"],
            row["browser_record_sha256"])


def browser_events(records: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted((r for r in records if r["source_app"] in BROWSER_APPS and r["artifact_type"] in PIVOT_BROWSER_TYPES
                   and r["event_time_utc"]), key=timeline_sort_key)


def find_pivots(records: list[dict[str, str]], window: int = DEFAULT_WINDOW_SECONDS) -> list[dict[str, Any]]:
    browser = browser_events(records)
    browser_times = [to_seconds(r["event_time_utc"]) for r in browser]
    rows = []
    for turn in sorted((r for r in records if r["artifact_type"] == "ai_turn" and r["event_time_utc"]),
                       key=timeline_sort_key):
        indicators = turn_indicators(turn)
        if not (indicators.urls or indicators.domains or indicators.files):
            continue
        moment = to_seconds(turn["event_time_utc"])
        low = bisect.bisect_left(browser_times, moment - window)
        high = bisect.bisect_right(browser_times, moment + window)
        for candidate in browser[low:high]:
            rows.extend(pivot_row(kind, value, turn, candidate) for kind, value in pair_pivots(indicators, candidate))
    return sorted(rows, key=pivot_sort_key)
