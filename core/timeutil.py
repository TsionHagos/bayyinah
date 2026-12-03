from datetime import datetime, timezone
from typing import Any, Callable

CHROME_EPOCH_OFFSET_SECONDS = 11644473600
ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

PLAUSIBLE_UNIX_MIN = 631152000
PLAUSIBLE_UNIX_MAX = 4102444800


def unix_seconds_to_iso(value: Any) -> str:
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return ""
    if seconds <= 0:
        return ""
    try:
        return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime(ISO_FORMAT)
    except (OverflowError, OSError, ValueError):
        return ""


def unix_ms_to_iso(value: Any) -> str:
    try:
        return unix_seconds_to_iso(float(value) / 1000)
    except (TypeError, ValueError):
        return ""


def unix_us_to_iso(value: Any) -> str:
    try:
        return unix_seconds_to_iso(float(value) / 1000000)
    except (TypeError, ValueError):
        return ""


def chrome_to_iso(value: Any) -> str:
    try:
        microseconds = int(value)
    except (TypeError, ValueError):
        return ""
    if microseconds <= 0:
        return ""
    return unix_seconds_to_iso(microseconds / 1000000 - CHROME_EPOCH_OFFSET_SECONDS)


def datetime_to_iso(value: datetime | None) -> str:
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        return value.astimezone(timezone.utc).strftime(ISO_FORMAT)
    except (OverflowError, ValueError):
        return ""


def iso_text_to_iso(text: str) -> str:
    cleaned = text.strip()
    if len(cleaned) < 10 or cleaned[4:5] != "-":
        return ""
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return ""
    return datetime_to_iso(parsed)


def _is_plausible(seconds: float) -> bool:
    return PLAUSIBLE_UNIX_MIN <= seconds <= PLAUSIBLE_UNIX_MAX


def number_to_iso(number: float) -> str:
    candidates: tuple[tuple[float, Callable[[Any], str]], ...] = (
        (number, unix_seconds_to_iso),
        (number / 1000, unix_ms_to_iso),
        (number / 1000000, unix_us_to_iso),
        (number / 1000000 - CHROME_EPOCH_OFFSET_SECONDS, chrome_to_iso),
    )
    for seconds, converter in candidates:
        if _is_plausible(seconds):
            return converter(number)
    return ""


def guess_to_iso(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, datetime):
        return datetime_to_iso(value)
    if isinstance(value, (int, float)):
        return number_to_iso(value)
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return number_to_iso(int(text))
        return iso_text_to_iso(text)
    return ""


def now_utc_iso() -> str:
    return datetime.now(timezone.utc).strftime(ISO_FORMAT)


def now_utc_stamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


MAC_EPOCH_OFFSET_SECONDS = 978307200


def mac_absolute_to_iso(value: Any) -> str:
    try:
        seconds = float(value)
    except (TypeError, ValueError):
        return ""
    if seconds == 0:
        return ""
    return unix_seconds_to_iso(seconds + MAC_EPOCH_OFFSET_SECONDS)
