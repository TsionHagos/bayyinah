from typing import Any

from ccl_chromium_reader import ccl_chromium_cache as cache_reader

from core.evidence import make_record
from core.parse_context import ParseContext, ParseOutput
from core.timeutil import datetime_to_iso

PARSER = "analyze_cache@1.1"


def first_attribute(meta: Any, name: str) -> str:
    values = meta.get_attribute(name)
    return values[0] if values else ""


def status_line(meta: Any) -> str:
    declarations = sorted(d for d in meta.http_header_declarations if d.upper().startswith("HTTP"))
    return declarations[0] if declarations else ""


def cache_file_rel(ctx: ParseContext, cache: Any, key: str, index: int) -> str:
    if isinstance(cache, cache_reader.ChromiumSimpleFileCache):
        names = cache.get_file_for_key(key)
        if index < len(names):
            return f"{ctx.main_rel}/{names[index]}"
    locations = cache.get_location_for_metadata(key)
    if index < len(locations):
        return f"{ctx.main_rel}/{locations[index].file_name}"
    return ctx.main_rel


def entry_records(ctx: ParseContext, cache: Any, key: str) -> list[dict]:
    url = cache_reader.CacheKey(key).url
    records = []
    for index, meta in enumerate(cache.get_metadata(key)):
        if meta is None:
            continue
        rel = cache_file_rel(ctx, cache, key, index)
        content = (f"status={status_line(meta)}; content_type={first_attribute(meta, 'content-type')}; "
                   f"content_length={first_attribute(meta, 'content-length')}; "
                   f"request_time_utc={datetime_to_iso(meta.request_time)}")
        records.append(make_record(
            source_app=ctx.app, artifact_type="cache_entry", record_key=f"cache:{key}|{index}",
            origin_or_url=url, content_or_value=content, event_time_utc=datetime_to_iso(meta.response_time),
            source_file=rel, source_file_sha256=ctx.sha_of(rel), parser=PARSER,
            source_location=f"chromium cache key={key} metadata index={index}",
        ))
    return records


def parse_cache(ctx: ParseContext) -> ParseOutput:
    try:
        cache_class = cache_reader.guess_cache_class(ctx.main_path)
    except OSError as error:
        return ParseOutput([], [f"{ctx.main_rel}: cache folder could not be read ({error})."])
    if cache_class is None:
        return ParseOutput([], [f"{ctx.main_rel}: no recognisable Chromium cache entries were found."])
    try:
        cache = cache_class(ctx.main_path)
    except Exception as error:
        return ParseOutput([], [f"{ctx.main_rel}: cache index could not be read ({error}); files preserved."])
    records, unreadable = [], 0
    for key in sorted(cache.keys()):
        try:
            records.extend(entry_records(ctx, cache, key))
        except Exception:
            unreadable += 1
    cache.close()
    note = f"{ctx.main_rel}: {unreadable} cache entr(ies) could not be decoded and were logged as unreadable."
    problems = [note] if unreadable else []
    return ParseOutput(records, problems)
