from collections import Counter
from pathlib import Path
from typing import Any, Callable

from core import HASH_ALGORITHM
from core.analyze_cache import parse_cache
from core.carve_cache import carve_cache
from core.analyze_json import parse_json
from core.analyze_leveldb import parse_indexeddb, parse_local_storage
from core.analyze_native import parse_native_files
from core.analyze_safari import parse_safari_cookies, parse_safari_history, parse_safari_plist
from core.analyze_sqlite import parse_sqlite
from core.analyze_webkit_cache import parse_safari_cache_db, parse_webkit_cache
from core.analyze_webkit_storage import parse_webkit_indexeddb, parse_webkit_local_storage
from core.case import (
    ACQUISITION_FILE,
    ANALYSIS_FILE,
    CaseError,
    correlation_window,
    load_case,
    read_json,
    require_stage,
    write_json,
)
from core.correlate import find_links, find_pivots
from core.custody import append_entries
from core.evidence import evidence_set_hash, finalize
from core.hashing import sha256_file
from core.parse_context import ParseContext, ParseOutput, merge_outputs
from core.processing_log import append_lines, item_block, run_footer, run_header
from core.timeutil import now_utc_iso

ProgressFn = Callable[[int, int, str], None]


def parse_and_carve_cache(ctx: ParseContext) -> ParseOutput:
    return merge_outputs([parse_cache(ctx), carve_cache(ctx)])


DISPATCH: dict[str, Callable[[ParseContext], ParseOutput]] = {
    "sqlite": parse_sqlite,
    "json": parse_json,
    "leveldb": parse_local_storage,
    "indexeddb": parse_indexeddb,
    "cache": parse_and_carve_cache,
    "safari_history": parse_safari_history,
    "safari_plist": parse_safari_plist,
    "binarycookies": parse_safari_cookies,
    "webkit_local_storage": parse_webkit_local_storage,
    "webkit_indexeddb": parse_webkit_indexeddb,
    "webkit_cache": parse_webkit_cache,
    "safari_cache_db": parse_safari_cache_db,
    "native_files": parse_native_files,
}


def verify_copies(case_dir: Path, files: list[dict]) -> dict[str, bool]:
    results = {}
    for record in files:
        if not record["match"]:
            continue
        path = case_dir / record["acquired_path"]
        try:
            results[record["relative_path"]] = sha256_file(path) == record["copy_sha256"]
        except OSError:
            results[record["relative_path"]] = False
    return results


def split_items(items: list[dict], files: list[dict], intact: dict[str, bool]) -> tuple[list[dict], list[dict]]:
    known = {f["relative_path"] for f in files}
    usable, excluded = [], []
    for item in items:
        paths = [p for p in item["file_paths"] if p in known]
        if paths and all(intact.get(p, False) for p in paths):
            usable.append(item)
        else:
            bad = sorted(p for p in paths if not intact.get(p, False))
            excluded.append({"item_id": item["item_id"], "reason": "failed or unverified acquisition", "files": bad})
    return usable, excluded


def relative_messages(problems: list[str], acquired_root: Path) -> list[str]:
    prefixes = sorted({str(acquired_root) + "/", str(acquired_root.resolve()) + "/"}, key=len, reverse=True)
    cleaned = []
    for problem in problems:
        for prefix in prefixes:
            problem = problem.replace(prefix, "")
        cleaned.append(problem)
    return cleaned


def parse_item(case_dir: Path, item: dict, hashes: dict[str, str]) -> ParseOutput:
    acquired_root = case_dir / "acquired"
    ctx = ParseContext(item=item, acquired_root=acquired_root, hashes=hashes, carved_root=case_dir / "carved")
    parser = DISPATCH.get(item["kind"])
    if parser is None:
        return ParseOutput([], [f"{item['relative_path']}: no parser for kind '{item['kind']}'; copy preserved."])
    try:
        output = parser(ctx)
    except Exception as error:
        output = ParseOutput([], [f"{item['relative_path']}: unexpected parser error ({type(error).__name__}: {error}); "
                                  "the acquired copy is preserved for manual examination."])
    return ParseOutput(output.records, relative_messages(output.problems, acquired_root), output.audit)


def parser_name(kind: str) -> str:
    parser = DISPATCH.get(kind)
    return f"{parser.__module__}.{parser.__name__}" if parser else "(none)"


def counts_by_type(records: list[dict[str, str]]) -> list[dict[str, Any]]:
    counter = Counter((r["source_app"], r["artifact_type"], r["status"]) for r in records)
    return [{"source_app": a, "artifact_type": t, "status": s, "count": c} for (a, t, s), c in sorted(counter.items())]


def _custody_events(result: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    per_type = Counter((r["source_app"], r["artifact_type"]) for r in result["records"])
    events = [("ANALYZED", {"source_app": a, "artifact_type": t, "records": c}) for (a, t), c in sorted(per_type.items())]
    carved = Counter(r["source_app"] for r in result["records"] if r["artifact_type"] == "cached_file")
    events += [("CARVED_FILES", {"source_app": app, "files": count, "folder": f"carved/{app}"})
               for app, count in sorted(carved.items())]
    events.append(("PIVOTS_FOUND", {"pivot_links": len(result["pivot_links"]),
                                    "window_seconds": result["correlation_window_seconds"]}))
    events += [("ITEM_EXCLUDED", e) for e in result["items_excluded"]]
    events += [("ANALYSIS_PROBLEM", {"message": p}) for p in result["problems"]]
    events.append(("ANALYSIS_COMPLETE", {
        "records": result["record_count"], "evidence_set_sha256": result["evidence_set_sha256"],
        "hash_algorithm": HASH_ALGORITHM, "copies_intact_before": result["integrity"]["before"],
        "copies_intact_after": result["integrity"]["after"],
    }))
    return events


def analyse_items(case_dir: Path, usable: list[dict], hashes: dict[str, str],
                  progress: ProgressFn | None) -> ParseOutput:
    outputs = []
    for number, item in enumerate(usable, start=1):
        output = parse_item(case_dir, item, hashes)
        outputs.append(output)
        append_lines(case_dir, item_block(item, parser_name(item["kind"]), hashes, output.records,
                                          output.problems, len(output.audit)))
        if progress:
            progress(number, len(usable), item["relative_path"])
    return merge_outputs(outputs)


def audit_sort_key(row: dict[str, Any]) -> tuple:
    return (row["source_app"], row["store"], row["source_folder"], row["key_hex"], row["seq"], row["source_file"])


def counts_by_state(audit: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counter = Counter((r["source_app"], r["store"], r["state"]) for r in audit)
    return [{"source_app": a, "store": s, "state": st, "count": c} for (a, s, st), c in sorted(counter.items())]


def run_analysis(case_dir: Path, actor: str, progress: ProgressFn | None = None) -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 4)
    case = load_case(case_dir)
    acquisition = read_json(case_dir / ACQUISITION_FILE)
    files = acquisition["files"]
    intact_before = verify_copies(case_dir, files)
    usable, excluded = split_items(acquisition["items"], files, intact_before)
    if not usable:
        raise CaseError("No acquired item passed hash verification, so there is nothing safe to analyse.")
    hashes = {f["relative_path"]: f["copy_sha256"] for f in files if f["match"]}
    append_lines(case_dir, run_header(case, actor, len(usable), excluded))
    parsed = analyse_items(case_dir, usable, hashes, progress)
    problems = parsed.problems
    intact_after = verify_copies(case_dir, files)
    records = finalize(parsed.records)
    audit = sorted(parsed.audit, key=audit_sort_key)
    window = correlation_window(case)
    correlations = find_links(records, window)
    pivot_links = find_pivots(records, window)
    result = {
        "analysed_utc": now_utc_iso(),
        "hash_algorithm": HASH_ALGORITHM,
        "evidence_set_sha256": evidence_set_hash(records, correlations, pivot_links, audit),
        "record_count": len(records),
        "records": records,
        "counts": counts_by_type(records),
        "correlation_window_seconds": window,
        "correlations": correlations,
        "pivot_links": pivot_links,
        "leveldb_audit": audit,
        "audit_counts": counts_by_state(audit),
        "problems": sorted(set(problems)),
        "items_analysed": sorted(i["item_id"] for i in usable),
        "items_excluded": excluded,
        "integrity": {"before": all(intact_before.values()), "after": intact_after == intact_before},
    }
    write_json(case_dir / ANALYSIS_FILE, result)
    append_lines(case_dir, run_footer(len(records), result["evidence_set_sha256"]))
    append_entries(case_dir, case["case_id"], actor, _custody_events(result))
    return result
