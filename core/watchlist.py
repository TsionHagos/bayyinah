"""Optional keyword / IOC watchlist triage (feature 16).

A read-only layer over already-extracted records. It never touches acquisition or parsing, and its results are
kept out of the core evidence-set hash so that hash stays independent of examiner input. The hits are still
reproducible: the watchlist's SHA-256 is recorded in case.json, so the same records and the same watchlist always
give the same Executive Hits.

Watchlist file (plain .txt, one term per line):
    keyword or domain      a case-insensitive substring to look for
    re:<pattern>           a regular expression (case-insensitive)
    #<comment>             a comment line, ignored
    (blank lines ignored)
"""
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from core.case import ANALYSIS_FILE, CaseError, load_case, read_json, require_stage, write_json
from core.custody import append_entries
from core.hashing import sha256_bytes
from core.timeutil import now_utc_iso

MODULE = "watchlist@1.0"
WATCHLIST_FILE = "logs/watchlist.txt"
HITS_FILE = "logs/hits.json"
REGEX_PREFIX = "re:"
COMMENT_PREFIX = "#"
MATCH_FIELDS = ("origin_or_url", "content_or_value", "record_key", "source_file")
HIT_COLUMNS = ("term", "kind", "source_app", "artifact_type", "event_time_utc", "record_state",
               "origin_or_url", "source_location", "record_sha256")


@dataclass(frozen=True)
class Term:
    raw: str
    kind: str
    test: Callable[[str], bool]


def keyword_test(term: str) -> Callable[[str], bool]:
    needle = term.lower()
    return lambda text: needle in text


def regex_test(pattern: str) -> Callable[[str], bool]:
    compiled = re.compile(pattern, re.IGNORECASE)
    return lambda text: compiled.search(text) is not None


def parse_watchlist(text: str) -> tuple[list[Term], list[str]]:
    terms: list[Term] = []
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(COMMENT_PREFIX):
            continue
        if stripped.startswith(REGEX_PREFIX):
            pattern = stripped[len(REGEX_PREFIX):].strip()
            try:
                term = Term(pattern, "regex", regex_test(pattern))
            except re.error as error:
                problems.append(f"line {number}: invalid regular expression ({error}); skipped.")
                continue
        else:
            term = Term(stripped, "keyword", keyword_test(stripped))
        identity = (term.kind, term.raw)
        if identity not in seen and term.raw:
            seen.add(identity)
            terms.append(term)
    return terms, problems


def record_text(record: dict[str, str]) -> str:
    return "\n".join(record.get(field, "") for field in MATCH_FIELDS).lower()


def hit_sort_key(hit: dict[str, Any]) -> tuple:
    return (hit["source_app"], hit["event_time_utc"], hit["record_sha256"], hit["term"])


def match_records(terms: list[Term], records: list[dict[str, str]]) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    prepared = [(record, record_text(record)) for record in records]
    for term in terms:
        for record, text in prepared:
            if term.test(text):
                hits.append({
                    "term": term.raw, "kind": term.kind, "source_app": record["source_app"],
                    "artifact_type": record["artifact_type"], "event_time_utc": record["event_time_utc"],
                    "record_state": record["record_state"], "origin_or_url": record["origin_or_url"],
                    "source_location": record["source_location"], "record_sha256": record["record_sha256"],
                })
    return sorted(hits, key=hit_sort_key)


def term_summary(terms: list[Term], hits: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for hit in hits:
        counts[hit["term"]] = counts.get(hit["term"], 0) + 1
    return [{"term": term.raw, "kind": term.kind, "hit_count": counts.get(term.raw, 0)} for term in terms]


def store_watchlist(case_dir: Path, raw: bytes) -> str:
    path = case_dir / WATCHLIST_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return sha256_bytes(raw)


def record_in_case(case_dir: Path, case: dict, digest: str, filename: str, term_count: int) -> None:
    case = dict(case)
    case["watchlist"] = {"filename": filename, "sha256": digest, "loaded_utc": now_utc_iso(),
                         "term_count": term_count}
    write_json(case_dir / "case.json", case)


def run_watchlist(case_dir: Path, actor: str, raw: bytes, filename: str = "watchlist.txt") -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 4)
    if not (case_dir / ANALYSIS_FILE).exists():
        raise CaseError("Run Stage 4 (Examination and analysis) before loading a watchlist, so there are records "
                        "to match against.")
    case = load_case(case_dir)
    terms, problems = parse_watchlist(raw.decode("utf-8", errors="replace"))
    digest = store_watchlist(case_dir, raw)
    record_in_case(case_dir, case, digest, filename, len(terms))
    records = read_json(case_dir / ANALYSIS_FILE)["records"]
    hits = match_records(terms, records)
    document = {
        "watchlist_sha256": digest, "watchlist_filename": filename, "module": MODULE, "examiner": actor,
        "loaded_utc": now_utc_iso(), "term_count": len(terms), "hit_count": len(hits),
        "excluded_from_evidence_set_hash": True,
        "note": ("Triage over extracted records. Kept out of the evidence-set hash so the core hash stays "
                 "independent of examiner input; reproducible given the same records and watchlist (hash above)."),
        "terms": term_summary(terms, hits), "problems": problems, "hits": hits,
    }
    write_json(case_dir / HITS_FILE, document)
    events = [("WATCHLIST_LOADED", {"filename": filename, "sha256": digest, "term_count": len(terms),
                                    "module": MODULE}),
              ("HITS_FOUND", {"hit_count": len(hits), "terms_with_hits": sum(1 for t in document["terms"]
                                                                             if t["hit_count"]),
                              "watchlist_sha256": digest})]
    append_entries(case_dir, case["case_id"], actor, events)
    return document
