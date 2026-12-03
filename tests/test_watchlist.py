from core.case import ANALYSIS_FILE, load_case, read_json
from core.custody import read_entries
from core.report import generate_report
from core.watchlist import HITS_FILE, hit_sort_key, match_records, parse_watchlist, run_watchlist

EXAMINER = "Examiner One"


def test_parse_recognises_keywords_regex_and_comments():
    text = "# a comment\n\nopenai.com\nre:user[0-9]+\n   \ngoogle\n"
    terms, problems = parse_watchlist(text)
    assert [t.raw for t in terms] == ["openai.com", "user[0-9]+", "google"]
    assert [t.kind for t in terms] == ["keyword", "regex", "keyword"]
    assert problems == []


def test_parse_deduplicates_and_reports_bad_regex():
    terms, problems = parse_watchlist("dup\ndup\nre:(unclosed\n")
    assert [t.raw for t in terms] == ["dup"]
    assert len(problems) == 1 and "line 3" in problems[0]


def test_keyword_match_is_case_insensitive():
    records = [{"source_app": "Chrome", "artifact_type": "history", "record_key": "k", "record_state": "live",
                "origin_or_url": "https://OpenAI.com/chat", "content_or_value": "", "event_time_utc": "2026-01-01T00:00:00Z",
                "source_file": "f", "source_location": "loc", "record_sha256": "a" * 64}]
    terms, _ = parse_watchlist("openai.com")
    hits = match_records(terms, records)
    assert len(hits) == 1 and hits[0]["term"] == "openai.com"


def test_hits_are_sorted_by_stable_key():
    terms, _ = parse_watchlist("x")
    records = [
        {"source_app": "Edge", "artifact_type": "history", "record_key": "k2", "record_state": "live",
         "origin_or_url": "x", "content_or_value": "", "event_time_utc": "2026-01-02T00:00:00Z",
         "source_file": "f", "source_location": "l2", "record_sha256": "b" * 64},
        {"source_app": "Chrome", "artifact_type": "history", "record_key": "k1", "record_state": "live",
         "origin_or_url": "x", "content_or_value": "", "event_time_utc": "2026-01-01T00:00:00Z",
         "source_file": "f", "source_location": "l1", "record_sha256": "a" * 64},
    ]
    hits = match_records(terms, records)
    assert hits == sorted(hits, key=hit_sort_key)
    assert [h["source_app"] for h in hits] == ["Chrome", "Edge"]


def _a_matching_term(records: list[dict]) -> str:
    for record in records:
        host = record["origin_or_url"]
        if host.startswith("https://"):
            return host.split("/")[2]
    return records[0]["source_app"]


def test_run_watchlist_records_hash_logs_and_is_deterministic(analysed_case):
    case_dir, result = analysed_case
    before_hash = read_json(case_dir / ANALYSIS_FILE)["evidence_set_sha256"]
    term = _a_matching_term(result["records"])
    raw = f"# ioc list\n{term}\n".encode("utf-8")

    first = run_watchlist(case_dir, EXAMINER, raw, "iocs.txt")
    case = load_case(case_dir)
    assert case["watchlist"]["sha256"] == first["watchlist_sha256"]
    assert (case_dir / HITS_FILE).exists()
    assert first["hit_count"] >= 1

    actions = [e["action"] for e in read_entries(case_dir)]
    assert "WATCHLIST_LOADED" in actions and "HITS_FOUND" in actions

    second = run_watchlist(case_dir, EXAMINER, raw, "iocs.txt")
    assert second["hits"] == first["hits"]
    assert read_json(case_dir / ANALYSIS_FILE)["evidence_set_sha256"] == before_hash


def test_run_watchlist_excludes_itself_from_evidence_set_hash(analysed_case):
    case_dir, _ = analysed_case
    document = run_watchlist(case_dir, EXAMINER, b"anything\n", "w.txt")
    assert document["excluded_from_evidence_set_hash"] is True


def test_report_surfaces_executive_hits_at_top(analysed_case):
    case_dir, result = analysed_case
    term = _a_matching_term(result["records"])
    document = run_watchlist(case_dir, EXAMINER, f"{term}\n".encode("utf-8"), "iocs.txt")
    output = generate_report(case_dir, EXAMINER)
    html = (output["folder"] / "report.html").read_text(encoding="utf-8")
    assert '<section id="executive-hits"' in html
    assert html.index('id="executive-hits"') < html.index('id="case-header"')
    assert document["watchlist_sha256"] in html
    assert (output["folder"] / "executive_hits.csv").exists()


def test_report_without_watchlist_has_no_hits_section(analysed_case):
    case_dir, _ = analysed_case
    output = generate_report(case_dir, EXAMINER)
    html = (output["folder"] / "report.html").read_text(encoding="utf-8")
    assert 'id="executive-hits"' not in html
    assert not (output["folder"] / "executive_hits.csv").exists()


def test_watchlist_requires_analysis_first(acquired_case):
    import pytest
    from core.case import CaseError
    with pytest.raises(CaseError):
        run_watchlist(acquired_case, EXAMINER, b"term\n", "w.txt")
