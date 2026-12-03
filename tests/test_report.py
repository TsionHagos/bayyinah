import csv
import json
import re
import socket

import pytest

from core.custody import read_entries
from core.evidence import COLUMNS
from core.evidence import evidence_payload
from core.hashing import sha256_canonical
from core.report import generate_report
from tests.conftest import EXAMINER
from tests.fixtures import XSS_TITLE

SECTION_IDS = ("case-header", "standards", "inventory", "custody", "findings", "timeline", "integrity", "appendix")


@pytest.fixture
def report(analysed_case):
    case_dir, analysis = analysed_case
    return case_dir, analysis, generate_report(case_dir, EXAMINER)


def test_report_writes_all_four_outputs(report):
    _, _, result = report
    for name in ("chain_of_custody.jsonl", "evidence.csv", "evidence.json", "report.html"):
        assert (result["folder"] / name).is_file()


def test_report_has_eight_sections_in_order(report):
    html = (report[2]["folder"] / "report.html").read_text()
    positions = [html.index(f'<section id="{s}"') for s in SECTION_IDS]
    assert positions == sorted(positions)


def test_report_is_self_contained_and_offline(report):
    html = (report[2]["folder"] / "report.html").read_text()
    assert "<script" not in html.lower()
    assert not re.search(r'(href|src)\s*=\s*"(?!#|data:)', html)
    assert "@import" not in html and "url(" not in html and "<link" not in html


def test_report_embeds_the_emblem_as_a_data_uri(report):
    html = (report[2]["folder"] / "report.html").read_text()
    assert 'src="data:image/png;base64,' in html


def test_report_has_charts_and_signature_block(report):
    html = (report[2]["folder"] / "report.html").read_text()
    assert '<svg class="chart"' in html
    assert 'id="declaration"' in html
    assert "Examiner's declaration and signature" in html


def test_untrusted_content_is_escaped(report):
    html = (report[2]["folder"] / "report.html").read_text()
    assert XSS_TITLE not in html
    assert "&lt;script&gt;" in html


def test_evidence_files_match_analysis_and_hash(report):
    _, analysis, result = report
    with open(result["folder"] / "evidence.csv", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert tuple(rows[0].keys()) == COLUMNS
    assert rows == analysis["records"]
    document = json.loads((result["folder"] / "evidence.json").read_text())
    evidence = document["evidence"]
    payload = evidence_payload(evidence["records"], evidence["correlations"], evidence["pivot_links"],
                               evidence["leveldb_audit"])
    assert sha256_canonical(payload) == evidence["evidence_set_sha256"]
    assert document["case_header"]["examiner"] == EXAMINER
    assert "examiner" not in json.dumps(evidence["records"]).lower()


def test_evidence_csv_is_identical_across_report_runs(report):
    case_dir, _, first = report
    second = generate_report(case_dir, EXAMINER)
    assert second["folder"] != first["folder"] and first["folder"].exists()
    assert (first["folder"] / "evidence.csv").read_bytes() == (second["folder"] / "evidence.csv").read_bytes()
    assert first["outputs"]["evidence.csv"] == second["outputs"]["evidence.csv"]


def test_report_generation_is_logged(report):
    case_dir, _, result = report
    assert read_entries(case_dir)[-1]["action"] == "REPORT_GENERATED"
    snapshot = (result["folder"] / "chain_of_custody.jsonl").read_text().splitlines()
    assert json.loads(snapshot[-1])["action"] == "REPORT_GENERATED"


def test_full_pipeline_makes_no_network_calls(subject_home, tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    from core.acquire import acquire
    from core.analyze import run_analysis
    from core.case import create_case
    from core.identify import save_inventory, scan
    case_dir = create_case(tmp_path / "cases", "NET-1", EXAMINER, "label")
    inventory = scan(subject_home)
    save_inventory(case_dir, inventory, EXAMINER)
    acquire(case_dir, [i["item_id"] for i in inventory["items"]], EXAMINER, confirmed=True)
    run_analysis(case_dir, EXAMINER)
    assert generate_report(case_dir, EXAMINER)["folder"].exists()
