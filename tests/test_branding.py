import re

from core import TOOL_VERSION
from core.branding import (PENDING_HASH, REPORT_NAV, STANDARDS_SATISFIED, emblem_svg, footer_html, report_nav_html,
                           top_bar_html)
from core.report import generate_report
from tests.conftest import EXAMINER
from ui_shell import evidence_hash, step_state, stepper_html

HASH = "ab" * 32


def test_emblem_is_inline_svg_without_external_references():
    svg = emblem_svg(40)
    assert svg.startswith("<svg") and 'width="40"' in svg and 'role="img"' in svg
    assert "href" not in svg and "url(" not in svg and "http" not in svg


def test_top_bar_escapes_case_id_and_shows_offline_badge():
    html = top_bar_html("<nav></nav>", '<script>alert(1)</script>')
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "OFFLINE · READ-ONLY" in html and 'class="shell-divider"' in html


def test_footer_lists_standards_tool_and_hash():
    html = footer_html("CASE-1", HASH)
    assert all(standard in html for standard in STANDARDS_SATISFIED)
    assert TOOL_VERSION in html and "Zero Network / Read-Only Verified" in html
    assert HASH in html and "SHA-256" in html and "CASE-1" in html
    assert PENDING_HASH in footer_html("CASE-1", "")


def test_report_nav_links_to_seven_sections():
    html = report_nav_html()
    assert re.findall(r'href="#([a-z-]+)"', html) == [anchor for anchor, _ in REPORT_NAV]
    assert len(REPORT_NAV) == 7


def test_stepper_marks_done_current_and_locked_stages():
    html = stepper_html({1, 2}, 3, lambda n: n <= 3)
    assert html.count("is-done") == 2 and html.count("✓") == 2
    assert html.count("is-current") == 1 and 'aria-current="step"' in html
    assert html.count("is-locked") == 2 and html.count("(locked)") == 2
    assert step_state(4, {1, 2, 3}, 2, True) == "is-open"


def test_evidence_hash_is_pending_until_analysis(analysed_case, tmp_path):
    case_dir, result = analysed_case
    assert evidence_hash(None) == "" and evidence_hash(tmp_path) == ""
    assert evidence_hash(case_dir) == result["evidence_set_sha256"]


def test_report_has_shell_and_print_rule(analysed_case):
    case_dir, result = analysed_case
    html = (generate_report(case_dir, EXAMINER)["folder"] / "report.html").read_text()
    assert html.index('class="shell-topbar"') < html.index('id="case-header"') < html.index('class="shell-footer"')
    assert result["evidence_set_sha256"] in html.split('class="shell-footer"')[1]
    assert html.index(".shell-topbar { position: sticky") < html.index("@media print {\n  .shell-topbar { position: static")
    assert "position: sticky" in html and "Georgia, serif" in html and "ui-monospace" in html
