import platform
from base64 import b64encode
from functools import lru_cache
from html import escape
from pathlib import Path

from core import HASH_ALGORITHM, TOOL_NAME, TOOL_VERSION

EMBLEM_FILE = Path(__file__).resolve().parent.parent / "assets" / "bayyinah-emblem.png"

STANDARDS_SATISFIED = (
    "ISO/IEC 27037:2012",
    "ISO/IEC 27042:2015",
    "ISO/IEC 27043:2015",
    "NIST SP 800-86",
    "ACPO Principles 1–4",
)
REPORT_NAV = (
    ("case-header", "Summary"),
    ("standards", "Standards"),
    ("inventory", "Inventory"),
    ("custody", "Custody"),
    ("findings", "Findings"),
    ("timeline", "Timeline"),
    ("integrity", "Integrity"),
)
PENDING_HASH = "Pending analysis"
NO_CASE = "No case open"
OFFLINE_BADGE = "OFFLINE · READ-ONLY"

SHELL_CSS = """
.shell-topbar { position: sticky; top: 0; z-index: 999; display: flex; flex-wrap: wrap; align-items: center;
  gap: 12px 28px; min-height: 64px; padding: 8px 32px; background: #000000; color: #FFFFFF;
  box-shadow: 0 2px 10px rgba(0, 0, 0, 0.28); font: 500 14px/1.3 -apple-system, BlinkMacSystemFont, sans-serif; }
.shell-emblem { display: block; flex: none; }
.shell-center { flex: 1 1 auto; min-width: 0; }
.shell-nav { display: flex; flex-wrap: wrap; gap: 4px 4px; margin: 0; padding: 0; list-style: none; }
.shell-nav li { margin: 0; padding: 0; }
.shell-nav a, .shell-step { display: inline-block; padding: 10px 12px 9px; border-bottom: 3px solid transparent;
  color: #FFFFFF; text-decoration: none; white-space: nowrap; }
.shell-nav a { font: 400 15px/1.2 Georgia, serif; color: #D9D9D9; }
.shell-nav a:hover, .shell-nav a:focus-visible { color: #FFFFFF; border-bottom-color: #E0B341; outline: none; }
.shell-step { font-size: 13.5px; color: #C8C8C8; }
.shell-step .tick { margin-right: 5px; color: #FFFFFF; }
.shell-step.is-current { color: #FFFFFF; font-weight: 700; border-bottom-color: #E0B341; }
.shell-step.is-done { color: #FFFFFF; }
.shell-step.is-locked { color: #777777; }
.shell-context { display: flex; align-items: center; gap: 14px; flex: none; max-width: 100%; }
.shell-case { font: 600 13px/1.3 ui-monospace, SFMono-Regular, monospace; overflow-wrap: anywhere; }
.shell-case small { display: block; font: 600 10px/1.2 -apple-system, BlinkMacSystemFont, sans-serif;
  letter-spacing: 0.14em; color: #9A9A9A; text-transform: uppercase; }
.shell-divider { align-self: stretch; width: 0; border-left: 1px solid #444444; }
.shell-badge { padding: 5px 9px; border: 1px solid #FFFFFF; font: 700 10.5px/1 -apple-system, BlinkMacSystemFont,
  sans-serif; letter-spacing: 0.12em; white-space: nowrap; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.shell-footer { display: grid; grid-template-columns: auto repeat(3, minmax(0, 1fr)); gap: 28px 40px;
  padding: 32px 48px; background: #E6E8EC; color: #2B2F36; border-top: 1px solid #D0D4DC;
  font: 400 13.5px/1.55 -apple-system, BlinkMacSystemFont, sans-serif; }
.shell-footer .shell-label { margin: 0 0 8px; font: 600 11px/1.2 -apple-system, BlinkMacSystemFont, sans-serif;
  letter-spacing: 0.14em; text-transform: uppercase; color: #5A606A; }
.shell-footer p { margin: 0; }
.shell-footer ul { margin: 0; padding: 0; list-style: none; }
.shell-footer li { margin: 0 0 2px; }
.shell-footer dl { margin: 0; display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 3px 14px; }
.shell-footer dt { color: #5A606A; }
.shell-footer dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.shell-footer .mono { font: 500 12.5px/1.5 ui-monospace, SFMono-Regular, monospace; overflow-wrap: anywhere; }
.shell-footer .brand { font: 600 15px/1.3 Georgia, serif; color: #2B2F36; }
.shell-case .shell-empty { font: 500 13px/1.3 -apple-system, BlinkMacSystemFont, sans-serif; color: #BDBDBD; }
@media (max-width: 1000px) {
  .shell-topbar { padding: 8px 16px; gap: 6px 16px; }
  .shell-center { order: 3; flex-basis: 100%; overflow-x: auto; }
  .shell-nav { flex-wrap: nowrap; }
  .shell-context { margin-left: auto; }
  .shell-footer { grid-template-columns: repeat(3, minmax(0, 1fr)); padding: 28px 24px; }
  .shell-footer > .shell-emblem { grid-column: 1 / -1; }
  .shell-footer dl { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .shell-footer dd { margin-bottom: 6px; }
}
@media (max-width: 560px) {
  .shell-topbar .shell-emblem { width: 36px; height: 36px; }
  .shell-nav a, .shell-step { padding: 8px 9px 7px; }
  .shell-footer { grid-template-columns: minmax(0, 1fr); }
}
"""


def emblem_svg(size: int = 48) -> str:
    return (
        f'<svg class="shell-emblem" width="{size}" height="{size}" viewBox="0 0 48 48" role="img" '
        f'aria-label="{escape(TOOL_NAME)} emblem"><title>{escape(TOOL_NAME)}</title>'
        '<circle cx="24" cy="24" r="22.5" fill="#000000" stroke="#FFFFFF" stroke-width="3"/>'
        '<circle cx="24" cy="24" r="18" fill="none" stroke="#FFFFFF" stroke-width="0.75" opacity="0.55"/>'
        '<circle cx="21" cy="21" r="7.5" fill="none" stroke="#FFFFFF" stroke-width="2.6"/>'
        '<path d="M26.6 26.6 L33.5 33.5" stroke="#FFFFFF" stroke-width="3.4" stroke-linecap="round"/>'
        '<path d="M17.4 21 h7.2 M21 17.4 v7.2" stroke="#FFFFFF" stroke-width="1.2" opacity="0.8"/>'
        '</svg>'
    )


@lru_cache(maxsize=1)
def emblem_data_uri() -> str:
    return "data:image/png;base64," + b64encode(EMBLEM_FILE.read_bytes()).decode("ascii")


def emblem_mark(size: int = 48) -> str:
    if EMBLEM_FILE.exists():
        return (f'<img class="shell-emblem" width="{size}" height="{size}" src="{emblem_data_uri()}" '
                f'alt="{escape(TOOL_NAME)} emblem">')
    return emblem_svg(size)


def report_nav_html() -> str:
    links = "".join(f'<li><a href="#{anchor}">{label}</a></li>' for anchor, label in REPORT_NAV)
    return f'<nav aria-label="Report sections"><ul class="shell-nav">{links}</ul></nav>'


def case_text(case_id: str) -> str:
    return escape(case_id) if case_id else f'<span class="shell-empty">{NO_CASE}</span>'


def case_context_html(case_id: str) -> str:
    return (
        f'<div class="shell-context"><div class="shell-case"><small>Case ID</small>{case_text(case_id)}</div>'
        f'<span class="shell-divider" aria-hidden="true"></span><span class="shell-badge">{OFFLINE_BADGE}</span></div>'
    )


def top_bar_html(center_html: str, case_id: str) -> str:
    return (
        f'<header class="shell-topbar" role="banner">{emblem_mark(48)}'
        f'<div class="shell-center">{center_html}</div>{case_context_html(case_id)}</header>'
    )


def standards_column() -> str:
    items = "".join(f"<li>{escape(s)}</li>" for s in STANDARDS_SATISFIED)
    return ('<div class="shell-col" role="group" aria-label="Standards compliance">'
            f'<p class="shell-label">Standards compliance</p><ul>{items}</ul></div>')


def tool_column() -> str:
    return (
        '<div class="shell-col" role="group" aria-label="Tool and environment">'
        '<p class="shell-label">Tool &amp; environment</p>'
        f'<p class="brand">{escape(TOOL_NAME)}</p><ul><li>Version <span class="mono">{escape(TOOL_VERSION)}</span></li>'
        f'<li>Python {escape(platform.python_version())} runtime (3.11 required)</li>'
        '<li>Zero Network / Read-Only Verified</li></ul></div>'
    )


def integrity_column(case_id: str, evidence_hash: str) -> str:
    return (
        '<div class="shell-col" role="group" aria-label="Evidence integrity">'
        '<p class="shell-label">Evidence integrity</p><dl>'
        f'<dt>Case ID</dt><dd class="mono">{escape(case_id or NO_CASE)}</dd>'
        f'<dt>Algorithm</dt><dd class="mono">{escape(HASH_ALGORITHM)}</dd>'
        f'<dt>Evidence-Set SHA-256</dt><dd class="mono">{escape(evidence_hash or PENDING_HASH)}</dd></dl></div>'
    )


def footer_html(case_id: str, evidence_hash: str) -> str:
    return (
        f'<footer class="shell-footer" role="contentinfo">{emblem_svg(40)}{standards_column()}'
        f'{tool_column()}{integrity_column(case_id, evidence_hash)}</footer>'
    )
