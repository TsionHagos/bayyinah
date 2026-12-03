"""Inline-SVG charts and a shared colour scheme for the report.

Everything here renders to a self-contained SVG string: no JavaScript, no external library, no network. That keeps
the report offline and printable while giving investigators a quick visual read of the evidence. Colour is used
semantically (record state, source app) and the same tokens back the coloured badges in the report CSS.
"""
from html import escape

# Semantic colours. Record state is the important one: green = live, amber = superseded, red = deleted.
STATE_COLORS = {"live": "#2f9e44", "superseded": "#f08c00", "deleted": "#e03131"}
APP_COLORS = {
    "Chrome": "#e8a317", "Edge": "#1c7ed6", "Safari": "#4a8fe7", "ChatGPT": "#10a37f", "Claude": "#c15f3c",
}
DEFAULT_COLOR = "#6b7280"
ACCENT = "#24477a"

ROW_H = 26
GAP = 8
LABEL_W = 150
BAR_MAX = 300
VALUE_W = 54
PAD = 10


def _color(label: str, palette: dict[str, str]) -> str:
    return palette.get(label, DEFAULT_COLOR)


def bar_chart_svg(title: str, rows: list[tuple[str, int]], palette: dict[str, str] | None = None) -> str:
    """rows: list of (label, value). palette maps label -> colour; otherwise the accent colour is used."""
    if not rows:
        return f'<p class="muted">{escape(title)}: nothing to chart.</p>'
    palette = palette or {}
    top = max((value for _, value in rows), default=0) or 1
    width = LABEL_W + BAR_MAX + VALUE_W + PAD * 2
    height = PAD * 2 + len(rows) * (ROW_H + GAP) - GAP
    parts = [f'<svg class="chart" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
             f'role="img" aria-label="{escape(title)}"><title>{escape(title)}</title>']
    y = PAD
    for label, value in rows:
        bar = max(1, round(BAR_MAX * value / top))
        color = palette.get(label, ACCENT)
        text_y = y + ROW_H // 2 + 4
        parts.append(
            f'<text x="{LABEL_W - 8}" y="{text_y}" text-anchor="end" class="chart-label">{escape(str(label))}</text>'
            f'<rect x="{LABEL_W}" y="{y}" width="{bar}" height="{ROW_H}" rx="3" fill="{color}"/>'
            f'<text x="{LABEL_W + bar + 8}" y="{text_y}" class="chart-value">{value}</text>')
        y += ROW_H + GAP
    parts.append("</svg>")
    return "".join(parts)


def counts(items: list[str]) -> list[tuple[str, int]]:
    tally: dict[str, int] = {}
    for item in items:
        tally[item] = tally.get(item, 0) + 1
    return sorted(tally.items(), key=lambda kv: (-kv[1], kv[0]))


def by_app(records: list[dict]) -> list[tuple[str, int]]:
    return counts([r["source_app"] for r in records])


def by_state(records: list[dict]) -> list[tuple[str, int]]:
    order = {"live": 0, "superseded": 1, "deleted": 2}
    rows = counts([r["record_state"] for r in records])
    return sorted(rows, key=lambda kv: order.get(kv[0], 9))


def by_artifact(records: list[dict], limit: int = 10) -> list[tuple[str, int]]:
    return counts([r["artifact_type"] for r in records])[:limit]


def by_term(hits: list[dict], limit: int = 10) -> list[tuple[str, int]]:
    return counts([h["term"] for h in hits])[:limit]


def report_charts(records: list[dict], hits: list[dict] | None) -> dict[str, str]:
    charts = {
        "by_app": bar_chart_svg("Records by source app", by_app(records), APP_COLORS),
        "by_state": bar_chart_svg("Records by state", by_state(records), STATE_COLORS),
        "by_artifact": bar_chart_svg("Records by artifact type", by_artifact(records)),
    }
    if hits:
        charts["by_term"] = bar_chart_svg("Watchlist hits by term", by_term(hits))
    return charts
