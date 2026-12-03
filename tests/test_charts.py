from core.charts import (
    APP_COLORS,
    bar_chart_svg,
    by_app,
    by_state,
    by_term,
    counts,
    report_charts,
)


def record(app: str, state: str, artifact: str = "history") -> dict:
    return {"source_app": app, "record_state": state, "artifact_type": artifact}


def test_counts_sorts_by_frequency_then_name():
    assert counts(["b", "a", "b", "a", "a"]) == [("a", 3), ("b", 2)]


def test_by_state_is_ordered_live_superseded_deleted():
    records = [record("Chrome", "deleted"), record("Chrome", "live"), record("Edge", "superseded")]
    assert [label for label, _ in by_state(records)] == ["live", "superseded", "deleted"]


def test_by_app_counts_each_source():
    records = [record("Chrome", "live"), record("Chrome", "live"), record("Safari", "live")]
    assert by_app(records) == [("Chrome", 2), ("Safari", 1)]


def test_bar_chart_renders_inline_svg_with_values():
    svg = bar_chart_svg("Records by source app", [("Chrome", 3), ("Safari", 1)], APP_COLORS)
    assert svg.startswith("<svg") and svg.endswith("</svg>")
    assert "role=\"img\"" in svg and "Records by source app" in svg
    assert APP_COLORS["Chrome"] in svg
    assert "http" not in svg


def test_empty_rows_do_not_crash():
    assert "nothing to chart" in bar_chart_svg("Empty", [])


def test_report_charts_includes_term_chart_only_with_hits():
    records = [record("Chrome", "live")]
    without = report_charts(records, None)
    assert set(without) == {"by_app", "by_state", "by_artifact"}
    with_hits = report_charts(records, [{"term": "claude.ai"}, {"term": "claude.ai"}])
    assert "by_term" in with_hits
    assert by_term([{"term": "x"}, {"term": "x"}, {"term": "y"}]) == [("x", 2), ("y", 1)]
