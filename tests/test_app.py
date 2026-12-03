import json
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


@pytest.fixture
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("FORENSIC_CASES_DIR", str(tmp_path / "ui_cases"))
    return AppTest.from_file(APP, default_timeout=60)


def button(at, label_start):
    return next(b for b in at.button if b.label.startswith(label_start))


def test_app_opens_on_case_setup_with_later_stages_locked(app):
    app.run()
    assert not app.exception
    assert app.header[0].value == "Case setup"
    assert button(app, "Next:").disabled
    top_bar, footer = app.markdown[0].value, app.markdown[-1].value
    assert 'class="shell-topbar"' in top_bar and top_bar.count("shell-step is-locked") == 4
    assert '1. Case Setup' in top_bar and 'aria-current="step"' in top_bar
    assert "No case open" in top_bar and "OFFLINE · READ-ONLY" in top_bar
    assert 'class="shell-footer"' in footer and "Pending analysis" in footer


def test_jumping_ahead_is_refused(app):
    app.session_state["view"] = 4
    app.run()
    assert any("locked" in e.value and "Case setup" in e.value for e in app.error)


def test_case_creation_identification_and_guarded_acquisition(app, subject_home, tmp_path):
    app.run()
    app.text_input[0].input("UI-CASE-1")
    app.text_input[1].input("Examiner One")
    app.text_input[2].input("Exhibit 01")
    app.number_input[0].set_value(10)
    app.button[0].click().run()
    assert any("This case is open" in s.value for s in app.success)
    case = json.loads((tmp_path / "ui_cases" / "UI-CASE-1" / "case.json").read_text())
    assert case["correlation_window_seconds"] == 600
    assert "UI-CASE-1" in app.markdown[0].value and "✓" in app.markdown[0].value
    assert "UI-CASE-1" in app.markdown[-1].value and "Pending analysis" in app.markdown[-1].value
    button(app, "Next:").click().run()
    assert app.header[0].value == "Identification"
    app.text_input(key="root_input").input(str(subject_home)).run()
    button(app, "Scan for sources").click().run()
    assert not app.exception
    assert any("Identification recorded" in s.value for s in app.success)
    button(app, "Next:").click().run()
    assert app.header[0].value == "Acquisition and preservation"
    button(app, "Select all sources").click().run()
    assert button(app, "Acquire").disabled


def test_analysis_view_explains_records_and_shows_audit(app, analysed_case):
    case_dir, _ = analysed_case
    app.session_state["case_dir"] = str(case_dir)
    app.session_state["view"] = 4
    app.run()
    assert not app.exception
    headings = [s.value for s in app.subheader]
    assert "Explain this record" in headings and "LevelDB record audit" in headings
    app.selectbox(key="explain_app").select("Safari").run()
    app.text_input(key="explain_text").input("history_tombstone").run()
    codes = " ".join(c.value for c in app.code)
    assert "table=history_tombstones rowid=1" in codes and "shasum -a 256" in codes
    assert any("State: deleted" in m.value for m in app.markdown)
    app.radio(key="audit_state").set_value("deleted").run()
    assert not app.exception
