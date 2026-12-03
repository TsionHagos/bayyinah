import os
import stat
from pathlib import Path

import pytest

from core import acquire as acquire_module
from core.acquire import acquire, load_inventory, precheck
from core.case import CaseError, completed_stages, read_json
from core.custody import read_entries
from core.hashing import sha256_file
from core.identify import scan, summarise_items
from tests.conftest import EXAMINER, all_item_ids
from tests.fixtures import CHROME_BASE, CLAUDE_BASE


def snapshot_hashes(root: Path) -> dict[str, str]:
    return {str(p.relative_to(root)): sha256_file(p) for p in sorted(root.rglob("*")) if p.is_file()}


def test_scan_finds_browser_profiles_and_electron_layout(subject_home):
    inventory = scan(subject_home)
    paths = {i["relative_path"] for i in inventory["items"]}
    assert f"{CHROME_BASE}/Default/History" in paths
    assert f"{CHROME_BASE}/Default/Network/Cookies" in paths
    assert f"{CHROME_BASE}/Profile 1/History" in paths
    assert f"{CLAUDE_BASE}/Local Storage/leveldb" in paths
    history = next(i for i in inventory["items"] if i["relative_path"].endswith("Default/History"))
    assert [Path(f["relative_path"]).name for f in history["files"]] == ["History", "History-journal"]
    for item in inventory["items"]:
        for f in item["files"]:
            assert f["sha256"] == sha256_file(subject_home / f["relative_path"])
            assert f["mtime_utc"].endswith("Z")


def test_absent_sources_are_reported_not_found(subject_home):
    inventory = scan(subject_home)
    missing = {(m["app"], m["artifact_type"]) for m in inventory["not_found"]}
    assert ("Edge", "History") in missing and ("ChatGPT", "IndexedDB") in missing
    assert ("Chrome", "History") not in missing
    apps = {a["app"]: a["found"] for a in inventory["apps"]}
    assert apps == {"Chrome": True, "Edge": False, "ChatGPT": True, "Claude": True, "Safari": True}
    assert ("Safari", "History") not in missing and ("Safari", "IndexedDB") not in missing
    assert ("ChatGPT", "Native app data") not in missing and ("Safari", "Login Data") not in missing
    assert summarise_items(inventory["items"])[0]["files"] >= 1


def test_scan_of_missing_folder_gives_plain_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="does not exist"):
        scan(tmp_path / "nowhere")


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read everything")
def test_permission_denied_is_reported_with_path(subject_home):
    target = subject_home / CHROME_BASE / "Default" / "Web Data"
    target.chmod(0)
    try:
        inventory = scan(subject_home)
    finally:
        target.chmod(stat.S_IRUSR | stat.S_IWUSR)
    entry = next(f for i in inventory["items"] for f in i["files"] if f["relative_path"].endswith("Default/Web Data"))
    assert "Permission denied" in entry["error"] and str(target) in entry["error"]


def test_identification_logs_every_file(identified_case):
    actions = [e["action"] for e in read_entries(identified_case)]
    inventory = load_inventory(identified_case)
    files = sum(len(i["files"]) for i in inventory["items"])
    assert actions.count("SOURCE_IDENTIFIED") == files
    assert "SOURCE_NOT_FOUND" in actions and "IDENTIFICATION_COMPLETE" in actions


def test_acquisition_requires_explicit_confirmation(identified_case):
    with pytest.raises(CaseError, match="confirmation"):
        acquire(identified_case, all_item_ids(identified_case), EXAMINER, confirmed=False)
    assert not (identified_case / "logs" / "acquisition.json").exists()


def test_acquired_copies_match_and_are_read_only(acquired_case):
    state = read_json(acquired_case / "logs" / "acquisition.json")
    assert state["files"] and all(f["match"] for f in state["files"])
    for f in state["files"]:
        copy = acquired_case / f["acquired_path"]
        assert sha256_file(copy) == f["source_sha256"] == f["copy_sha256"] == f["identification_sha256"]
        assert not os.access(copy, os.W_OK)
    entries = [e for e in read_entries(acquired_case) if e["action"] == "ACQUIRED"]
    assert len(entries) == len(state["files"])
    assert all(e["details"]["source_sha256"] == e["details"]["copy_sha256"] for e in entries)
    assert 3 in completed_stages(acquired_case)


def test_sources_are_unchanged_by_a_full_run(subject_home, case_dir):
    before = snapshot_hashes(subject_home)
    from core.analyze import run_analysis
    from core.identify import save_inventory
    from core.report import generate_report
    save_inventory(case_dir, scan(subject_home), EXAMINER)
    acquire(case_dir, all_item_ids(case_dir), EXAMINER, confirmed=True)
    run_analysis(case_dir, EXAMINER)
    generate_report(case_dir, EXAMINER)
    assert snapshot_hashes(subject_home) == before


def test_reacquisition_never_overwrites(acquired_case):
    ids = all_item_ids(acquired_case)
    again = acquire(acquired_case, ids, EXAMINER, confirmed=True)
    assert {r["status"] for r in again["records"]} == {"already acquired"}
    state = read_json(acquired_case / "logs" / "acquisition.json")
    target = next(f for f in state["files"] if f["relative_path"].endswith("Default/Bookmarks"))
    copy = acquired_case / target["acquired_path"]
    copy.chmod(0o644)
    copy.write_text("tampered")
    third = acquire(acquired_case, ids, EXAMINER, confirmed=True)
    failed = [r for r in third["records"] if r["relative_path"] == target["relative_path"]]
    assert failed[0]["status"] == "failed" and "never overwritten" in failed[0]["message"]
    assert copy.read_text() == "tampered"


def test_failed_copy_hash_is_flagged(identified_case, monkeypatch):
    real = acquire_module.sha256_file
    calls = {"n": 0}

    def flaky(path):
        calls["n"] += 1
        value = real(path)
        return "0" * 64 if "acquired" in str(path) and calls["n"] == 2 else value

    monkeypatch.setattr(acquire_module, "sha256_file", flaky)
    result = acquire(identified_case, all_item_ids(identified_case)[:1], EXAMINER, confirmed=True)
    assert result["records"][0]["status"] == "failed"
    assert "excluded from analysis" in result["records"][0]["message"]


def test_precheck_warns_about_live_companions_and_blocks_running_apps(identified_case, monkeypatch):
    inventory = load_inventory(identified_case)
    history = next(i for i in inventory["items"] if i["relative_path"].endswith("Default/History"))
    wal = {**history, "files": history["files"] + [{"relative_path": history["relative_path"] + "-wal", "size": 10, "error": ""}]}
    patched = {**inventory, "items": [wal]}
    assert precheck(inventory, [history["item_id"]]) == []
    warnings = precheck(patched, [history["item_id"]])
    assert warnings[0]["level"] == "warn" and "History-wal" in warnings[0]["message"]
    monkeypatch.setattr(acquire_module, "is_live_home", lambda root: True)
    monkeypatch.setattr(acquire_module, "app_is_running", lambda app: app == "Chrome")
    blocks = [w for w in precheck(inventory, [history["item_id"]]) if w["level"] == "block"]
    assert "Close Google Chrome and retry" in blocks[0]["message"]
    result = acquire(identified_case, [history["item_id"]], EXAMINER, confirmed=True)
    assert result["blocked"] == [history["item_id"]] and result["records"] == []


def test_live_home_detection(tmp_path):
    assert acquire_module.is_live_home(str(Path.home()))
    assert not acquire_module.is_live_home(str(tmp_path))
    assert acquire_module.app_is_running("NotAnApp") is False
