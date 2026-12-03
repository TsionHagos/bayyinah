import pytest

from core.acquire import acquire
from core.analyze import run_analysis
from core.case import create_case
from core.identify import save_inventory, scan
from tests.conftest import EXAMINER
from tests.make_scenarios import SCENARIOS, build_one


def run_pipeline(root, cases):
    case_dir = create_case(cases, "SCN", EXAMINER, "scenario")
    inventory = scan(root)
    save_inventory(case_dir, inventory, EXAMINER)
    acquire(case_dir, [i["item_id"] for i in inventory["items"]], EXAMINER, confirmed=True)
    return run_analysis(case_dir, EXAMINER)


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_each_scenario_builds_and_analyses(name, tmp_path):
    root = build_one(name, tmp_path / SCENARIOS[name][0])
    result = run_pipeline(root, tmp_path / "cases")
    assert "evidence_set_sha256" in result and len(result["evidence_set_sha256"]) == 64


@pytest.mark.parametrize("name", list(SCENARIOS))
def test_each_scenario_hash_is_deterministic(name, tmp_path):
    first = run_pipeline(build_one(name, tmp_path / "a"), tmp_path / "ca")
    second = run_pipeline(build_one(name, tmp_path / "b"), tmp_path / "cb")
    assert first["evidence_set_sha256"] == second["evidence_set_sha256"]


def test_build_one_refuses_existing_folder(tmp_path):
    target = tmp_path / "demo_minimal"
    build_one("minimal", target)
    with pytest.raises(FileExistsError):
        build_one("minimal", target)
