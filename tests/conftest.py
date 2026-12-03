import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.acquire import acquire  # noqa: E402
from core.analyze import run_analysis  # noqa: E402
from core.case import create_case  # noqa: E402
from core.identify import save_inventory, scan  # noqa: E402
from tests.fixtures import build_subject_home  # noqa: E402

EXAMINER = "Examiner One"


@pytest.fixture
def subject_home(tmp_path: Path) -> Path:
    return build_subject_home(tmp_path / "subject_home")


@pytest.fixture
def case_dir(tmp_path: Path) -> Path:
    return create_case(tmp_path / "cases", "CASE-001", EXAMINER, "Exhibit 01")


@pytest.fixture
def identified_case(case_dir: Path, subject_home: Path) -> Path:
    save_inventory(case_dir, scan(subject_home), EXAMINER)
    return case_dir


def all_item_ids(case_dir: Path) -> list[str]:
    from core.acquire import load_inventory
    return [i["item_id"] for i in load_inventory(case_dir)["items"]]


@pytest.fixture
def acquired_case(identified_case: Path) -> Path:
    acquire(identified_case, all_item_ids(identified_case), EXAMINER, confirmed=True)
    return identified_case


@pytest.fixture
def analysed_case(acquired_case: Path) -> tuple[Path, dict]:
    return acquired_case, run_analysis(acquired_case, EXAMINER)
