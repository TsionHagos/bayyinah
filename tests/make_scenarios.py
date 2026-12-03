"""Build extra synthetic subject-home folders, each mimicking one investigation scenario.

Usage:
    python -m tests.make_scenarios              # builds all scenarios next to the project
    python -m tests.make_scenarios minimal      # builds only ./demo_minimal
    python -m tests.make_scenarios corrupt /tmp/x   # builds the 'corrupt' scenario at /tmp/x

Every folder is 100% synthetic (no real personal data) and safe to share. Paste a folder's path
into Stage 2 (Identification) of the tool. Each scenario is deterministic: rebuilding it and
re-running the analysis reproduces the same evidence-set hash.

Scenarios:
    full            The complete demo (all five apps, correlations, deleted + superseded, carving).
                    This is the existing ./demo_subject_home; see tests/make_demo_home.py.
    minimal         A low-activity user: one browser (Chrome) with history and bookmarks only,
                    no cookies/logins/local storage, and no desktop AI apps. Demonstrates source
                    detection and the "artifacts not found" table — absence is itself a finding.
    corrupt         A Chrome profile whose files are damaged or unreadable (bad SQLite, invalid
                    JSON, bad LevelDB magic, undecodable IndexedDB, unrecognised cache).
                    Demonstrates graceful degradation: readable data kept, damage noted in the
                    parsing-notes section, the run never aborts.
    webkit          Safari/WebKit data plus a native ChatGPT app folder. Demonstrates the WebKit
                    parsing path, the native-app "detect, preserve and hash but do not parse" path,
                    and the "not found" table for the Chromium browsers and Claude.
"""
import sys
from pathlib import Path

from tests.fixtures import (
    CHROME_BASE,
    build_corrupt_profile,
    build_history,
    build_json_files,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def build_minimal(root: Path) -> Path:
    chrome = root / CHROME_BASE / "Default"
    chrome.mkdir(parents=True)
    build_history(chrome / "History")
    (chrome / "History-journal").write_bytes(b"")
    build_json_files(chrome)  # Bookmarks + Preferences, nothing sensitive
    return root


def build_corrupt(root: Path) -> Path:
    # The main profile itself is damaged, so every parser meets a broken input and must degrade.
    build_corrupt_profile(root / CHROME_BASE / "Default")
    return root


def build_webkit(root: Path) -> Path:
    # build_safari also lays down a native ChatGPT app folder (detect-and-preserve path).
    from tests.safari_fixtures import build_safari
    build_safari(root)
    return root


SCENARIOS = {
    "minimal": ("demo_minimal", build_minimal),
    "corrupt": ("demo_corrupt", build_corrupt),
    "webkit": ("demo_webkit", build_webkit),
}


def build_one(name: str, target: Path) -> Path:
    if target.exists():
        raise FileExistsError(f"'{target}' already exists. Delete it or choose another folder.")
    return SCENARIOS[name][1](target)


def main(argv: list[str]) -> int:
    name = argv[1] if len(argv) > 1 else None
    if name is not None and name not in SCENARIOS:
        sys.stderr.write(f"Unknown scenario '{name}'. Choose from: {', '.join(SCENARIOS)}.\n")
        return 1
    chosen = [name] if name else list(SCENARIOS)
    override = Path(argv[2]).expanduser().resolve() if len(argv) > 2 else None
    for key in chosen:
        target = override if override else PROJECT_ROOT / SCENARIOS[key][0]
        try:
            build_one(key, target)
        except FileExistsError as error:
            sys.stderr.write(f"{error}\n")
            return 1
        sys.stdout.write(f"Built scenario '{key}':\n  {target}\n")
    sys.stdout.write("\nPaste a folder's path into Stage 2 (Identification) of the tool.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
