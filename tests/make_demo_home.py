"""Build a synthetic macOS subject-home folder that exercises every feature of the tool.

Usage:
    python -m tests.make_demo_home [target_folder]

With no argument it writes ./demo_subject_home. The folder is 100% synthetic (no real personal data) and safe to
share. Paste its path into Stage 2 (Identification) of the tool.

What it contains, and which feature each part demonstrates:
    Google Chrome profile  - history (incl. an AI-domain visit), downloads, bookmarks, preferences, Web Data,
                             Local Storage; cookie and saved-login values stored as real v10 ciphertext.
    A corrupt second Chrome profile - exercises the "readable kept, damage noted, run not aborted" path.
    Microsoft Edge profile - a copy of the Chrome profile, so the report shows a second Chromium browser.
    Claude app store       - LevelDB conversations with a superseded/deleted version (state audit, possibly_deleted).
    Claude cache           - cached files to carve (magic-byte typing, read-only carved output).
    Real Chromium IndexedDB- one kept and one deleted conversation written by headless Chrome.
    ChatGPT app store       - branched conversation + custom instructions (deep reconstruction).
    Native ChatGPT folder  - com.openai.chat (built by the base fixture), detect-and-preserve (hashed, not decrypted).
    Safari (WebKit)        - History.db with a tombstone, plists, WebKit storage, binarycookies, network cache.

Decryption note: the v10 cookie/password values are genuine ciphertext, but on a demo machine the browser's
Keychain key is absent, so the live app shows decryption's honest "key not available" path. The before/after
plaintext is proven with the fake-key test suite (tests/test_decrypt.py), not on synthetic data.
"""
import shutil
import sys
from pathlib import Path

from tests.fixtures import CHROME_BASE, build_subject_home

DEFAULT_TARGET = Path(__file__).resolve().parent.parent / "demo_subject_home"
EDGE_BASE = "Library/Application Support/Microsoft Edge"


def add_edge(root: Path) -> None:
    source = root / CHROME_BASE
    target = root / EDGE_BASE
    if source.is_dir() and not target.exists():
        shutil.copytree(source, target)


def build_demo_home(target: Path) -> Path:
    build_subject_home(target)
    add_edge(target)
    return target


def main(argv: list[str]) -> int:
    target = Path(argv[1]).expanduser().resolve() if len(argv) > 1 else DEFAULT_TARGET
    if target.exists():
        sys.stderr.write(f"'{target}' already exists. Delete it or choose another folder.\n")
        return 1
    build_demo_home(target)
    sys.stdout.write(
        f"Demo subject home folder created:\n  {target}\n\n"
        "Paste this path into Stage 2 (Identification) of the tool.\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
