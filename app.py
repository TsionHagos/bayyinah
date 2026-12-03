import os
import traceback
from pathlib import Path
from typing import Any, Callable

import streamlit as st

from startup_check import stop_if_environment_is_wrong

stop_if_environment_is_wrong()

from core import TOOL_NAME, TOOL_TAGLINE, TOOL_VERSION  # noqa: E402
from core.acquire import acquire, load_inventory, precheck  # noqa: E402
from core.analyze import run_analysis  # noqa: E402
from core.case import (  # noqa: E402
    ACQUISITION_FILE,
    ANALYSIS_FILE,
    STAGES,
    DEFAULT_WINDOW_MINUTES,
    MAX_WINDOW_MINUTES,
    CaseError,
    case_dir_for,
    completed_stages,
    create_case,
    list_cases,
    load_case,
    read_json,
    resume_case,
)
from core.custody import verify_chain  # noqa: E402
from core.decrypt import DECRYPTION_FILE, SUPPORTED_APPS, run_decryption  # noqa: E402
from core.identify import APPS, scan, save_inventory, summarise_items  # noqa: E402
from core.report import generate_report  # noqa: E402
from core.timeline_export import (  # noqa: E402
    CSV_FILE as TIMELINE_CSV,
    JSONL_FILE as TIMELINE_JSONL,
    SUMMARY_FILE as TIMELINE_SUMMARY,
    run_timeline_export,
)
from core.watchlist import HITS_FILE, run_watchlist  # noqa: E402
from ui_analysis import render_analysis  # noqa: E402
from ui_shell import footer_block, top_bar_block  # noqa: E402

CASES_ROOT = Path(os.environ.get("FORENSIC_CASES_DIR", Path(__file__).resolve().parent / "cases"))

HELP = {
    1: ("Record who is responsible for this examination and what is being examined. The tool creates a case "
        "folder with acquired/, reports/ and logs/ and opens the append-only chain-of-custody log. "
        "Satisfies ACPO Principle 4 (the case officer is responsible) and ISO/IEC 27043 (a defined process starts here)."),
    2: ("Choose the copy of the subject's home folder. The tool looks for Chrome, Edge, ChatGPT, Claude and Safari "
        "data (Safari in both ~/Library/Safari and its sandbox container, and the native ChatGPT app's folders), "
        "lists every file with its size, SHA-256 and modified time, and records anything not found. Safari folders "
        "need Full Disk Access; a refused folder is reported, never forced. Files are only read; nothing is copied "
        "or changed. Satisfies ISO/IEC 27037 (identification) and NIST SP 800-86 (collection)."),
    3: ("Tick the sources to preserve and confirm. Each file is hashed at the source, copied into the case folder, "
        "made read-only and hashed again; the two hashes must match. Existing copies are never overwritten. "
        "Satisfies ISO/IEC 27037 (acquisition and preservation) and ACPO Principle 1 (no change to evidence)."),
    4: ("Parse the acquired copies only — never the originals. SQLite databases are opened as disposable working "
        "copies; LevelDB entries each get an explicit state (live, superseded or deleted); Safari's WebKit formats "
        "have their own parsers. Every record names its source file, its exact location inside it and the parser "
        "version that produced it — use 'Explain this record' below. ChatGPT and Claude conversations are rebuilt "
        "turn by turn by version-aware adapters, AI turns are matched to browser history and downloads, and cache "
        "bodies are carved into carved/. Each parse step is written to logs/processing_log.txt. "
        "Satisfies ISO/IEC 27042 and NIST SP 800-86 examination and analysis."),
    5: ("Write chain_of_custody.jsonl, evidence.csv, evidence.json, pivot_links.csv, leveldb_audit.csv, "
        "processing_log.txt, report.html and one JSON file plus one transcript per AI conversation into a new, "
        "time-stamped run folder. Earlier reports are kept. "
        "Satisfies NIST SP 800-86 reporting and ACPO Principle 3 (audit trail)."),
}


def init_state() -> None:
    st.session_state.setdefault("case_dir", "")
    st.session_state.setdefault("view", 1)
    st.session_state.setdefault("last_root", "")
    st.session_state.setdefault("acquire_result", None)


def current_case_dir() -> Path | None:
    value = st.session_state["case_dir"]
    return Path(value) if value else None


def done_stages() -> set[int]:
    case_dir = current_case_dir()
    return completed_stages(case_dir) if case_dir else set()


def is_unlocked(stage: int) -> bool:
    done = done_stages()
    return all(n in done for n in range(1, stage))


def render_stage_heading(number: int) -> None:
    stage = STAGES[number - 1]
    st.markdown(f'<div class="std">Stage {number} · {stage.standards}</div>', unsafe_allow_html=True)
    st.header(stage.name)
    with st.expander("Help — what this stage does and which standard it satisfies"):
        st.write(HELP[number])


def go_to(stage: int) -> None:
    st.session_state["view"] = stage


def close_case() -> None:
    st.session_state["case_dir"] = ""
    st.session_state["view"] = 1
    st.session_state["acquire_result"] = None


def render_navigation(number: int) -> None:
    st.divider()
    back, cancel, spacer, forward = st.columns([1, 1.4, 3, 1.4])
    back.button("← Back", disabled=number == 1, on_click=go_to, args=(number - 1,), key=f"back{number}",
                help="Return to the previous stage. Nothing is undone or deleted.")
    cancel.button("Cancel / close case", disabled=current_case_dir() is None, on_click=close_case, key=f"cancel{number}",
                  help="Close this case and return to case setup. All results stay in the case folder.")
    can_go = number < 5 and number in done_stages()
    label = f"Next: {STAGES[number].name} →" if number < 5 else "Finished"
    forward.button(label, disabled=not can_go, on_click=go_to, args=(number + 1,), key=f"next{number}", type="primary",
                   help="Unlocks once this stage is complete (ISO/IEC 27043 order).")


def run_safely(action: Callable[[], Any]) -> Any:
    try:
        return action()
    except (CaseError, FileNotFoundError, PermissionError, OSError) as error:
        st.error(str(error))
    except Exception as error:
        traceback.print_exc()
        st.error(f"Unexpected problem ({type(error).__name__}: {error}). Nothing was deleted; the full details were "
                 "printed in the Terminal window running the tool. Please keep them for the case notes.")
    return None


def progress_reporter(label: str) -> Callable[[int, int, str], None]:
    bar = st.progress(0.0, text=label)

    def update(done: int, total: int, path: str) -> None:
        bar.progress(done / total if total else 1.0, text=f"{label} {done}/{total} · …{path[-70:]}")

    return update


def case_summary(case_dir: Path) -> None:
    case = load_case(case_dir)
    cols = st.columns(4)
    cols[0].metric("Case ID", case["case_id"])
    cols[1].metric("Examiner", case["examiner"])
    cols[2].metric("Evidence source", case["evidence_source_label"])
    cols[3].metric("Opened (UTC)", case["opened_utc"])
    st.caption(f"Case folder: {case_dir}")


def new_case_form() -> None:
    with st.form("new_case"):
        case_id = st.text_input("Case ID", placeholder="e.g. SEC435-2026-001", help="Letters, digits, '.', '_' or '-'.")
        examiner = st.text_input("Examiner name", help="The person responsible for this examination (ACPO 4).")
        label = st.text_input("Evidence source label", placeholder="e.g. Exhibit 01 – copy of subject home folder")
        notes = st.text_area("Notes (optional)")
        window = st.number_input("AI-to-browser correlation window (± minutes)", min_value=1,
                                 max_value=MAX_WINDOW_MINUTES, value=DEFAULT_WINDOW_MINUTES, step=1,
                                 help="How far apart an AI turn and a browser event may be to count as a pivot. "
                                      "Stored in case.json so every re-run uses the same value.")
        submitted = st.form_submit_button("Create case and open chain of custody", type="primary")
    if submitted:
        case_dir = run_safely(lambda: create_case(CASES_ROOT, case_id.strip(), examiner, label, notes, int(window)))
        if case_dir:
            st.session_state["case_dir"] = str(case_dir)
            st.success(f"Case {case_id} created. CASE_OPENED was written to the chain-of-custody log.")
            st.rerun()


def open_case_form() -> None:
    cases = list_cases(CASES_ROOT)
    if not cases:
        st.info("No earlier cases were found in the cases folder.")
        return
    chosen = st.selectbox("Existing case", cases)
    if st.button("Open this case (logged as CASE_RESUMED)"):
        case_dir = case_dir_for(CASES_ROOT, chosen)
        if run_safely(lambda: resume_case(case_dir, load_case(case_dir)["examiner"])):
            st.session_state["case_dir"] = str(case_dir)
            st.session_state["view"] = max(done_stages() | {1})
            st.rerun()


def stage_case_setup() -> None:
    case_dir = current_case_dir()
    if case_dir:
        case_summary(case_dir)
        st.success("This case is open. Continue to Identification, or close it to start another case.")
        return
    mode = st.radio("Start", ["Create a new case", "Open an existing case"], horizontal=True)
    if mode == "Create a new case":
        new_case_form()
    else:
        open_case_form()


def use_live_home() -> None:
    st.session_state["root_input"] = str(Path.home())


def render_inventory(inventory: dict[str, Any]) -> None:
    rows = summarise_items(inventory["items"])
    files = sum(r["files"] for r in rows)
    cols = st.columns(3)
    cols[0].metric("Evidence items", len(rows))
    cols[1].metric("Files hashed", files)
    cols[2].metric("Apps present", sum(1 for a in inventory["apps"] if a["found"]))
    st.caption(f"Scanned {inventory['subject_root']} at {inventory['scanned_utc']} (UTC). Nothing was copied or changed.")
    st.dataframe(rows, hide_index=True)
    unreadable = [f for i in inventory["items"] for f in i["files"] if f["error"]]
    for f in unreadable[:20]:
        st.warning(f["error"])
    with st.expander(f"Not found ({len(inventory['not_found'])}) — absence is itself a finding"):
        st.dataframe(inventory["not_found"], hide_index=True)


def stage_identification(case_dir: Path) -> None:
    st.session_state.setdefault("root_input", st.session_state["last_root"])
    root = st.text_input("Subject home folder (the copy being examined)", key="root_input",
                         placeholder="/Volumes/Evidence/Users/subject",
                         help="The folder that contains the subject's Library folder.")
    st.button("Use this Mac's home folder (live system — close the apps first)", on_click=use_live_home)
    if root and not (Path(root).expanduser() / "Library").is_dir():
        st.warning("This folder has no Library subfolder, so it may not be a macOS home folder.")
    if st.button("Scan for sources (read-only)", type="primary", disabled=not root):
        st.session_state["last_root"] = root
        update = progress_reporter("Hashing files")
        inventory = run_safely(lambda: scan(root, update))
        if inventory and run_safely(lambda: save_inventory(case_dir, inventory, load_case(case_dir)["examiner"])):
            st.success("Identification recorded: SOURCE_IDENTIFIED was logged for every file.")
    if 2 in done_stages():
        render_inventory(load_inventory(case_dir))


def set_selection(item_ids: list[str], value: bool) -> None:
    for item_id in item_ids:
        st.session_state[f"sel::{item_id}"] = value


def selection_controls(items: list[dict]) -> None:
    every = [i["item_id"] for i in items]
    cols = st.columns(len(APPS) + 2)
    cols[0].button("Select all sources", on_click=set_selection, args=(every, True))
    cols[1].button("Clear selection", on_click=set_selection, args=(every, False))
    for col, app in zip(cols[2:], APPS, strict=True):
        ids = [i["item_id"] for i in items if i["app"] == app.name]
        col.button(f"All {app.name}", on_click=set_selection, args=(ids, True), disabled=not ids)


def source_checklist(items: list[dict]) -> list[str]:
    for app in APPS:
        app_items = [i for i in items if i["app"] == app.name]
        with st.expander(f"{app.name} — {len(app_items)} source(s)", expanded=bool(app_items)):
            if not app_items:
                st.caption("Not found on the subject folder.")
            for item in app_items:
                size = sum(f["size"] or 0 for f in item["files"])
                st.checkbox(f"{item['profile']} · {item['artifact_type']} · {len(item['files'])} file(s), {size:,} bytes",
                            key=f"sel::{item['item_id']}", help=item["relative_path"])
    return [i["item_id"] for i in items if st.session_state.get(f"sel::{i['item_id']}")]


def show_prechecks(inventory: dict[str, Any], selected: list[str]) -> None:
    for finding in precheck(inventory, selected):
        if finding["level"] == "block":
            st.error(finding["message"])
        else:
            st.warning(finding["message"])


def acquisition_table(case_dir: Path) -> None:
    path = case_dir / ACQUISITION_FILE
    if not path.exists():
        return
    files = read_json(path)["files"]
    verified = sum(1 for f in files if f["match"])
    st.subheader("Acquired evidence")
    st.caption(f"{verified} of {len(files)} file(s) verified: source SHA-256 equals copy SHA-256.")
    rows = [{"file": f["relative_path"], "status": f["status"], "match": f["match"],
             "source_sha256": f["source_sha256"], "copy_sha256": f["copy_sha256"], "note": f["message"]} for f in files]
    st.dataframe(rows, hide_index=True)


def stage_acquisition(case_dir: Path) -> None:
    inventory = load_inventory(case_dir)
    items = inventory["items"]
    if not items:
        st.info("No sources were identified, so there is nothing to acquire. This is a valid, reportable outcome.")
        return
    selection_controls(items)
    selected = source_checklist(items)
    show_prechecks(inventory, selected)
    confirmed = st.checkbox(f"I confirm: copy the {len(selected)} selected source(s) into this case folder. "
                            "Sources are only read; copies are hashed and made read-only.")
    if st.button(f"Acquire {len(selected)} source(s)", type="primary", disabled=not (confirmed and selected)):
        update = progress_reporter("Copying and hashing")
        result = run_safely(lambda: acquire(case_dir, selected, load_case(case_dir)["examiner"], confirmed, update))
        if result:
            failed = [r for r in result["records"] if not r["match"]]
            (st.error if failed else st.success)(
                f"{len(result['records']) - len(failed)} file(s) verified, {len(failed)} failed, "
                f"{len(result['blocked'])} source(s) blocked. Each file was logged in the chain of custody.")
    acquisition_table(case_dir)


def stage_analysis(case_dir: Path) -> None:
    has_previous = (case_dir / ANALYSIS_FILE).exists()
    label = "Re-run analysis on acquired copies" if has_previous else "Run analysis on acquired copies"
    if st.button(label, type="primary"):
        update = progress_reporter("Parsing")
        if run_safely(lambda: run_analysis(case_dir, load_case(case_dir)["examiner"], update)):
            st.success("Analysis complete. ANALYZED was logged for each artifact type.")
    if (case_dir / ANALYSIS_FILE).exists():
        render_analysis(read_json(case_dir / ANALYSIS_FILE))
    render_decryption(case_dir)
    render_watchlist(case_dir)
    render_timeline_export(case_dir)


def render_watchlist(case_dir: Path) -> None:
    with st.expander("Keyword / IOC watchlist (optional triage, OFF by default)", expanded=False):
        st.caption("Load a local .txt watchlist to flag extracted records. One term per line: a plain keyword or "
                   "domain (case-insensitive substring), 're:' for a regular expression, or '#' for a comment. "
                   "Matching is triage only: it never touches acquisition or parsing, and it is kept out of the "
                   "evidence-set hash. The watchlist's SHA-256 is recorded in case.json and logged.")
        uploaded = st.file_uploader("Watchlist (.txt)", type=["txt"], key="watchlist_file")
        if uploaded is not None and st.button("Load watchlist and find hits"):
            result = run_safely(lambda: run_watchlist(case_dir, load_case(case_dir)["examiner"],
                                                      uploaded.getvalue(), uploaded.name))
            if result:
                st.success(f"{result['hit_count']} hit(s) across {result['term_count']} term(s). "
                           "WATCHLIST_LOADED and HITS_FOUND were logged; the watchlist hash is in case.json.")
        if (case_dir / HITS_FILE).exists():
            document = read_json(case_dir / HITS_FILE)
            st.markdown("**Watchlist SHA-256 (separate from the evidence-set hash)**")
            st.code(document["watchlist_sha256"], language=None)
            st.dataframe(document["terms"], hide_index=True)
            for note in document["problems"]:
                st.warning(note)
            st.dataframe([{k: h[k] for k in ("term", "source_app", "artifact_type", "event_time_utc",
                                             "record_state", "origin_or_url")}
                          for h in document["hits"][:500]], hide_index=True)


def render_timeline_export(case_dir: Path) -> None:
    with st.expander("Standard timeline export (optional interoperability, OFF by default)", expanded=False):
        st.caption("Exports the unified timeline in the field shape Timesketch ingests (message, datetime, "
                   "timestamp_desc, plus source_app, artifact_type, url, record_sha256, state) as JSON Lines and "
                   "CSV. This is a separate, additional output: it does not change the evidence outputs or the "
                   "evidence-set hash. Plaso is a downstream consumer only, not an import path; CASE/UCO is future "
                   "work. The export files are hashed into the chain of custody.")
        if st.button("Export timeline (JSONL + CSV)"):
            result = run_safely(lambda: run_timeline_export(case_dir, load_case(case_dir)["examiner"]))
            if result:
                st.success(f"{result['row_count']} row(s) exported. TIMELINE_EXPORTED was logged.")
        if (case_dir / TIMELINE_SUMMARY).exists():
            document = read_json(case_dir / TIMELINE_SUMMARY)
            st.markdown("**Export hashes (recorded in the chain of custody)**")
            st.code(f"{document['jsonl_file']}  {document['jsonl_sha256']}\n"
                    f"{document['csv_file']}  {document['csv_sha256']}", language=None)
            for relative, mime in ((TIMELINE_JSONL, "application/x-ndjson"), (TIMELINE_CSV, "text/csv")):
                path = case_dir / relative
                if path.exists():
                    name = Path(relative).name
                    st.download_button(f"Download {name}", path.read_bytes(), file_name=name, mime=mime,
                                       key=f"tl::{name}")


def render_decryption(case_dir: Path) -> None:
    with st.expander("Authorised decryption (optional, OFF by default)", expanded=False):
        st.caption("Decrypts Chrome/Edge cookie values and saved-login passwords using the subject's macOS login "
                   "Keychain. This is DERIVED evidence: it is written to separate files with its own hash and is "
                   "excluded from the evidence-set hash, which stays identical on any machine. It works only when "
                   "the subject's Keychain is present and unlocked; a disk image without it cannot be decrypted.")
        apps = st.multiselect("Apps to decrypt", list(SUPPORTED_APPS), default=list(SUPPORTED_APPS),
                              key="decrypt_apps")
        demo_key = st.checkbox("Demonstration mode: use the synthetic demo key (decrypts the bundled demo data only; "
                               "does not use this machine's Keychain). Use this to show decryption on demo_subject_home.",
                               key="decrypt_demo_key")
        confirm = st.checkbox("I authorise decryption of the selected apps' acquired copies and understand the "
                              "output is derived evidence.", key="decrypt_confirm")
        if st.button("Decrypt now", disabled=not (confirm and apps)):
            result = run_safely(lambda: run_decryption(case_dir, load_case(case_dir)["examiner"], confirm, apps,
                                                       use_demo_key=demo_key))
            if result:
                st.success(f"{result['derived_record_count']} value(s) decrypted. DECRYPTION_AUTHORISED and "
                           "DECRYPTED were logged.")
        if (case_dir / DECRYPTION_FILE).exists():
            document = read_json(case_dir / DECRYPTION_FILE)
            st.markdown("**Decrypted-set hash (separate from the evidence-set hash)**")
            st.code(document["decrypted_set_sha256"], language=None)
            st.dataframe(document["apps_detail"], hide_index=True)
            for note in document["problems"]:
                st.warning(note)
            st.caption("Each row shows the stored ciphertext (encrypted_hex) next to the recovered plaintext.")
            st.dataframe([{k: r[k] for k in ("source_app", "artifact_type", "origin_or_url", "encrypted_hex",
                                              "decrypted_value")}
                          for r in document["records"][:500]], hide_index=True)


FILE_TYPES = {
    ".html": ("HTML report", "text/html"),
    ".csv": ("CSV spreadsheet", "text/csv"),
    ".json": ("JSON data", "application/json"),
    ".jsonl": ("JSON Lines log", "application/x-ndjson"),
    ".txt": ("Plain text", "text/plain"),
}


def file_type(name: str) -> tuple[str, str]:
    return FILE_TYPES.get(Path(name).suffix.lower(), ("File", "application/octet-stream"))


def download_row(folder: Path) -> None:
    names = ("report.html", "evidence.csv", "evidence.json", "pivot_links.csv", "leveldb_audit.csv",
             "executive_hits.csv", "evidence_decrypted.csv", "evidence_decrypted.json", "processing_log.txt",
             "chain_of_custody.jsonl")
    present = [n for n in names if (folder / n).exists()]
    for col, name in zip(st.columns(len(present)), present, strict=True):
        label, mime = file_type(name)
        ext = Path(name).suffix.lstrip(".").upper()
        col.download_button(f"⬇ {name}  ·  {ext}", (folder / name).read_bytes(), file_name=name, mime=mime,
                            help=f"{label} ({ext})", key=f"dl::{folder.name}::{name}")


def stage_reporting(case_dir: Path) -> None:
    ok, message = verify_chain(case_dir)
    (st.success if ok else st.error)(f"Chain-of-custody log: {message}")
    if st.button("Generate report (new time-stamped run folder)", type="primary"):
        result = run_safely(lambda: generate_report(case_dir, load_case(case_dir)["examiner"]))
        if result:
            st.success(f"Report written to {result['folder']}. REPORT_GENERATED was logged.")
    runs = sorted((p for p in (case_dir / "reports").iterdir() if p.is_dir()), reverse=True)
    for index, folder in enumerate(runs):
        with st.expander(f"Report run {folder.name}", expanded=index == 0):
            st.caption(str(folder))
            download_row(folder)


STAGE_VIEWS: dict[int, Callable[[Path], None]] = {
    2: stage_identification,
    3: stage_acquisition,
    4: stage_analysis,
    5: stage_reporting,
}


def render_stage(number: int) -> None:
    render_stage_heading(number)
    case_dir = current_case_dir()
    if number == 1:
        stage_case_setup()
    elif case_dir is None or not is_unlocked(number):
        earlier = min(n for n in range(1, number) if n not in done_stages())
        st.error(f"This stage is locked. Complete stage {earlier} ({STAGES[earlier - 1].name}) first — "
                 "ISO/IEC 27043 requires the stages to run in order.")
    else:
        STAGE_VIEWS[number](case_dir)
    render_navigation(number)


def main() -> None:
    st.set_page_config(page_title=f"{TOOL_NAME} · {TOOL_TAGLINE}", page_icon="🔎", layout="wide")
    init_state()
    case_dir = current_case_dir()
    case_id = case_dir.name if case_dir else ""
    view = st.session_state["view"]
    st.markdown(top_bar_block(case_id, done_stages(), view, is_unlocked), unsafe_allow_html=True)
    st.title(TOOL_NAME)
    st.caption(f"{TOOL_TAGLINE} · v{TOOL_VERSION} · offline · read-only sources · SHA-256 · UTC ISO-8601 timestamps")
    render_stage(view)
    st.markdown(footer_block(case_id, current_case_dir()), unsafe_allow_html=True)


main()
