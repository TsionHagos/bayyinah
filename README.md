# Bayyinah — Digital Forensics Tool (SEC-435)

A single-workstation forensic tool that **identifies, acquires, examines and reports** browser and AI-app
artifacts on macOS for five sources: **Google Chrome, Microsoft Edge, ChatGPT, Claude and Safari**.
Chrome, Edge and the Electron builds of ChatGPT and Claude share Chromium storage formats and one extraction
engine. Safari uses WebKit formats and has its own parsers. The native ChatGPT app (`com.openai.chat`) is
detected and preserved. Everything runs offline with free, open-source libraries only.

The tool is a five-stage wizard. Each stage must finish before the next one unlocks, and each stage names
the forensic standard it serves.

## Operating assumptions

1. Runs on macOS with **Python 3.11**.
2. The investigator has a **copy of the subject's home folder**, or read access to it.
3. The target apps are **closed before acquisition** (open apps lock their databases).
4. The tool **never writes to, renames or deletes any source file**.
5. The tool runs **fully offline**: no network calls at any stage.

**In scope:** History, Cookies (metadata only), Login Data (site and username only), Web Data (autofill),
Bookmarks, Preferences, Local Storage, IndexedDB and Cache for the Chromium apps; History.db (with deletion
tombstones), Bookmarks and Reading List, Last Session, Top Sites, Cookies.binarycookies (metadata only), LocalStorage,
IndexedDB and cache for Safari; file-level preservation of the native ChatGPT app.

By default the tool reports cookie values and saved passwords as metadata only; decryption is an **optional,
examiner-authorised module that is off unless turned on** (see *Optional authorised decryption* below).

**Out of scope of the default run:** decrypting passwords or cookie values (optional, authorised only), the native
ChatGPT app's encrypted conversation files, live memory capture, network capture, cloud or server-stored data,
mobile devices, and browsers other than Chrome, Edge and Safari.

## Install

Installation needs internet access once, to download the libraries. After that the tool runs offline.

```bash
cd forensic_tool
./setup.sh                               # creates .venv and installs the pinned dependencies (Python 3.11)
```

`setup.sh` is the one-command install for any Mac; set `PYTHON=/path/to/python3.11` if 3.11 is not on the PATH.
The manual equivalent:

```bash
cd forensic_tool
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.lock        # exact versions used to build and test the tool
```

`requirements.txt` lists the direct dependencies, pinned. `requirements.lock` is the full `pip freeze` of
the build environment and is the file to use when the results must be reproduced exactly.
`ccl_chromium_reader` is not published on PyPI. It is installed from its official GitHub repository,
pinned to one commit.

## Run

```bash
cd forensic_tool
./run.sh
```

Always start the tool with `./run.sh`. It runs Streamlit with the tool's own `.venv`, even when another project's
virtual environment is active in the Terminal. A bare `streamlit run app.py` can pick up a different Python
that lacks the tool's libraries. If that happens, the app shows a **Setup needed** page that names the missing
library and the Python in use, instead of starting.

Open the address it prints (`http://localhost:8501`). The server listens on `127.0.0.1` only, and Streamlit's
usage statistics are switched off in `.streamlit/config.toml`. Cases are written to `forensic_tool/cases/`.
To use another location, set `FORENSIC_CASES_DIR`.

**macOS permissions:** to read another user's folder, or protected app data on the live system, grant
*Full Disk Access* to the Terminal app that runs the tool (System Settings → Privacy & Security). Safari's
folders (`~/Library/Safari`, `~/Library/Containers/com.apple.Safari`, `~/Library/Cookies`) are always protected:
without Full Disk Access, macOS refuses to list them, and Stage 2 reports each refused folder with this advice
(custody action `SOURCE_ACCESS_DENIED`). The tool never raises its own privileges. If it cannot read a file, it
names the file and says that read access is needed.

## Distribution: running on another Mac

Bayyinah is a **local, offline, single-workstation** tool. It is not a hosted website and must not be deployed to a
server: it reads the subject machine's own files (and, if authorised, that machine's Keychain), so it only works
where the evidence physically is. To use it on another Mac, copy the `forensic_tool` folder there (the `.venv` and
`cases/` folders do not need to be copied), then run `./setup.sh` once and `./run.sh`. Nothing is sent anywhere.

## Demo mode vs. real evidence

There are two ways to use the tool, and **neither needs any file to be downloaded or extracted first**:

- **Demo mode (synthetic).** A ready-made subject folder, `demo_subject_home/`, ships with the tool. Regenerate it
  any time with `python -m tests.make_demo_home`. In Stage 2 paste the full path to `demo_subject_home`. It exercises
  every feature — Chrome, Edge, Safari, ChatGPT and Claude; deleted/superseded records; LevelDB audit; cache carving;
  AI↔browser correlation; and the v10 values for the decryption walkthrough. A sample watchlist, `demo_watchlist.txt`,
  is included for the Executive Hits feature. The folder is 100% synthetic and safe to share.

- **Live Mac (real evidence).** Point Stage 2 at a real folder on that machine — e.g. the user's home folder `~`, or a
  specific path such as `~/Library/Application Support/Google/Chrome`. The tool reads the live folders directly and
  makes its own read-only acquired copies; there is nothing to unzip or import. For Safari and other protected data,
  grant the Terminal **Full Disk Access** first (see *Run* above). A seized **disk image** is the only case that needs
  a prior step: mount or extract the image so its files appear as a normal folder, then point Stage 2 at that folder.

Decryption on the demo: the synthetic v10 values are genuine ciphertext, but a demo machine has no matching Keychain
key, so the live app shows decryption's honest "key not available" outcome. The before/after plaintext is proven with
the fake-key test suite (`python -m pytest tests/test_decrypt.py`). Real decryption only succeeds on a live Mac whose
own browser Keychain is present and unlocked.

## The five stages

| Stage | What happens | Standards |
| --- | --- | --- |
| 1. Case setup | Case ID, examiner, evidence label, notes and the AI-to-browser correlation window (± minutes, default 30) are recorded. `cases/<CaseID>/` is created with `acquired/`, `reports/` and `logs/`; `case.json` is written; `CASE_OPENED` is logged. | ACPO 4, ISO/IEC 27043 |
| 2. Identification | The chosen folder is scanned for all five sources: the Chromium apps under `Default/`, `Profile */` and the Electron app root, and under `~/Library/Caches/...`, where macOS keeps Chromium disk caches; Safari in both `~/Library/Safari` and its sandbox container `~/Library/Containers/com.apple.Safari/Data/Library` (plus `~/Library/Cookies` and `~/Library/WebKit` for older systems); and the native ChatGPT app's folders. Every file is listed with size, SHA-256 and modified time (UTC). Missing artifacts are recorded as *not found*. Nothing is copied. | ISO/IEC 27037, NIST collection |
| 3. Acquisition and preservation | Explicit confirmation is required. Each selected file, including `-wal`, `-shm` and `-journal` companions, is hashed at the source, copied with exclusive-create (an existing copy is never overwritten), made read-only and hashed again. Failed copies are excluded from analysis. If the subject folder is the live home folder and the app is running, the source is blocked: "Close … and retry". | ISO/IEC 27037, ACPO 1 |
| 4. Examination and analysis | Copies only. Each acquired copy is re-verified against its acquisition hash before parsing and again afterwards. SQLite is read from a disposable working copy. LevelDB stores are read in full and every entry gets an explicit state. Safari's WebKit files go to their own parsers. ChatGPT and Claude conversations are rebuilt turn by turn, cache bodies are carved into `carved/`, and AI turns are matched to browser history and downloads. One evidence table is built, then a correlation timeline. Every parse step is appended to `logs/processing_log.txt`. | ISO/IEC 27042, NIST examination and analysis |
| 5. Reporting | A new, time-stamped run folder in `reports/` receives `chain_of_custody.jsonl`, `evidence.csv`, `evidence.json`, `pivot_links.csv`, `leveldb_audit.csv`, `processing_log.txt`, `report.html` and `conversations/` (one JSON file and one transcript per AI conversation). Earlier runs are kept. | NIST reporting, ACPO 3 |

The order is enforced in the core library (`core/case.py → require_stage`), not only in the interface.

## Forensic soundness

- **Read-only sources.** Sources are only opened with `open(..., "rb")`. SQLite never opens a source or an
  acquired copy; it opens a temporary working copy.
- **SHA-256 everywhere.** Each file is hashed at identification, at the source during acquisition, and on the copy.
  The algorithm name is recorded next to every hash.
- **Append-only, hash-chained custody log.** Each line of `logs/chain_of_custody.jsonl` stores the SHA-256 of the
  line before it, so any edit or deletion is detected (`verify_chain`).
- **UTC everywhere.** Every timestamp is ISO-8601 UTC, for example `2026-12-02T18:30:00Z`.
- **Evidence separated from case metadata.** Evidence records contain no examiner, case ID, run time or
  machine-specific path. Source files are recorded relative to the subject's home folder.
- **Evidence-set hash.** The SHA-256 of the canonical JSON object `{"correlations": [...], "leveldb_audit": [...],
  "pivot_links": [...], "records": [...]}` (keys sorted, separators `,` and `:`, UTF-8). Records include
  reconstructed AI turns and carved-file records, whose content holds each carved file's SHA-256, so transcripts,
  pivots, carved files and the LevelDB audit are all covered. Optional decrypted output is deliberately **not** in it
  and has its own separate hash (see *Optional authorised decryption*). Two runs on the same acquired set give the
  same value, on any machine. To recompute it from a report:

  ```bash
  python3 -c "import json,hashlib,sys; e=json.load(open(sys.argv[1]))['evidence']; o={k:e[k] for k in ('correlations','leveldb_audit','pivot_links','records')}; print(hashlib.sha256(json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())" evidence.json
  ```

- **Fixed ordering.** Records are sorted by source app, source file, event time, record key, then record hash.

### Evidence table columns

`source_app`, `artifact_type`, `record_key`, `origin_or_url`, `content_or_value`, `event_time_utc`, `status`,
`record_state`, `flags`, `source_file`, `source_location`, `source_file_sha256`, `parser`, `record_sha256`.

- `record_state` is `live`, `superseded` or `deleted` (see *LevelDB audit* below; a Safari history tombstone is
  `deleted`). `status` is derived from it: `live` stays `live`, anything else is `possibly_deleted`.
- `source_location` is the exact place inside the source file, and `parser` is the parser module and version that
  produced the record (see *Explainable extraction* below).
- `flags` explains anything special about a record: `value_not_decrypted_by_design`,
  `password_not_extracted_by_design`, `decode_replaced` (undecodable bytes were replaced),
  `time_from_storage_commit` (a Local Storage value with no time of its own takes the commit time of its storage
  area), `structure_unreadable` (a raw entry kept from an IndexedDB store that could not be decoded),
  `schema_unrecognized` (an AI-app record that is not a known conversation format, or whose JSON is corrupt; kept
  verbatim), `alternate_branch` (a ChatGPT reply on a branch other than the one shown to the user),
  `partially_parsed` (a conversation where some messages could not be read),
  `content_encoding_<name>_not_decoded` (a carved cache body in an encoding other than gzip or deflate),
  `value_not_extracted_by_design` (a Safari cookie: only metadata and the value's length are reported),
  `history_tombstone` (Safari recorded that history was deleted), `icloud_synced_visit` (a Safari visit synced from
  another device), `blob_reference` (a WebKit IndexedDB record with a separate blob file), `ssv_undecoded` /
  `key_undecoded` (a WebKit value or key that could not be decoded, kept as raw bytes),
  `webkit_cache_best_effort` (decoded from the undocumented WebKit cache format), `native_format_not_parsed` and
  `encrypted_conversation_store` (native ChatGPT app files, preserved and hashed, not decrypted). The Stage 4
  *Explain this record* view states the meaning of every flag.

### Timestamps

Three epochs are converted to UTC:

- Chromium time is microseconds since 1601-01-01 UTC: `unix_seconds = chrome_value / 1000000 - 11644473600`.
- Mac absolute time (Safari History.db, LastSession, cookies) is seconds since 2001-01-01 UTC:
  `unix_seconds = mac_value + 978307200`.
- Unix time in seconds or milliseconds (JavaScript dates in web storage, WebKit `Date` values).


Units are chosen per field: History, Cookies, Login Data and Bookmarks use Chromium time; Web Data autofill uses
Unix seconds; JSON values in Local Storage and IndexedDB (for example `created_at`, `create_time`, `updatedAt`) are
detected as Unix seconds, milliseconds, microseconds, Chromium time or ISO-8601 text.

### Correlation

The timeline flags a browser visit (Chrome, Edge or Safari) to `chatgpt.com`, `chat.openai.com`, `openai.com`, `claude.ai`
or `anthropic.com` that falls within the case's correlation window (default 30 minutes) of a timed ChatGPT or Claude app record. The link records the gap
in seconds and whether the domain matches the app.

## Safari support (WebKit, separate parsers)

Safari runs through the same five stages. Each WebKit format has its own module; the Chromium code is not reused
for parsing.

| Artifact | Location (both places are checked) | Parser | What is extracted |
| --- | --- | --- | --- |
| History | `Library/Safari/History.db` and the container's `Safari/History.db` | `core/analyze_safari.py` | `history_visits` joined to `history_items` (URL, title, visit time, load result, redirect source, iCloud-synced flag); one `history_url` per item; `history_tombstones` as `deleted` records |
| Bookmarks, Reading List | `Bookmarks.plist` | `core/analyze_safari.py` (plistlib) | URL, title, folder path; Reading List date added and preview text |
| Last Session | `LastSession.plist` | `core/analyze_safari.py` | each open tab's URL, title and last visit time |
| Top Sites | `TopSites.plist` | `core/analyze_safari.py` | URL, title, rank |
| Cookies | `Library/Cookies/Cookies.binarycookies` and the container's `Cookies/` | `core/binarycookies.py` | domain, name, path, secure, HttpOnly, created, expires and last-access times, value length. **The value is never read into a record.** |
| LocalStorage | `WebKit/WebsiteData/.../LocalStorage/localstorage.sqlite3` and older `*.localstorage` | `core/analyze_webkit_storage.py` | key and UTF-16 value; origin from the `origin` file or the file name |
| IndexedDB | `WebKit/WebsiteData/.../IndexedDB/<hash>/IndexedDB.sqlite3` | `core/analyze_webkit_storage.py`, `core/webkit_serialized.py` | database, store, decoded key, decoded value (WebKit SerializedScriptValue: objects, arrays, Map, Set, Date, typed arrays, BigInt, UTF-16 and pooled strings) |
| Cache | `Caches/com.apple.Safari/WebKitCache/Version N/Records/...` and older `Cache.db` | `core/analyze_webkit_cache.py` | URL, MIME type, status, `Date` header; bodies carved with the Chromium carving rules |

Safari's LocalStorage and IndexedDB values from `claude.ai` or `chatgpt.com` go through the same AI adapters as
the desktop apps, so a Claude chat stored by Safari is rebuilt into turns and can pivot to Safari history. WebKit
removes deleted rows from these SQLite tables, so only live rows exist there; deleted browsing history is shown
through the tombstones. The WebKit cache layout is undocumented and is decoded best-effort.

The test data in `tests/data/webkit/` was written by WebKit itself (a `WKWebView` loading a local page), not
hand-built, so the decoders are checked against the real formats.

**Native ChatGPT app.** The current ChatGPT app for macOS is a native Swift app (`com.openai.chat`), not Chromium.
Its folders under `Application Support`, `Containers`, `Group Containers`, `Caches` and `HTTPStorages` are
identified, acquired and hashed, and each file becomes a `native_app_file` record with its detected format. Its
conversation files are encrypted by the app and are not decrypted, by design. To examine ChatGPT conversations from
such a system, use ChatGPT's own data export.

## Explainable extraction

Every record stores:

- `source_file`: the file it came from, relative to the subject's home folder;
- `source_location`: the exact place inside it, for example `table=history_visits rowid=3; joined history_items
  rowid=2`, `plist key path=SessionWindows[0].TabStates[1]`, `leveldb user_key=0x5f… seq=7`,
  `indexeddb database=… store=… key=… seq=…`, `page=0 cookie=0 file offset=32`, or a byte range in a cache file.
  For AI records it adds the path inside the stored value, for example `value path=chat_messages[1]`;
- `parser`: the module and version, for example `analyze_safari@1.0`. AI records show the chain, for example
  `analyze_webkit_storage@1.0 > claude_chat_messages/v1`.

Stage 4 has an **Explain this record** view: pick any record to see its source, location, parser steps, state,
the meaning of each flag and the commands to check it by hand on the acquired copy (`shasum`, `sqlite3` on a
scratch copy, `plutil -p`, `xxd`). Each parse step is also appended to `logs/processing_log.txt`: the item, the
parser function, the number of files, the main file's SHA-256, records by state, parser versions used and any notes.
The log is never rewritten; each run adds a block, and a copy goes into every report folder.

## LevelDB audit (`core/leveldb_reader.py`)

`core/leveldb_reader.py` is the only module that uses `ccl_chromium_reader` for LevelDB. Its docstring documents
the interface. Every LevelDB entry from Local Storage and IndexedDB gets one explicit state:

| State | Rule (applied to all versions of one key) |
| --- | --- |
| `live` | the newest version of the key, holding a value |
| `superseded` | an older value version, later overwritten |
| `deleted` | the key's newest entry is a deletion marker (every version of that key, and the marker itself) |

The audit table (`leveldb_audit` in `analysis.json` and `evidence.json`, `leveldb_audit.csv` in each report) lists
every entry with its app, store, origin, key (text and hex), sequence number, state, kind (`value`,
`deletion_marker` or `metadata`), value size, value SHA-256 and a short preview. Stage 4 and report section 5 show
counts per state and separate the non-live entries. Safari's storage is SQLite, so it has no LevelDB audit rows.

## AI-specific forensic intelligence (ChatGPT and Claude)

### Prompt and response reconstruction (`core/analyze_ai.py`, `core/ai_adapters.py`)

Every Local Storage and IndexedDB value from the ChatGPT or Claude app, or from a `chatgpt.com`, `chat.openai.com`
or `claude.ai` origin in a browser (Chrome, Edge or Safari), is offered to version-aware adapters. Each adapter has
a name, a schema version, a detect test and a parser: `chatgpt_mapping/v1` and `claude_chat_messages/v1`. A value
no adapter recognises is kept unchanged as a raw record flagged `schema_unrecognized` (unparsed). A new app schema is
supported by adding one adapter.

- **ChatGPT** (`mapping` graph): nodes are walked from the root(s) in sorted order, following each node's
  `children` list. The path ending at `current_node` is the main branch; other replies are kept and flagged
  `alternate_branch`. Extracted: `conversation_id`, `title`, `model_slug` (or `default_model_slug`), role,
  `create_time`, system messages and custom instructions (`user_editable_context`).
- **Claude** (`chat_messages` list): messages are ordered by `index` into Human → Assistant turns. Extracted:
  `uuid`, `name`, `model`, `sender`, `created_at`, `updated_at`, text (plain or content blocks) and attachments
  (file name, type, size and the first 200 characters of extracted text).

Each report run writes every conversation to `conversations/<source app>-<AI>-<thread id>.json` (thread id, title,
model, created and updated times, adapter, and the ordered messages with role, text, timestamp, attachments,
state and provenance) and to a readable `.txt` transcript next to it.

Each conversation gives one `ai_conversation` record and one `ai_turn` record per message. Deletion is judged per
turn: if a message appears only in an older, superseded version of the conversation, that turn is
`possibly_deleted`. A turn found in several versions is reported once, preferring the live version. Values that are
not a known format are kept unchanged with `schema_unrecognized`.

### AI-to-browser pivots (`core/correlate.py`)

URLs, domains and file names (`.pdf .docx .doc .xlsx .xls .csv .pptx .ppt .png .jpeg .jpg .gif .webp .py .zip
.txt .json`) are pulled from each AI turn's text and attachment names with fixed regular
expressions. They are matched against Chrome, Edge and Safari `history_visit`, `history_url` and `download` records within
the case's window (`correlation_window_seconds` in `case.json`, default 1800):

| `pivot_type` | Meaning |
| --- | --- |
| `url_match` | The turn mentions the exact URL that was visited or downloaded. |
| `download_match` | The turn mentions the file name of a download (target path or URL file name). |
| `domain_proximity` | The turn mentions the domain of a visited page, with no stronger match for that pair. |

Columns: `pivot_type`, `indicator`, `ai_app`, `ai_time_utc`, `browser_app`, `browser_time_utc`,
`time_delta_seconds` (browser time minus AI time), `ai_record_sha256`, `browser_record_sha256`. Rows are sorted by
`ai_time_utc`, `indicator`, `ai_record_sha256`. They are written to `pivot_links.csv`, `evidence.json` and report
section 6.

### Cache carving (`core/carve_cache.py`)

A pure-Python Simple Cache reader handles `<hash>_0` (headers and body), `<hash>_1` (stream 2) and `f_*`
(external body) files. It reads the key (URL), `Content-Type`, `Date` and body; gzip and deflate bodies are
decompressed. The type is decided by magic bytes (PNG, JPEG, GIF, WebP, PDF, ZIP, JSON, text) and the file is
written read-only to `cases/<CaseID>/carved/<app>/<sha256>.<ext>`; `acquired/` is never written to. Each file gives
a `cached_file` record. Entries over 25 MB, corrupt entries and unknown types are noted and skipped, and the run
continues. The custody log gets `CARVED_FILES` and `PIVOTS_FOUND` entries.

## Optional authorised decryption (`core/decrypt.py`)

Off by default. The core run never decrypts anything, and its evidence-set hash is unchanged whether or not this
module is ever used. An examiner may enable it in Stage 4, choose Chrome and/or Edge, and confirm. It then decrypts
Chrome/Edge **cookie values** and **saved-login passwords** from the acquired copies.

How Chromium protects these values on macOS, implemented exactly:

1. The Safe Storage key is read from the login Keychain with the macOS `security` tool — service `Chrome Safe
   Storage` (Edge: `Microsoft Edge Safe Storage`).
2. The AES key is derived with PBKDF2-HMAC-SHA1: password = that Keychain value, salt `b"saltysalt"`, 1003
   iterations, 16-byte key (`hashlib.pbkdf2_hmac`, standard library).
3. Each value: require the 3-byte `v10` prefix, decrypt with AES-128-CBC (IV = 16 spaces, `pycryptodome`), remove
   PKCS7 padding. Recent Chrome prepends a 32-byte SHA-256 domain hash to cookie plaintext, so 32 bytes are stripped
   for cookies, never for passwords.

Forensic framing:

- **Explicit authorisation.** It runs only on confirmation. The custody log records `DECRYPTION_AUTHORISED`,
  `DECRYPTED`, `DECRYPTION_FAILED` and `DECRYPTION_COMPLETE` with the examiner, UTC time and what was decrypted.
- **Sources untouched.** Only the acquired copy is read, through a disposable working copy; no source or acquired
  file is modified.
- **Kept out of the core hash.** The Keychain key is specific to the subject's machine and account, so decrypted
  output cannot reproduce elsewhere. Plaintext is therefore **excluded from the evidence-set hash** and written to a
  separate derived output, `evidence_decrypted.csv` / `evidence_decrypted.json`, with its **own** `decrypted_set`
  hash. The encrypted form is still reported alongside it. This keeps the "identical evidence-set hash on any
  machine" guarantee intact.
- **Honest limit, stated in the UI and the report.** Decryption works only when the subject's login Keychain is
  present and unlocked; a disk image without the Keychain key cannot be decrypted.

If `pycryptodome` is missing, the core tool still runs; only decryption is unavailable, and it says so.

## Tested-against environment (`core/tested_versions.py`)

To make schema-dependent parsing transparent, the build-and-test environment is recorded in `case.json` at case
creation and shown in the report appendix: the macOS and Python versions, the app versions on the build machine, the
basis on which each format was validated (synthetic fixtures, Chrome-written IndexedDB, or WebKit-generated data),
and the app schema each AI adapter was validated against. When an AI store does not match a known adapter it degrades
to a labelled `schema_unrecognized` raw record rather than failing, so an unknown app version never aborts the run.

## Keyword / IOC watchlist and Executive Hits (`core/watchlist.py`)

An optional triage layer over the records already extracted in Stage 4. It never touches acquisition or parsing, and
it is deliberately kept out of the evidence-set hash so that hash stays independent of examiner input. In Stage 4 the
examiner loads a local `.txt` watchlist: one term per line, where a plain line is a case-insensitive keyword or domain
substring, a line beginning `re:` is a regular expression (case-insensitive), and a line beginning `#` is a comment.
Each term is matched against the text fields of every record (origin/URL, content or value, record key and source
file name). The watchlist's SHA-256 is recorded in `case.json`, a `WATCHLIST_LOADED` custody event logs the examiner,
UTC time and hash, and a `HITS_FOUND` event logs the counts. Hits are sorted by a stable key — source app, then UTC
time, then record SHA-256 — so the output is byte-identical across runs on the same records and watchlist.

The report surfaces an **Executive hits** section at the very top of `report.html` (before the case header): the
terms with their hit counts, then every matching record with its source app, artifact type, UTC time, state and
in-file location. The same rows are written to `executive_hits.csv`. Running with no watchlist leaves the tool, its
outputs and the evidence-set hash exactly as before.

## Standard timeline export for interoperability (`core/timeline_export.py`)

An optional, additional export that does not change any existing output or the evidence-set hash. From Stage 4 the
examiner exports the unified timeline as `exports/timeline.jsonl` — one JSON object per line in the field shape
[Timesketch](https://timesketch.org/) ingests: `message`, `datetime` (ISO-8601 UTC) and `timestamp_desc`, plus
`source_app`, `artifact_type`, `url`, `record_sha256` and `state`. The same columns are offered as `exports/timeline.csv`.
Lines are ordered deterministically by `datetime` then `record_sha256`, so re-exporting produces a byte-identical file.
Each export file is hashed into the chain of custody and a `TIMELINE_EXPORTED` event is logged. The report states the
export targets Timesketch ingestion; Plaso is named only as a possible downstream consumer, never as an import path,
and CASE/UCO alignment is described as future work — the tool makes no CASE/UCO compliance claim.

## Interface and report layout

The Streamlit app and `report.html` share one shell, built in `core/branding.py` so the two never drift apart.
It uses only inline CSS, inline SVG and macOS system fonts (`Georgia, serif` for headings and brand text,
`-apple-system, BlinkMacSystemFont, sans-serif` for interface text, `ui-monospace, SFMono-Regular, monospace` for
hashes and UTC times). No stylesheet, font or image is loaded from anywhere.

- **Top bar** (black, sticky): a circular magnifying-glass emblem on the left; in the app, the five-stage stepper
  (✓ for completed stages, bold with an amber underline for the current stage, grey `#777777` for locked stages);
  in the report, jump links to Summary, Standards, Inventory, Custody, Findings, Timeline and Integrity; on the
  right, the case ID and an `OFFLINE · READ-ONLY` badge. Streamlit's own header is hidden. On narrow screens the
  stepper or links scroll sideways in one row.
- **Footer** (light grey): emblem, the five standards, tool name and version with the Python runtime, and the case
  ID, `SHA-256` and evidence-set hash (`Pending analysis` until Stage 4 has run). The hash wraps and is never
  clipped.
- **Print:** the report's top bar becomes `position: static`, so it never covers content in a printout or PDF.

## Error handling

| Situation | Behaviour |
| --- | --- |
| App running / database locked | `-wal`/`-shm` or a non-empty journal raises a warning. On the live home folder, a running app blocks acquisition of its sources. The copy is never forced. |
| WAL / SHM companions | Copied with the database and replayed in the analysis working copy, so committed data is kept. |
| Safari folder refused by macOS | Listed under *Folders macOS refused to open* with the Full Disk Access advice; logged as `SOURCE_ACCESS_DENIED`. |
| Undecodable WebKit value, key or cache record | Kept as raw bytes with `ssv_undecoded` / `key_undecoded`, or noted and skipped; the run continues. |
| A file shared by two items (a WebKit `origin` file) | Copied once; the second item verifies the existing copy (`ALREADY_ACQUIRED_VERIFIED`). |
| Source absent | Marked *not found* in the inventory and the report. The run continues. |
| Corrupt or partial LevelDB / IndexedDB | Readable records are kept and damaged regions are noted. An undecodable IndexedDB store falls back to `indexeddb_raw` records. The run is never aborted. |
| Encrypted cookie or password values | Never selected from the database. The report states they were not decrypted, by design. |
| Non-UTF-8 or binary content | Decoded with replacement and flagged `decode_replaced`, or shown as `<binary … sha256=… hex=…>`. |
| Permission denied | The exact path is reported with a note that read access is needed. Privileges are not raised. |
| Empty result | The report states that nothing was found locally. This is a valid outcome. |
| Re-run on an existing case | Acquired files are never overwritten. Each report run gets its own folder. |

A note on the ChatGPT app: the current ChatGPT app for macOS is a native app that keeps its data in
`~/Library/Application Support/com.openai.chat`, not in a Chromium layout. The tool preserves and hashes those
files (see *Safari support* above) but does not decrypt them.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest --cov=core --cov-report=term-missing
```

The suite builds a synthetic subject home folder (Chrome profile, corrupt second profile, Claude Electron
store and cache, ChatGPT Electron store, Safari History.db with a tombstone, Safari plists, real WebKit storage,
cookies and cache in the Safari container, a native ChatGPT folder, and Chrome cookie/login values encrypted as real `v10` ciphertext under a fixture key) and covers every acceptance criterion:

| Acceptance criterion | Test |
| --- | --- |
| 1. Identical evidence-set hash on re-run | `test_rerun_produces_identical_evidence_set_hash`, `test_same_evidence_on_another_machine_gives_same_hash` |
| 2. Source hashes unchanged by a full run | `test_sources_are_unchanged_by_a_full_run` |
| 3. Source/copy hash pair for every acquired file | `test_acquired_copies_match_and_are_read_only` |
| 4. Offline report with all eight sections | `test_report_has_eight_sections_in_order`, `test_report_is_self_contained_and_offline` |
| 5. Deleted conversation labelled `possibly_deleted` | `test_deleted_conversation_is_labelled_possibly_deleted` (Local Storage), `test_real_chromium_indexeddb_deleted_conversation_is_recovered` (IndexedDB written by Chrome) |
| 6. Free/open-source dependencies, no network call | `test_full_pipeline_makes_no_network_calls`; see the licence table below |
| 7. Stages cannot run out of order | `test_stages_cannot_run_out_of_order`, `test_jumping_ahead_is_refused` |
| 8. Re-run gives byte-identical transcripts, `pivot_links`, carved SHA-256s and evidence-set hash | `test_rerun_is_byte_identical_for_7a_outputs`, `test_rerun_produces_identical_evidence_set_hash` |
| 12. Safari through all five stages with its own parsers | `tests/test_safari.py`, `tests/test_webkit_formats.py` |
| 13A. Any report record traces to its exact source location | `test_every_record_traces_to_an_exact_location`, `test_explain_*`, `test_processing_log_records_every_parse_step_and_is_append_only` |
| 13B. Every LevelDB record has an explicit state; live separated from deleted | `test_leveldb_audit_separates_live_superseded_and_deleted`, `test_assign_states_rules` |
| 13C. Conversations as structured JSON and transcripts; unknown schema kept unparsed | `test_report_writes_audit_log_and_conversation_exports`, `test_safari_web_storage_and_ai_conversations` |
| 13D. Safari, Chrome, Edge, ChatGPT and Claude in one workflow, free tools only | `test_absent_sources_are_reported_not_found`, `test_chatgpt_native_app_is_preserved_not_decrypted` |
| 14. Known cookie and password decrypt with authorisation; off by default behaves as before; derived output excluded from the core hash with its own hash; custody records it | `tests/test_decrypt.py` (`test_known_values_decrypt_and_are_kept_separate`, `test_decryption_off_leaves_the_core_run_unchanged`, `test_report_writes_derived_files_and_excludes_plaintext_from_evidence`, `test_custody_records_the_authorised_decryption`) |
| 15. Report shows a "tested against" table; an unknown schema degrades to a labelled raw dump | `test_report_shows_tested_against_table`, `test_corrupt_ai_json_is_preserved_verbatim` |
| 16. A watchlist gives a deterministic Executive Hits table at the top of the report; the watchlist hash is in `case.json`; no watchlist leaves the tool unchanged | `tests/test_watchlist.py` (`test_run_watchlist_records_hash_logs_and_is_deterministic`, `test_hits_are_sorted_by_stable_key`, `test_report_surfaces_executive_hits_at_top`, `test_report_without_watchlist_has_no_hits_section`) |
| 17. Timeline export matches the Timesketch field shape, re-exports byte-identically, is hashed into custody, and the report describes interoperability honestly | `tests/test_timeline_export.py` (`test_jsonl_lines_carry_timesketch_fields`, `test_re_export_is_byte_identical`, `test_export_is_hashed_into_custody_and_leaves_evidence_hash`, `test_report_describes_interoperability_honestly`) |

The AI features are covered in `tests/test_ai_forensics.py`: ChatGPT branch reconstruction and custom
instructions, Claude ordering and attachments, turn-level deletion, `schema_unrecognized`, all three pivot types
and the window, carving by magic bytes, read-only carved files, the 25 MB cap, and the report sections.

`tests/data/chromium_indexeddb/` holds a small IndexedDB store written by headless Google Chrome from a local test
page. It contains one conversation that was kept and one that was deleted. `tests/data/webkit/` holds LocalStorage,
IndexedDB, cookies and network-cache files written by WebKit from a local test page.

## Dependencies and licences

| Component | Licence |
| --- | --- |
| Python 3.11 (sqlite3, plistlib, struct, hashlib, pathlib, shutil, json, csv, datetime) | PSF |
| Streamlit | Apache-2.0 |
| pycryptodome (optional decryption only) | BSD-2-Clause / public domain |
| Jinja2 | BSD-3-Clause |
| ccl_chromium_reader, ccl_simplesnappy | MIT |
| Brotli, zstd (used by ccl_chromium_reader) | MIT / BSD |

## Project layout

```
forensic_tool/
  app.py                 Streamlit wizard, the five stages
  startup_check.py       stops with a plain message if the wrong Python is used
  run.sh                 launcher that always uses the tool's .venv
  ui_shell.py            Streamlit stepper and the CSS that fits the shell into Streamlit
  ui_analysis.py         Stage 4 views: results, Explain this record, LevelDB audit
  core/
    case.py              case setup, stage order (require_stage)
    identify.py          scan and list sources (Chromium apps)
    identify_macos.py    Safari and native ChatGPT discovery, Full Disk Access check
    discovery.py         shared discovery helpers
    acquire.py           copy and hash, pre-checks
    analyze.py           runs the parsers, verifies copies, evidence-set hash
    analyze_sqlite.py    History, Cookies, Login Data, Web Data
    leveldb_reader.py    the one wrapper around ccl_chromium_reader for LevelDB; state rules
    analyze_leveldb.py   Chromium Local Storage and IndexedDB records and the LevelDB audit
    analyze_safari.py    Safari History.db, plists and cookies
    binarycookies.py     Cookies.binarycookies reader (metadata only)
    analyze_webkit_storage.py  Safari LocalStorage and IndexedDB (SQLite)
    webkit_serialized.py WebKit SerializedScriptValue, IndexedDB key and origin decoders
    analyze_webkit_cache.py    WebKit network cache and Cache.db
    analyze_native.py    detect-and-preserve for the native ChatGPT app
    analyze_json.py      Bookmarks and Preferences
    analyze_cache.py     Chromium disk cache via ccl_chromium_reader
    analyze_ai.py        ChatGPT and Claude conversation and turn reconstruction
    ai_adapters.py       version-aware conversation adapters
    conversations.py     conversation grouping, JSON and transcript export
    explain.py           Explain this record
    processing_log.py    append-only processing log
    carve_cache.py       pure-Python Simple Cache carver
    decrypt.py           optional, authorised Chrome/Edge value decryption (off by default)
    tested_versions.py   the environment the tool was validated against
    correlate.py         unified timeline, browser-to-AI links and AI-to-browser pivots
    evidence.py          record format, sorting, value normalisation
    report.py            HTML, CSV, JSON output
    custody.py           append-only, hash-chained log
    hashing.py           SHA-256 helpers
    timeutil.py          Chromium, Mac absolute and Unix time to UTC ISO-8601
    branding.py          shared top bar, footer, emblem SVG and shell CSS
    parse_context.py     shared parser input and output types
  templates/
    report.html.j2       report template, no external assets
  tests/                 pytest suite and fixtures
  requirements.txt
  requirements.lock
  README.md
  ruff.toml              lint settings
  cases/                 output, created at run time (carved files go in cases/<CaseID>/carved/)
```
