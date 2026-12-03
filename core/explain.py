"""'Explain this record': where a record came from, what produced it, what its state and flags mean, and how
an examiner can check it by hand with free macOS tools against the acquired copy.
"""
import re
from typing import Any

STATE_MEANINGS = {
    "live": "The value is current in its store: the newest version of its key, or a row still present in its table.",
    "superseded": "An older version of a LevelDB key that a later write replaced. It is still readable in the files "
                  "but is no longer what the app would show.",
    "deleted": "The key or entry was deleted: LevelDB holds a newer deletion marker for it, or Safari keeps a "
               "tombstone that says this history was removed.",
}

FLAG_MEANINGS = {
    "superseded_version": "Older LevelDB version of a key that was later overwritten.",
    "key_deleted": "The newest LevelDB entry for this key is a deletion marker.",
    "decode_replaced": "Some bytes were not valid text and were replaced with U+FFFD when decoding.",
    "binary_value": "The value is binary; a hex preview is shown instead of text.",
    "time_from_storage_commit": "No time was inside the value, so the Local Storage commit time was used.",
    "structure_unreadable": "The IndexedDB structure could not be decoded, so the raw LevelDB entry is kept.",
    "schema_unrecognized": "Unparsed: no AI adapter recognised this value, so it is kept raw and unchanged.",
    "partially_parsed": "The conversation was parsed, but some parts of it had an unexpected shape.",
    "alternate_branch": "A ChatGPT message on an edited/regenerated branch, not the branch last shown.",
    "value_not_decrypted_by_design": "The encrypted cookie value was not decrypted, by design.",
    "value_not_extracted_by_design": "The cookie value was not extracted, by design; only its length is reported.",
    "password_not_extracted_by_design": "The saved password was not extracted, by design.",
    "history_tombstone": "Safari recorded that browsing history was deleted for this time range or URL.",
    "icloud_synced_visit": "Safari marks this visit as synced from another device via iCloud.",
    "blob_reference": "The IndexedDB record refers to a separate blob file kept next to the database.",
    "webkit_cache_best_effort": "The WebKit cache format is undocumented; this record was decoded best-effort.",
    "native_format_not_parsed": "Native app file preserved and hashed; its internal format is not parsed.",
    "encrypted_conversation_store": "Encrypted ChatGPT conversation file; not decrypted, by design.",
    "content_encoding_undecodable": "The cached body claimed a compression that could not be undone.",
    "ssv_undecoded": "The WebKit value could not be decoded and is kept as raw bytes.",
    "key_undecoded": "The WebKit IndexedDB key could not be decoded and is shown as hex.",
}

TYPE_MEANINGS = {
    "history_visit": "One visit to a URL.", "history_url": "One URL in history with its visit count.",
    "history_tombstone": "A Safari record that history was deleted.", "search_term": "A typed search.",
    "download": "A downloaded file.", "cookie": "Cookie metadata (no value).", "saved_login": "A saved login (no password).",
    "autofill": "A form autofill entry.", "bookmark": "A bookmark.", "reading_list": "A Safari Reading List item.",
    "session_tab": "A tab from Safari's last session.", "top_site": "A Safari Top Sites entry.",
    "preference": "A browser preference.", "preference_account": "A signed-in account.",
    "preference_extension": "An installed extension.", "local_storage": "A web Local Storage key and value.",
    "indexeddb": "An IndexedDB record.", "indexeddb_raw": "A raw LevelDB entry from an unreadable IndexedDB.",
    "ai_conversation": "An AI conversation header rebuilt from stored data.", "ai_turn": "One AI conversation message.",
    "cache_entry": "A cached HTTP response.", "cached_file": "A file carved out of the cache.",
    "native_app_file": "A preserved file from a native (non-Chromium) app.",
}

ROW = re.compile(r"table=(\w+) rowid=(\d+)")
BYTES = re.compile(r"bytes (\d+)-(\d+)")
FILE_OFFSET = re.compile(r"file offset=(\d+)")
PLIST = re.compile(r"plist key path=(\S+)")
JSON_PATH = re.compile(r"json path=(\S+)")
VALUE_PATH = re.compile(r"value path=(.+)$")


def flag_meanings(flags: str) -> list[dict[str, str]]:
    rows = []
    for flag in (f for f in flags.split(";") if f):
        rows.append({"flag": flag, "meaning": FLAG_MEANINGS.get(flag, "See the README's flag list.")})
    return rows


def parser_steps(parser: str) -> list[str]:
    steps = [part.strip() for part in parser.split(">")]
    lines = [f"Read from the source file by {steps[0]}."]
    lines += [f"Then rebuilt by the version-aware adapter {step}." for step in steps[1:]]
    return lines


def location_steps(location: str, path: str) -> list[str]:
    steps = []
    row = ROW.search(location)
    if row:
        steps.append(f"mkdir -p /tmp/verify && cp '{path}'* /tmp/verify/ && chmod u+w /tmp/verify/* && "
                     f"sqlite3 '/tmp/verify/{path.rsplit('/', 1)[-1]}' "
                     f"\"SELECT rowid, * FROM {row.group(1)} WHERE rowid = {row.group(2)};\"")
    span = BYTES.search(location)
    if span:
        start, end = int(span.group(1)), int(span.group(2))
        steps.append(f"tail -c +{start + 1} '{path}' | head -c {end - start} | xxd | head")
    offset = FILE_OFFSET.search(location)
    if offset:
        steps.append(f"xxd -s {offset.group(1)} -l 192 '{path}'")
    for pattern in (PLIST, JSON_PATH):
        match = pattern.search(location)
        if match:
            tool = "plutil -p" if pattern is PLIST else "python3 -m json.tool"
            steps.append(f"{tool} '{path}'   # then follow the key path {match.group(1)}")
    if "leveldb user_key=" in location or location.startswith("indexeddb database="):
        steps.append(f"LevelDB: list the entries of the folder containing '{path}' with ccl_chromium_reader "
                     "(the library this tool wraps) and find the key and sequence number shown above.")
    value = VALUE_PATH.search(location)
    if value:
        steps.append(f"Inside the stored value, follow {value.group(1)} to reach this exact item.")
    return steps


def explain_record(record: dict[str, str]) -> dict[str, Any]:
    path = f"acquired/{record['source_file']}"
    hash_check = f"shasum -a 256 '{path}'   # must print {record['source_file_sha256'] or '(hash of the folder files)'}"
    return {
        "title": f"{record['source_app']} · {record['artifact_type']}",
        "what": TYPE_MEANINGS.get(record["artifact_type"], record["artifact_type"]),
        "source_file": record["source_file"],
        "source_location": record["source_location"],
        "parser": record["parser"],
        "parser_steps": parser_steps(record["parser"]),
        "state": record["record_state"],
        "state_meaning": STATE_MEANINGS.get(record["record_state"], ""),
        "flags": flag_meanings(record["flags"]),
        "record_sha256": record["record_sha256"],
        "verify_steps": [hash_check] + location_steps(record["source_location"], path),
    }
