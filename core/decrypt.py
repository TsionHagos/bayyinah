"""Optional, authorised decryption of Chromium-protected values on macOS (feature 14).

Off by default. It runs only when the examiner enables it and confirms, and only on the acquired copies.
It never touches a source or an acquired file: each database is read through a disposable working copy.
Its plaintext output is kept entirely separate from the main evidence set and has its own hash, so the core
tool's "identical evidence-set hash on any machine" guarantee is preserved — the Keychain key is specific to
the subject's machine and account, so decrypted output cannot reproduce elsewhere.

Scheme (Chrome/Edge, macOS):
    1. Read the Safe Storage password from the login Keychain with the `security` CLI
       (service "Chrome Safe Storage", or "Microsoft Edge Safe Storage" for Edge).
    2. Derive a 16-byte AES key: PBKDF2-HMAC-SHA1, salt b"saltysalt", 1003 iterations.
    3. For each value: require the 3-byte "v10" prefix, AES-128-CBC with IV = 16 spaces, remove PKCS7 padding.
       Recent Chrome prepends a 32-byte SHA-256 domain hash to cookie plaintext, so strip 32 bytes for cookies
       (never for passwords).

Honest limit: this works only when the subject's login Keychain is present and unlocked. A dead disk image
without the Keychain key cannot be decrypted, and the tool says so rather than pretending otherwise.
"""
import hashlib
import sqlite3
import subprocess
from pathlib import Path
from typing import Any

from core.analyze_sqlite import table_columns, working_copy
from core.case import ACQUISITION_FILE, CaseError, load_case, read_json, require_stage, write_json
from core.custody import append_entries
from core.evidence import safe_decode
from core.hashing import canonical_json, sha256_canonical, sha256_text
from core.timeutil import chrome_to_iso, now_utc_iso

MODULE = "decrypt_chromium@1.0"
DECRYPTION_FILE = "logs/decryption.json"
SUPPORTED_APPS = ("Chrome", "Edge")
# The synthetic key the bundled demo data is encrypted with. Selecting demo mode makes the module use this key
# instead of the macOS Keychain. It decrypts ONLY the synthetic demo values (real browser data is encrypted under
# the subject's real Keychain key, which this does not touch) and is labelled as a demonstration in every output.
DEMO_SAFE_STORAGE_PASSWORD = "fixture-safe-storage-key"
KEYCHAIN_SERVICES = {"Chrome": "Chrome Safe Storage", "Edge": "Microsoft Edge Safe Storage"}
SALT = b"saltysalt"
ITERATIONS = 1003
KEY_LENGTH = 16
IV = b" " * 16
V10_PREFIX = b"v10"
DOMAIN_HASH_LENGTH = 32
DERIVED_COLUMNS = ("source_app", "artifact_type", "record_key", "origin_or_url", "encrypted_hex",
                   "decrypted_value", "event_time_utc", "derived", "source_file", "source_location", "parser",
                   "record_sha256")
TARGETS = {"Cookies": "cookie_value", "Login Data": "login_password"}


class DecryptionError(Exception):
    pass


def safe_storage_password(app: str) -> str:
    service = KEYCHAIN_SERVICES[app]
    try:
        result = subprocess.run(["security", "find-generic-password", "-w", "-s", service],
                                capture_output=True, text=True, check=False)
    except OSError as error:
        raise DecryptionError(f"the macOS 'security' tool could not be run ({error}).") from error
    if result.returncode != 0:
        raise DecryptionError(
            f"the '{service}' key is not available in this login Keychain. Decryption needs the subject's own "
            "Keychain, present and unlocked; a disk image without it cannot be decrypted. The 'security' tool "
            f"returned: {result.stderr.strip() or 'item not found'}.")
    return result.stdout.strip()


def derive_key(password: str) -> bytes:
    return hashlib.pbkdf2_hmac("sha1", password.encode("utf-8"), SALT, ITERATIONS, KEY_LENGTH)


def aes_cbc_decrypt(ciphertext: bytes, key: bytes) -> bytes:
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
    except ImportError as error:
        raise DecryptionError("pycryptodome is not installed; decryption is unavailable. The core tool does not "
                              "need it. Install it with the tool's requirements to enable decryption.") from error
    return unpad(AES.new(key, AES.MODE_CBC, IV).decrypt(ciphertext), 16)


def decrypt_value(blob: bytes | None, key: bytes, is_cookie: bool) -> tuple[str, str]:
    if not blob:
        return "", "empty_value"
    if bytes(blob[:3]) != V10_PREFIX:
        return "", "not_v10_not_decrypted"
    try:
        plain = aes_cbc_decrypt(bytes(blob[3:]), key)
    except ValueError:
        return "", "decrypt_failed"
    if is_cookie and len(plain) >= DOMAIN_HASH_LENGTH:
        plain = plain[DOMAIN_HASH_LENGTH:]
    text, replaced = safe_decode(plain)
    return text, "decode_replaced" if replaced else ""


def derived_record(app: str, artifact_type: str, key: str, origin: str, encrypted_hex: str, value: str,
                   time_utc: str, source_file: str, location: str) -> dict[str, str]:
    record = {
        "source_app": app, "artifact_type": artifact_type, "record_key": key, "origin_or_url": origin,
        "encrypted_hex": encrypted_hex, "decrypted_value": value, "event_time_utc": time_utc, "derived": "true",
        "source_file": source_file, "source_location": location, "parser": MODULE,
    }
    record["record_sha256"] = sha256_canonical(record)
    return record


def cookie_rows(ctx_app: str, conn: sqlite3.Connection, key: bytes, rel: str) -> tuple[list[dict], int]:
    columns = table_columns(conn, "cookies")
    if "encrypted_value" not in columns:
        return [], 0
    wanted = [c for c in ("host_key", "name", "path", "creation_utc", "encrypted_value") if c in columns]
    records, failed = [], 0
    for row in conn.execute(f"SELECT rowid AS rowid, {', '.join(wanted)} FROM cookies ORDER BY rowid").fetchall():
        data = dict(row)
        blob = data.get("encrypted_value")
        value, note = decrypt_value(blob, key, is_cookie=True)
        if note and note != "decode_replaced":
            failed += 1
            continue
        record_key = f"cookie:{data.get('host_key', '')}|{data.get('name', '')}|{data.get('path', '')}"
        records.append(derived_record(
            ctx_app, "cookie_value", record_key, data.get("host_key", ""), bytes(blob or b"").hex(), value,
            chrome_to_iso(data.get("creation_utc")), rel, f"table=cookies rowid={data['rowid']} column=encrypted_value"))
    return records, failed


def login_rows(ctx_app: str, conn: sqlite3.Connection, key: bytes, rel: str) -> tuple[list[dict], int]:
    columns = table_columns(conn, "logins")
    if "password_value" not in columns:
        return [], 0
    wanted = [c for c in ("origin_url", "username_value", "date_created", "password_value") if c in columns]
    records, failed = [], 0
    for row in conn.execute(f"SELECT rowid AS rowid, {', '.join(wanted)} FROM logins ORDER BY rowid").fetchall():
        data = dict(row)
        blob = data.get("password_value")
        value, note = decrypt_value(blob, key, is_cookie=False)
        if note and note != "decode_replaced":
            failed += 1
            continue
        username = safe_decode(data.get("username_value") or b"")[0] if isinstance(data.get("username_value"), bytes) \
            else str(data.get("username_value") or "")
        record_key = f"login:{data.get('origin_url', '')}|{username}"
        records.append(derived_record(
            ctx_app, "login_password", record_key, data.get("origin_url", ""), bytes(blob or b"").hex(), value,
            chrome_to_iso(data.get("date_created")), rel, f"table=logins rowid={data['rowid']} column=password_value"))
    return records, failed


READERS = {"Cookies": cookie_rows, "Login Data": login_rows}


def acquired_targets(case_dir: Path, apps: list[str]) -> list[dict]:
    acquisition = read_json(case_dir / ACQUISITION_FILE)
    verified = {f["relative_path"] for f in acquisition["files"] if f["match"]}
    targets = []
    for item in acquisition["items"]:
        if item["app"] in apps and item["artifact_type"] in TARGETS and item["relative_path"] in verified:
            targets.append(item)
    return targets


def decrypt_target(case_dir: Path, item: dict, key: bytes) -> tuple[list[dict], int]:
    copy = case_dir / "acquired" / item["relative_path"]
    reader = READERS[item["artifact_type"]]
    with working_copy(copy) as conn:
        return reader(item["app"], conn, key, item["relative_path"])


def app_password(app: str, use_demo_key: bool) -> str:
    return DEMO_SAFE_STORAGE_PASSWORD if use_demo_key else safe_storage_password(app)


def decrypt_for_app(case_dir: Path, app: str, items: list[dict], use_demo_key: bool = False) -> dict[str, Any]:
    try:
        key = derive_key(app_password(app, use_demo_key))
    except DecryptionError as error:
        return {"app": app, "keychain_available": False, "records": [], "decrypted": 0, "failed": 0,
                "problem": f"{app}: {error}"}
    records, failed = [], 0
    for item in items:
        try:
            found, bad = decrypt_target(case_dir, item, key)
        except (sqlite3.DatabaseError, OSError) as error:
            return {"app": app, "keychain_available": True, "records": records, "decrypted": len(records),
                    "failed": failed, "problem": f"{app} {item['artifact_type']}: could not be read ({error})."}
        records.extend(found)
        failed += bad
    return {"app": app, "keychain_available": True, "records": records, "decrypted": len(records),
            "failed": failed, "problem": ""}


def decrypted_set_hash(records: list[dict]) -> str:
    return sha256_text(canonical_json(sorted(records, key=lambda r: r["record_sha256"])))


def custody_events(apps: list[str], results: list[dict], total: int, set_hash: str,
                   key_source: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = [("DECRYPTION_AUTHORISED", {
        "module": MODULE, "apps": apps, "scope": "Chrome/Edge cookie values and saved-login passwords",
        "key_source": key_source,
        "note": ("Derived evidence; excluded from the core evidence-set hash."
                 + (" DEMONSTRATION: a synthetic demo key was used, not the subject's Keychain."
                    if key_source == "demo_synthetic_key" else ""))})]
    for result in results:
        if result["decrypted"]:
            events.append(("DECRYPTED", {"app": result["app"], "records": result["decrypted"],
                                         "keychain_available": result["keychain_available"]}))
        if result["problem"]:
            events.append(("DECRYPTION_FAILED", {"app": result["app"], "reason": result["problem"],
                                                 "failed_values": result["failed"]}))
    events.append(("DECRYPTION_COMPLETE", {"derived_record_count": total, "decrypted_set_sha256": set_hash,
                                           "excluded_from_evidence_set_hash": True}))
    return events


def run_decryption(case_dir: Path, actor: str, confirmed: bool, apps: list[str] | None = None,
                   use_demo_key: bool = False) -> dict[str, Any]:
    case_dir = Path(case_dir)
    require_stage(case_dir, 4)
    if not confirmed:
        raise CaseError("Decryption needs your explicit authorisation and confirmation before it runs.")
    case = load_case(case_dir)
    chosen = [a for a in (apps or list(SUPPORTED_APPS)) if a in SUPPORTED_APPS]
    by_app: dict[str, list[dict]] = {}
    for item in acquired_targets(case_dir, chosen):
        by_app.setdefault(item["app"], []).append(item)
    results = [decrypt_for_app(case_dir, app, by_app.get(app, []), use_demo_key) for app in chosen]
    records = sorted((r for result in results for r in result["records"]),
                     key=lambda r: (r["source_app"], r["source_file"], r["record_key"], r["record_sha256"]))
    set_hash = decrypted_set_hash(records)
    key_source = "demo_synthetic_key" if use_demo_key else "subject_login_keychain"
    document = {
        "decrypted_utc": now_utc_iso(), "module": MODULE, "examiner": actor, "apps": chosen,
        "key_source": key_source, "demonstration": use_demo_key,
        "derived": True, "excluded_from_evidence_set_hash": True,
        "hash_method": ("SHA-256 over the canonical JSON list of derived decrypted records, sorted by "
                        "record_sha256. Separate from the core evidence-set hash, which never includes plaintext."),
        "decrypted_set_sha256": set_hash, "derived_record_count": len(records),
        "limitation": ("Decryption works only with the subject's login Keychain present and unlocked. A disk image "
                       "without the Keychain key cannot be decrypted, and these values do not reproduce on another "
                       "machine."),
        "apps_detail": [{k: v for k, v in r.items() if k != "records"} for r in results],
        "problems": [r["problem"] for r in results if r["problem"]],
        "records": records,
    }
    write_json(case_dir / DECRYPTION_FILE, document)
    append_entries(case_dir, case["case_id"], actor,
                   custody_events(chosen, results, len(records), set_hash, key_source))
    return document
