import hashlib
import json

import pytest
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

import core.decrypt as decrypt
from core.analyze import run_analysis
from core.case import CaseError, read_json
from core.custody import read_entries
from core.decrypt import DECRYPTION_FILE, decrypt_value, derive_key, run_decryption
from core.report import generate_report
from tests.conftest import EXAMINER
from tests.fixtures import SAFE_STORAGE_PASSWORD

KNOWN_PW = SAFE_STORAGE_PASSWORD
COOKIE_PLAINTEXT = "secret-cookie-value-XYZ"
PASSWORD_PLAINTEXT = "SuperSecretPassword123"


def key() -> bytes:
    return derive_key(KNOWN_PW)


def v10(text: str, cookie: bool) -> bytes:
    body = text.encode()
    if cookie:
        body = hashlib.sha256(b"example.com").digest() + body
    return b"v10" + AES.new(key(), AES.MODE_CBC, decrypt.IV).encrypt(pad(body, 16))


@pytest.fixture
def decryptable_case(acquired_case, monkeypatch):
    monkeypatch.setattr(decrypt, "safe_storage_password", lambda app: KNOWN_PW)
    run_analysis(acquired_case, EXAMINER)
    return acquired_case


def test_scheme_round_trips_cookie_and_password():
    assert decrypt_value(v10(COOKIE_PLAINTEXT, True), key(), is_cookie=True) == (COOKIE_PLAINTEXT, "")
    assert decrypt_value(v10(PASSWORD_PLAINTEXT, False), key(), is_cookie=False) == (PASSWORD_PLAINTEXT, "")
    assert decrypt_value(b"", key(), True) == ("", "empty_value")
    assert decrypt_value(b"plainish", key(), True) == ("", "not_v10_not_decrypted")
    assert decrypt_value(b"v10" + b"\x00" * 16, key(), False)[1] == "decrypt_failed"


def test_derive_key_matches_the_documented_parameters():
    assert derive_key(KNOWN_PW) == hashlib.pbkdf2_hmac("sha1", KNOWN_PW.encode(), b"saltysalt", 1003, 16)
    assert len(derive_key(KNOWN_PW)) == 16


def test_authorisation_is_required(acquired_case):
    with pytest.raises(CaseError, match="authorisation"):
        run_decryption(acquired_case, EXAMINER, confirmed=False)


def test_decryption_off_leaves_the_core_run_unchanged(acquired_case, monkeypatch):
    monkeypatch.setattr(decrypt, "safe_storage_password", lambda app: KNOWN_PW)
    first = run_analysis(acquired_case, EXAMINER)
    second = run_analysis(acquired_case, EXAMINER)
    assert second["evidence_set_sha256"] == first["evidence_set_sha256"]
    assert not (acquired_case / DECRYPTION_FILE).exists()


def test_known_values_decrypt_and_are_kept_separate(decryptable_case):
    before = read_json(decryptable_case / "logs" / "analysis.json")["evidence_set_sha256"]
    document = run_decryption(decryptable_case, EXAMINER, confirmed=True, apps=["Chrome"])
    values = {r["decrypted_value"] for r in document["records"]}
    assert COOKIE_PLAINTEXT in values and PASSWORD_PLAINTEXT in values
    assert {r["artifact_type"] for r in document["records"]} == {"cookie_value", "login_password"}
    assert all(r["derived"] == "true" and r["parser"] == "decrypt_chromium@1.0" for r in document["records"])
    assert "column=encrypted_value" in next(r["source_location"] for r in document["records"]
                                            if r["artifact_type"] == "cookie_value")
    after = run_analysis(decryptable_case, EXAMINER)["evidence_set_sha256"]
    assert after == before
    assert document["decrypted_set_sha256"] != before and document["excluded_from_evidence_set_hash"]


def test_custody_records_the_authorised_decryption(decryptable_case):
    run_decryption(decryptable_case, EXAMINER, confirmed=True, apps=["Chrome"])
    actions = [e["action"] for e in read_entries(decryptable_case)]
    assert "DECRYPTION_AUTHORISED" in actions and "DECRYPTED" in actions and "DECRYPTION_COMPLETE" in actions
    authorised = next(e for e in read_entries(decryptable_case) if e["action"] == "DECRYPTION_AUTHORISED")
    assert authorised["actor"] == EXAMINER and "excluded" in authorised["details"]["note"].lower()


def test_demo_key_decrypts_demo_values_and_is_labelled(acquired_case):
    run_analysis(acquired_case, EXAMINER)
    document = run_decryption(acquired_case, EXAMINER, confirmed=True, apps=["Chrome"], use_demo_key=True)
    assert document["key_source"] == "demo_synthetic_key" and document["demonstration"] is True
    values = {r["decrypted_value"] for r in document["records"]}
    assert COOKIE_PLAINTEXT in values and PASSWORD_PLAINTEXT in values
    authorised = next(e for e in read_entries(acquired_case) if e["action"] == "DECRYPTION_AUTHORISED")
    assert authorised["details"]["key_source"] == "demo_synthetic_key"
    assert "DEMONSTRATION" in authorised["details"]["note"]


def test_missing_keychain_fails_cleanly_without_aborting(acquired_case, monkeypatch):
    def no_key(app):
        raise decrypt.DecryptionError("the 'Chrome Safe Storage' key is not available in this login Keychain.")
    monkeypatch.setattr(decrypt, "safe_storage_password", no_key)
    document = run_decryption(acquired_case, EXAMINER, confirmed=True, apps=["Chrome"])
    assert document["derived_record_count"] == 0
    assert any("not available" in p for p in document["problems"])
    assert document["apps_detail"][0]["keychain_available"] is False
    actions = [e["action"] for e in read_entries(acquired_case)]
    assert "DECRYPTION_FAILED" in actions


def test_report_writes_derived_files_and_excludes_plaintext_from_evidence(decryptable_case):
    run_decryption(decryptable_case, EXAMINER, confirmed=True, apps=["Chrome"])
    result = generate_report(decryptable_case, EXAMINER)
    folder = result["folder"]
    assert "evidence_decrypted.csv" in result["outputs"] and "evidence_decrypted.json" in result["outputs"]
    evidence = (folder / "evidence.json").read_text()
    assert COOKIE_PLAINTEXT not in evidence and PASSWORD_PLAINTEXT not in evidence
    derived = json.loads((folder / "evidence_decrypted.json").read_text())
    assert derived["decryption"]["excluded_from_evidence_set_hash"]
    assert COOKIE_PLAINTEXT in (folder / "evidence_decrypted.json").read_text()
    html = (folder / "report.html").read_text()
    assert "Authorised decryption" in html and "Decrypted-set hash" in html
    assert COOKIE_PLAINTEXT not in html and PASSWORD_PLAINTEXT not in html


def test_report_shows_tested_against_table(analysed_case):
    case_dir, _ = analysed_case
    result = generate_report(case_dir, EXAMINER)
    html = (result["folder"] / "report.html").read_text()
    assert "Tested against" in html and "Validation basis" in html
    assert "chatgpt_mapping/v1" in html and "claude_chat_messages/v1" in html
