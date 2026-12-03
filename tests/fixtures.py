import json
import shutil
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from core.decrypt import DEMO_SAFE_STORAGE_PASSWORD
from tests.cache_writer import build_cache
from tests.leveldb_writer import local_storage_key, local_storage_meta, local_storage_value, write_log

CHROME_BASE = "Library/Application Support/Google/Chrome"
CLAUDE_BASE = "Library/Application Support/Claude"
CHATGPT_BASE = "Library/Application Support/ChatGPT"
CHATGPT_PROMPT = "Can you summarise https://example.org/report.pdf? I saved it as report.pdf."
SECRET_PASSWORD = b"SuperSecretPassword123"
SECRET_COOKIE = b"secret-cookie-value-XYZ"
# The demo subject home and the decryption demo mode must use the same key, so it lives in core.
SAFE_STORAGE_PASSWORD = DEMO_SAFE_STORAGE_PASSWORD
XSS_TITLE = "<script>alert('x')</script> Claude"
DELETED_TITLE = "Plan that was later deleted"
KEPT_TITLE = "Conversation still present"
REAL_INDEXEDDB = Path(__file__).resolve().parent / "data" / "chromium_indexeddb" / "file__0.indexeddb.leveldb"


def unix(text: str) -> int:
    return int(datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp())


def chrome_time(text: str) -> int:
    return (unix(text) + 11644473600) * 1000000


def encrypt_v10(plaintext: bytes, cookie_domain: str | None = None) -> bytes:
    import hashlib

    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad
    key = hashlib.pbkdf2_hmac("sha1", SAFE_STORAGE_PASSWORD.encode(), b"saltysalt", 1003, 16)
    body = plaintext if cookie_domain is None else hashlib.sha256(cookie_domain.encode()).digest() + plaintext
    return b"v10" + AES.new(key, AES.MODE_CBC, b" " * 16).encrypt(pad(body, 16))


def build_sqlite(path: Path, statements: list[str], rows: list[tuple[str, tuple]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path))
    for statement in statements:
        connection.execute(statement)
    for sql, values in rows:
        connection.execute(sql, values)
    connection.commit()
    connection.close()


def build_history(path: Path) -> None:
    build_sqlite(path, [
        "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER)",
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER)",
        "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, end_time INTEGER, total_bytes INTEGER, received_bytes INTEGER, mime_type TEXT, tab_url TEXT, referrer TEXT)",
        "CREATE TABLE downloads_url_chains (id INTEGER, chain_index INTEGER, url TEXT)",
        "CREATE TABLE keyword_search_terms (keyword_id INTEGER, url_id INTEGER, term TEXT, normalized_term TEXT)",
    ], [
        ("INSERT INTO urls VALUES (?,?,?,?,?,?)", (1, "https://claude.ai/chat/abc", XSS_TITLE, 1, 0, chrome_time("2026-12-01T10:00:00"))),
        ("INSERT INTO urls VALUES (?,?,?,?,?,?)", (2, "https://example.org/", "Example", 1, 1, chrome_time("2026-11-30T08:00:00"))),
        ("INSERT INTO urls VALUES (?,?,?,?,?,?)", (3, "https://www.google.com/search?q=forensics", "forensics - Google", 0, 0, chrome_time("2026-11-29T07:00:00"))),
        ("INSERT INTO visits VALUES (?,?,?,?)", (10, 1, chrome_time("2026-12-01T10:00:00"), 0)),
        ("INSERT INTO visits VALUES (?,?,?,?)", (11, 2, chrome_time("2026-11-30T08:00:00"), 1)),
        ("INSERT INTO downloads VALUES (?,?,?,?,?,?,?,?,?)", (1, "/Users/s/Downloads/report.pdf", chrome_time("2026-11-30T08:05:00"), chrome_time("2026-11-30T08:06:00"), 1000, 1000, "application/pdf", "https://example.org/", "")),
        ("INSERT INTO downloads_url_chains VALUES (?,?,?)", (1, 0, "https://example.org/report.pdf")),
        ("INSERT INTO keyword_search_terms VALUES (?,?,?,?)", (1, 3, "forensics", "forensics")),
    ])


def build_cookies(path: Path) -> None:
    build_sqlite(path, [
        "CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, path TEXT, creation_utc INTEGER, expires_utc INTEGER, last_access_utc INTEGER, is_secure INTEGER, is_httponly INTEGER)",
    ], [
        ("INSERT INTO cookies VALUES (?,?,?,?,?,?,?,?,?,?)", (".claude.ai", "sessionKey", SECRET_COOKIE.decode(), encrypt_v10(SECRET_COOKIE, "claude.ai"), "/", chrome_time("2026-12-01T09:59:00"), chrome_time("2027-12-01T09:59:00"), chrome_time("2026-12-01T10:00:00"), 1, 1)),
    ])


def build_login_data(path: Path) -> None:
    build_sqlite(path, [
        "CREATE TABLE logins (origin_url TEXT, signon_realm TEXT, username_value TEXT, password_value BLOB, date_created INTEGER, date_last_used INTEGER, times_used INTEGER)",
    ], [
        ("INSERT INTO logins VALUES (?,?,?,?,?,?,?)", ("https://claude.ai/login", "https://claude.ai/", "subject@example.com", encrypt_v10(SECRET_PASSWORD), chrome_time("2026-11-01T12:00:00"), chrome_time("2026-12-01T09:58:00"), 4)),
    ])


def build_web_data(path: Path) -> None:
    build_sqlite(path, [
        "CREATE TABLE autofill (name TEXT, value TEXT, value_lower TEXT, date_created INTEGER, date_last_used INTEGER, count INTEGER)",
    ], [
        ("INSERT INTO autofill VALUES (?,?,?,?,?,?)", ("email", "subject@example.com", "subject@example.com", unix("2026-10-01T09:00:00"), unix("2026-12-01T09:57:00"), 3)),
    ])


def build_json_files(profile: Path) -> None:
    bookmarks = {"roots": {"bookmark_bar": {"type": "folder", "name": "Bookmarks bar", "children": [
        {"type": "url", "id": "5", "name": "Claude", "url": "https://claude.ai/", "date_added": str(chrome_time("2026-09-01T09:00:00"))},
        {"type": "folder", "name": "Work", "children": [
            {"type": "url", "id": "6", "name": "Docs", "url": "https://docs.example.org/", "date_added": str(chrome_time("2026-09-02T09:00:00"))}]},
    ]}}}
    preferences = {
        "profile": {"name": "Person 1", "exit_type": "Normal", "creation_time": str(chrome_time("2026-01-01T00:00:00"))},
        "download": {"default_directory": "/Users/s/Downloads"},
        "account_info": [{"email": "subject@example.com", "full_name": "Subject Person"}],
        "extensions": {"settings": {"abcdefgh": {"state": 1, "install_time": str(chrome_time("2026-02-02T00:00:00")),
                                                 "manifest": {"name": "Helper", "version": "1.0"}}}},
    }
    (profile / "Bookmarks").write_text(json.dumps(bookmarks), encoding="utf-8")
    (profile / "Preferences").write_text(json.dumps(preferences), encoding="utf-8")


def build_chrome_local_storage(folder: Path) -> None:
    origin = "https://example.org"
    write_log(folder / "000003.log", [
        (1, [(local_storage_key(origin, "theme"), local_storage_value("light"))]),
        (2, [(local_storage_key(origin, "theme"), local_storage_value("dark"))]),
        (3, [local_storage_meta(origin, chrome_time("2026-11-30T08:01:00"), 10)]),
    ])
    (folder / "CURRENT").write_text("MANIFEST-000001\n")


def conversation(title: str, created: str) -> str:
    return json.dumps({"title": title, "created_at": unix(created), "messages": ["hello"]})


def build_claude_store(folder: Path) -> None:
    origin = "app://claude"
    write_log(folder / "000003.log", [
        (1, [(local_storage_key(origin, "conversation-1"), local_storage_value(conversation(DELETED_TITLE, "2026-12-01T10:05:00"))),
             (local_storage_key(origin, "conversation-2"), local_storage_value(conversation(KEPT_TITLE, "2026-12-01T11:00:00")))]),
        (3, [local_storage_meta(origin, chrome_time("2026-12-01T11:00:01"), 200)]),
        (4, [(local_storage_key(origin, "conversation-1"), None)]),
        (5, [(local_storage_key(origin, "conversation-c3"), local_storage_value(json.dumps(claude_conversation(4))))]),
        (6, [(local_storage_key(origin, "conversation-c3"), local_storage_value(json.dumps(claude_conversation(2))))]),
    ])
    (folder / "CURRENT").write_text("MANIFEST-000001\n")


def claude_message(uuid: str, index: int, sender: str, text: str, minute: int, attachments: list | None = None) -> dict:
    message = {"uuid": uuid, "index": index, "sender": sender, "created_at": f"2026-12-01T12:0{minute}:00Z",
               "attachments": attachments or []}
    if sender == "assistant":
        message["content"] = [{"type": "text", "text": text}]
    else:
        message["text"] = text
    return message


def claude_conversation(message_count: int) -> dict:
    attachment = {"file_name": "contract.docx", "file_type": "docx", "file_size": 1234,
                  "extracted_content": "This agreement is made between the parties."}
    messages = [
        claude_message("m1", 0, "human", "Please review contract.docx", 0, [attachment]),
        claude_message("m2", 1, "assistant", "The contract looks fine.", 1),
        claude_message("m3", 2, "human", "Also check https://claude.ai/settings", 2),
        claude_message("m4", 3, "assistant", "Done.", 3),
    ]
    return {"uuid": "c3", "name": "Contract review", "model": "claude-sonnet-4-5",
            "created_at": "2026-12-01T12:00:00Z", "chat_messages": list(reversed(messages[:message_count]))}


def chatgpt_node(node_id: str, parent: str | None, children: list[str], message: dict | None) -> dict:
    return {"id": node_id, "parent": parent, "children": children, "message": message}


def chatgpt_message(node_id: str, role: str, text: str, time: str | None, model: str = "") -> dict:
    return {"id": node_id, "author": {"role": role}, "create_time": unix(time) if time else None,
            "content": {"content_type": "text", "parts": [text]}, "metadata": {"model_slug": model} if model else {}}


def chatgpt_conversation() -> dict:
    instructions = {"id": "ci", "author": {"role": "user"}, "create_time": None,
                    "content": {"content_type": "user_editable_context", "user_profile": "I am a student",
                                "user_instructions": "Be brief"}}
    mapping = {
        "root": chatgpt_node("root", None, ["sys"], None),
        "sys": chatgpt_node("sys", "root", ["ci"], chatgpt_message("sys", "system", "You are ChatGPT.", None)),
        "ci": chatgpt_node("ci", "sys", ["u1"], instructions),
        "u1": chatgpt_node("u1", "ci", ["a1b", "a1"], chatgpt_message("u1", "user", CHATGPT_PROMPT, "2026-11-30T08:10:00")),
        "a1b": chatgpt_node("a1b", "u1", [], chatgpt_message("a1b", "assistant", "Earlier draft answer.",
                                                             "2026-11-30T08:10:30", "gpt-4o-mini")),
        "a1": chatgpt_node("a1", "u1", ["u2"], chatgpt_message("a1", "assistant", "Summary ready. See https://docs.example.org/guide.",
                                                               "2026-11-30T08:11:00", "gpt-4o")),
        "u2": chatgpt_node("u2", "a1", ["a2"], chatgpt_message("u2", "user", "Thanks", "2026-11-30T08:12:00")),
        "a2": chatgpt_node("a2", "u2", [], chatgpt_message("a2", "assistant", "You're welcome.", "2026-11-30T08:12:30", "gpt-4o")),
    }
    return {"conversation_id": "chat1", "title": "Report help", "create_time": unix("2026-11-30T08:09:00"),
            "default_model_slug": "gpt-4o", "current_node": "a2", "mapping": mapping}


def build_chatgpt_store(folder: Path) -> None:
    origin = "app://chatgpt"
    write_log(folder / "000003.log", [
        (1, [(local_storage_key(origin, "conversation-chat1"), local_storage_value(json.dumps(chatgpt_conversation())))]),
        (2, [(local_storage_key(origin, "settings"), local_storage_value('{"theme": "dark"}'))]),
    ])
    (folder / "CURRENT").write_text("MANIFEST-000001\n")


def build_corrupt_profile(profile: Path) -> None:
    profile.mkdir(parents=True, exist_ok=True)
    (profile / "History").write_bytes(b"this is not a sqlite database at all" * 20)
    (profile / "Bookmarks").write_text("{ not valid json", encoding="utf-8")
    (profile / "Local Storage" / "leveldb").mkdir(parents=True)
    (profile / "Local Storage" / "leveldb" / "000005.ldb").write_bytes(b"\x00\x01garbage" * 50)
    broken_idb = profile / "IndexedDB" / "https_broken.example_0.indexeddb.leveldb"
    write_log(broken_idb / "000003.log", [(1, [(b"\x00\x00\x00\x00\x99junk", b"\xff\xfe")])])
    (profile / "Cache" / "Cache_Data").mkdir(parents=True)
    (profile / "Cache" / "Cache_Data" / "readme.txt").write_text("not a cache")


def install_real_indexeddb(electron_base: Path) -> None:
    target = electron_base / "IndexedDB"
    target.mkdir(parents=True, exist_ok=True)
    shutil.copytree(REAL_INDEXEDDB, target / REAL_INDEXEDDB.name)


def build_subject_home(root: Path) -> Path:
    chrome = root / CHROME_BASE / "Default"
    chrome.mkdir(parents=True)
    build_history(chrome / "History")
    (chrome / "History-journal").write_bytes(b"")
    build_cookies(chrome / "Network" / "Cookies")
    build_login_data(chrome / "Login Data")
    build_web_data(chrome / "Web Data")
    build_json_files(chrome)
    build_chrome_local_storage(chrome / "Local Storage" / "leveldb")
    build_corrupt_profile(root / CHROME_BASE / "Profile 1")
    build_claude_store(root / CLAUDE_BASE / "Local Storage" / "leveldb")
    install_real_indexeddb(root / CLAUDE_BASE)
    build_cache(root / CLAUDE_BASE / "Cache" / "Cache_Data")
    build_chatgpt_store(root / CHATGPT_BASE / "Local Storage" / "leveldb")
    from tests.safari_fixtures import build_safari
    build_safari(root)
    return root
