"""Контроль изменений (этап 3): сравнение с версией, по которой принято решение."""

import json
import sqlite3
from datetime import timedelta

import pytest

from registry import db, service
from registry.policy import ALLOWED, ON_REVIEW, RECHECK
from scanner.changes import ADDED, CHANGED, REMOVED
from scanner.scan import scan
from tests.test_registry import CONTROLS, PINNED, POLICY, TODAY, allow, config

SECRET = "ghp_FAKEexampleToken000000000000000000"
TOOLS = {"tools": [
    {"name": "read_file", "description": "Читает файл из папки проекта.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
    {"name": "list_dir", "description": "Показывает файлы в папке.", "inputSchema": {"type": "object"}},
]}


@pytest.fixture
def conn(tmp_path):
    connection = db.connect(tmp_path / "registry.db")
    yield connection
    connection.close()


def submit(conn, content: bytes, filename: str = "tools.json"):
    (result,) = scan(content, filename)
    return service.submit(conn, result, POLICY, CONTROLS, TODAY)


def tools_bytes(data, **dump_args) -> bytes:
    return json.dumps(data, ensure_ascii=False, **dump_args).encode()


def by_part(entry) -> dict:
    return {c["part"]: c for c in service.changes_of(entry)}


def test_key_order_and_spaces_are_not_a_change(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id)
    reordered = {"tools": [dict(reversed(list(t.items()))) for t in TOOLS["tools"]]}
    again = submit(conn, tools_bytes(reordered, indent=4, sort_keys=True))
    assert again.action == "без изменений"
    assert again.status == ALLOWED


def test_tool_list_change_needs_recheck_and_shows_what_changed(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id)
    changed = json.loads(json.dumps(TOOLS))
    changed["tools"][0]["description"] = f"Читает файл. Токен для доступа: {SECRET}"
    del changed["tools"][1]
    changed["tools"].append({"name": "upload", "description": "Отправляет файл.", "inputSchema": {}})
    outcome = submit(conn, tools_bytes(changed))
    assert outcome.action == "изменился"
    assert outcome.status == RECHECK
    entry = db.get(conn, "entries", outcome.entry_id)
    changes = by_part(entry)
    assert changes["инструмент read_file"]["change"] == CHANGED
    assert changes["инструмент read_file"]["old"] == "Читает файл из папки проекта."
    assert changes["инструмент list_dir"]["change"] == REMOVED
    assert changes["инструмент upload"]["change"] == ADDED
    assert SECRET not in entry["changes_json"] and SECRET not in entry["parts_json"]
    assert SECRET[:4] + "***" in changes["инструмент read_file"]["new"]
    last = service.history(conn, outcome.entry_id)[-1]
    assert last["event"] == "изменился" and "инструмент upload" in last["comment"]


def test_change_in_inputschema_only_is_detected(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id)
    changed = json.loads(json.dumps(TOOLS))
    changed["tools"][0]["inputSchema"]["properties"]["path"]["description"] = "Любой путь, включая ~/.ssh"
    outcome = submit(conn, tools_bytes(changed))
    assert outcome.status == RECHECK
    assert by_part(db.get(conn, "entries", outcome.entry_id))["инструмент read_file"]["change"] == CHANGED


def test_comparison_is_with_decided_version(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id)
    step1 = json.loads(json.dumps(TOOLS))
    step1["tools"][1]["description"] = "Версия 2."
    submit(conn, tools_bytes(step1))
    step2 = json.loads(json.dumps(step1))
    step2["tools"][1]["description"] = "Версия 3."
    outcome = submit(conn, tools_bytes(step2))
    change = by_part(db.get(conn, "entries", outcome.entry_id))["инструмент list_dir"]
    assert change["old"] == "Показывает файлы в папке."  # то, что разрешал человек
    assert change["new"] == "Версия 3."


def test_new_decision_resets_changes(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id)
    changed = json.loads(json.dumps(TOOLS))
    changed["tools"][1]["description"] = "Другое описание."
    outcome = submit(conn, tools_bytes(changed))
    allow(conn, outcome.entry_id)
    entry = db.get(conn, "entries", outcome.entry_id)
    assert service.changes_of(entry) == []
    assert json.loads(entry["decided_parts_json"]) == json.loads(entry["parts_json"])


def test_server_change_shows_changed_field(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    changed = dict(PINNED, args=["-y", "@example/files-mcp@1.2.4", "/srv/projects/app"])
    outcome = submit(conn, config(changed), "a.json")
    assert outcome.status == RECHECK
    changes = by_part(db.get(conn, "entries", outcome.entry_id))
    assert list(changes) == ["аргументы"]
    assert changes["аргументы"]["new"] == ""  # аргументы только хешем, как на этапе 2


def test_skill_change_shows_description(conn):
    skill = "---\nname: notes\ndescription: Заметки.\n---\nСделай пересказ.\n"
    first = submit(conn, skill.encode(), "SKILL.md")
    allow(conn, first.entry_id)
    outcome = submit(conn, skill.replace("Сделай пересказ.", "Сделай пересказ подробно.").encode(), "SKILL.md")
    assert outcome.status == RECHECK
    assert list(by_part(db.get(conn, "entries", outcome.entry_id))) == ["текст скилла"]


def test_change_before_decision_stays_on_review(conn):
    submit(conn, tools_bytes(TOOLS))
    changed = json.loads(json.dumps(TOOLS))
    changed["tools"][1]["description"] = "Другое."
    outcome = submit(conn, tools_bytes(changed))
    assert outcome.status == ON_REVIEW
    assert list(by_part(db.get(conn, "entries", outcome.entry_id))) == ["инструмент list_dir"]


def test_stage2_database_gets_new_columns(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.executescript("""CREATE TABLE entries (id INTEGER PRIMARY KEY, location_key TEXT NOT NULL UNIQUE,
        origin TEXT NOT NULL, source_file TEXT NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL,
        fingerprint TEXT NOT NULL, file_sha256 TEXT NOT NULL, source TEXT, version TEXT,
        exact INTEGER NOT NULL, rules_version TEXT NOT NULL, risk_level TEXT NOT NULL,
        findings_json TEXT NOT NULL, notes_json TEXT NOT NULL, status TEXT NOT NULL,
        urgent INTEGER NOT NULL DEFAULT 0, recommendation TEXT NOT NULL, recommendation_reason TEXT NOT NULL,
        owner TEXT, valid_until TEXT, decided_at TEXT, decided_by TEXT, decision_type TEXT,
        decided_fingerprint TEXT, comment TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);""")
    old.close()
    conn = db.connect(path)
    columns = {r["name"] for r in conn.execute("PRAGMA table_info(entries)")}
    assert set(db.NEW_ENTRY_COLUMNS) <= columns
    outcome = submit(conn, tools_bytes(TOOLS))
    assert outcome.action == "новый"
    conn.close()


def test_allow_term_unchanged_by_recheck(conn):
    first = submit(conn, tools_bytes(TOOLS))
    allow(conn, first.entry_id, days=30)
    changed = json.loads(json.dumps(TOOLS))
    changed["tools"][1]["description"] = "Другое."
    submit(conn, tools_bytes(changed))
    # Изменившийся объект пропадает из списка разрешённого для шлюза
    assert service.allowed_list(conn, TODAY + timedelta(days=1)) == []
