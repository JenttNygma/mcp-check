"""Реестр в SQLite.

Таблицы:
- entries: объекты в реестре, одна строка на объект в конкретном месте;
- decisions: история событий и решений, записи только добавляются;
- risks: черновики рисков, один риск на объект;
- assets: справочник активов.

Исходные файлы не сохраняются: только хеши и замаскированные находки.
"""

import os
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB = ROOT / "data" / "registry.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS entries (
    id INTEGER PRIMARY KEY,
    location_key TEXT NOT NULL UNIQUE,      -- где найден объект: откуда, файл, вид, имя
    origin TEXT NOT NULL,                   -- «ручная загрузка», на этапе 3 имя компьютера
    source_file TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,              -- отпечаток текущей версии
    file_sha256 TEXT NOT NULL,
    source TEXT,
    version TEXT,
    exact INTEGER NOT NULL,                 -- объект определён однозначно (версия закреплена)
    rules_version TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    findings_json TEXT NOT NULL,            -- находки, секреты уже замаскированы
    notes_json TEXT NOT NULL,
    status TEXT NOT NULL,
    urgent INTEGER NOT NULL DEFAULT 0,
    recommendation TEXT NOT NULL,
    recommendation_reason TEXT NOT NULL,
    owner TEXT,
    valid_until TEXT,                       -- дата ГГГГ-ММ-ДД
    decided_at TEXT,
    decided_by TEXT,
    decision_type TEXT,                     -- «человек» или «повтор решения человека»
    decided_fingerprint TEXT,               -- по какой версии принято решение
    comment TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS entries_fingerprint ON entries (kind, fingerprint);

CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY,
    entry_id INTEGER NOT NULL REFERENCES entries (id),
    at TEXT NOT NULL,
    event TEXT NOT NULL,                    -- поступил, изменился, решение, истёк срок
    status TEXT NOT NULL,
    decided_by TEXT,
    decision_type TEXT,
    owner TEXT,
    valid_until TEXT,
    comment TEXT,
    recommendation TEXT,                    -- что советовал сервис в этот момент
    fingerprint TEXT NOT NULL,
    rules_version TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    based_on_entry_id INTEGER               -- для повтора: чьё решение повторили
);

-- История только пополняется: изменить или удалить запись нельзя.
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'История решений не изменяется'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'История решений не удаляется'); END;

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    importance TEXT NOT NULL CHECK (importance IN ('низкая', 'средняя', 'высокая')),
    description TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS risks (
    id INTEGER PRIMARY KEY,
    entry_id INTEGER NOT NULL UNIQUE REFERENCES entries (id),  -- один риск на объект
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    scenario TEXT NOT NULL,                 -- что может случиться
    finding_ids_json TEXT NOT NULL,         -- на основании каких находок
    finding_level TEXT NOT NULL,
    asset_ids_json TEXT NOT NULL DEFAULT '[]',
    proposed_level TEXT NOT NULL,
    level TEXT NOT NULL,
    level_reason TEXT NOT NULL DEFAULT '',  -- обязательно, если уровень изменён человеком
    owner TEXT NOT NULL DEFAULT '',
    treatment TEXT,                         -- снизить, принять, отказаться
    control_ids_json TEXT NOT NULL DEFAULT '[]',
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'черновик'
);
"""


def db_path() -> Path:
    """Путь к базе можно задать переменной окружения MCP_CHECK_DB."""
    return Path(os.environ.get("MCP_CHECK_DB", DEFAULT_DB))


def connect(path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(path) if path else db_path()
    if str(path) != ":memory:":
        path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def insert(conn: sqlite3.Connection, table: str, values: dict) -> int:
    columns = ", ".join(values)
    marks = ", ".join("?" for _ in values)
    cursor = conn.execute(f"INSERT INTO {table} ({columns}) VALUES ({marks})", list(values.values()))
    return cursor.lastrowid


def update(conn: sqlite3.Connection, table: str, row_id: int, values: dict) -> None:
    assignments = ", ".join(f"{column} = ?" for column in values)
    conn.execute(f"UPDATE {table} SET {assignments} WHERE id = ?", [*values.values(), row_id])


def get(conn: sqlite3.Connection, table: str, row_id: int) -> sqlite3.Row | None:
    return conn.execute(f"SELECT * FROM {table} WHERE id = ?", (row_id,)).fetchone()
