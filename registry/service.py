"""Работа с реестром: приём объекта на проверку, решение человека, сроки, выгрузки, риски.

Интерфейс (app.py) и тесты вызывают только эти функции.
"""

import csv
import io
import json
import sqlite3
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from registry import db
from registry.policy import (
    ALLOWED,
    BY_HUMAN,
    BY_REPEAT,
    DENIED,
    EXPIRED,
    IMPORTANCE,
    LEVELS,
    ON_REVIEW,
    RECHECK,
    REC_ALLOW,
    REC_DENY,
    RISK_STATUSES,
    TREATMENTS,
    WAITING_STATUSES,
    Policy,
    PreviousAllow,
    RuleControls,
    auto_decide,
    needs_risk,
    propose_risk_level,
    recommend,
)
from scanner.changes import describe_changes, diff_parts
from scanner.models import LEVEL_ORDER, ScanResult

MANUAL_ORIGIN = "ручная загрузка"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def location_key(origin: str, source_file: str, kind: str, name: str, program: str | None = None) -> str:
    """Где найден объект.

    Ручная загрузка: файл, вид и имя (как на этапе 2).
    Сборщик: компьютер, программа, путь к файлу, вид и имя сервера. Так одинаковые
    имена на разных компьютерах или в разных программах не смешиваются."""
    if program is None:
        return json.dumps([origin, source_file, kind, name], ensure_ascii=False)
    return json.dumps([origin, program, source_file, kind, name], ensure_ascii=False)


def _parts_dict(result: ScanResult) -> dict:
    return {key: part.model_dump() for key, part in result.parts.items()}


def _history(conn, entry_id: int, event: str, **values) -> None:
    entry = db.get(conn, "entries", entry_id)
    row = {
        "entry_id": entry_id,
        "at": now_iso(),
        "event": event,
        "status": entry["status"],
        "fingerprint": entry["fingerprint"],
        "rules_version": entry["rules_version"],
        "risk_level": entry["risk_level"],
    }
    row.update(values)
    db.insert(conn, "decisions", row)


# ---------- сроки ----------


def expire_overdue(conn: sqlite3.Connection, today: date) -> int:
    """Разрешённые объекты с прошедшим сроком получают статус «истёк срок»."""
    rows = conn.execute(
        "SELECT id FROM entries WHERE status = ? AND valid_until < ?", (ALLOWED, today.isoformat())
    ).fetchall()
    for row in rows:
        db.update(conn, "entries", row["id"], {"status": EXPIRED})
        _history(conn, row["id"], "истёк срок", decided_by="сервис",
                 comment=f"Срок допуска закончился, сегодня {today:%d.%m.%Y}.")
    conn.commit()
    return len(rows)


# ---------- приём объекта ----------


def find_previous_allow(conn, result: ScanResult, exclude_id: int | None = None) -> PreviousAllow | None:
    """Разрешение человека для объекта с тем же отпечатком. Берём самое длинное по сроку."""
    row = conn.execute(
        """SELECT * FROM entries
           WHERE kind = ? AND fingerprint = ? AND status = ? AND decision_type = ?
             AND decided_fingerprint = fingerprint AND id IS NOT ?
           ORDER BY valid_until DESC LIMIT 1""",
        (result.kind.value, result.identity.fingerprint, ALLOWED, BY_HUMAN, exclude_id),
    ).fetchone()
    if row is None:
        return None
    return PreviousAllow(
        entry_id=row["id"],
        valid_until=date.fromisoformat(row["valid_until"]),
        rules_version=row["rules_version"],
        owner=row["owner"],
        decided_by=row["decided_by"],
    )


def previously_denied(conn, result: ScanResult) -> bool:
    row = conn.execute(
        """SELECT 1 FROM entries WHERE kind = ? AND fingerprint = ? AND status = ?
           AND decision_type = ? AND decided_fingerprint = fingerprint LIMIT 1""",
        (result.kind.value, result.identity.fingerprint, DENIED, BY_HUMAN),
    ).fetchone()
    return row is not None


@dataclass
class SubmitOutcome:
    entry_id: int
    action: str  # «новый», «без изменений», «изменился»
    status: str
    reason: str


def submit(conn: sqlite3.Connection, result: ScanResult, policy: Policy,
           controls: dict[str, RuleControls], today: date,
           origin: str = MANUAL_ORIGIN, program: str | None = None) -> SubmitOutcome:
    """Принять результат проверки в реестр и применить таблицу автоматических решений.

    origin и program задаёт сборщик (этап 3): имя компьютера и программа.
    """
    if result.identity is None:
        raise ValueError("У результата нет отпечатка")
    expire_overdue(conn, today)
    now = now_iso()
    key = location_key(origin, result.source_file, result.kind.value, result.name, program)
    existing = conn.execute("SELECT * FROM entries WHERE location_key = ?", (key,)).fetchone()
    parts = _parts_dict(result)

    # Тот же объект в том же месте и ничего не поменялось: только отмечаем, что видели.
    # Новой записи, нового риска и строки истории не появляется.
    if (existing is not None and existing["fingerprint"] == result.identity.fingerprint
            and existing["rules_version"] == result.rules_version):
        db.update(conn, "entries", existing["id"], {"last_seen": now, "missing": 0})
        if existing["missing"]:
            _history(conn, existing["id"], "снова найден", decided_by="сервис",
                     comment="Сборщик снова нашёл объект на прежнем месте.")
        conn.commit()
        return SubmitOutcome(existing["id"], "без изменений", existing["status"], "Объект не изменился.")

    # Контроль изменений: сравниваем с версией, по которой принято решение,
    # а если решения ещё нет, с предыдущей версией.
    changes = []
    if existing is not None:
        base = existing["decided_parts_json"] or existing["parts_json"] or "{}"
        changes = diff_parts(json.loads(base), parts)

    previous = find_previous_allow(conn, result, exclude_id=existing["id"] if existing else None)
    had_decision = existing is not None and existing["decided_at"] is not None
    decision = auto_decide(result, previous, policy, today,
                           waiting_status=RECHECK if had_decision else ON_REVIEW)
    rec, rec_reason = recommend(result, policy, previously_denied(conn, result))

    values = {
        "kind": result.kind.value,
        "name": result.name,
        "source_file": result.source_file,
        "fingerprint": result.identity.fingerprint,
        "file_sha256": result.sha256,
        "source": result.identity.source,
        "version": result.identity.version,
        "exact": int(result.identity.exact),
        "rules_version": result.rules_version,
        "risk_level": result.risk_level,
        "findings_json": json.dumps([f.model_dump(mode="json") for f in result.findings], ensure_ascii=False),
        "notes_json": json.dumps(result.notes, ensure_ascii=False),
        "status": decision.status,
        "urgent": int(decision.urgent),
        "recommendation": rec,
        "recommendation_reason": rec_reason,
        "last_seen": now,
        "missing": 0,
        "parts_json": json.dumps(parts, ensure_ascii=False),
        "changes_json": json.dumps(changes, ensure_ascii=False),
        "model_json": result.model.model_dump_json() if result.model else None,
    }
    if decision.decision_type == BY_REPEAT:
        prev = decision.based_on
        values.update({
            "owner": prev.owner,
            "valid_until": prev.valid_until.isoformat(),  # до конца прежнего срока
            "decided_at": now,
            "decided_by": prev.decided_by,
            "decision_type": BY_REPEAT,
            "decided_fingerprint": result.identity.fingerprint,
            "decided_parts_json": values["parts_json"],
            "comment": decision.reason,
        })

    if existing is None:
        values.update({"location_key": key, "origin": origin, "program": program, "first_seen": now})
        entry_id = db.insert(conn, "entries", values)
        action = "новый"
    else:
        entry_id = existing["id"]
        db.update(conn, "entries", entry_id, values)
        action = "изменился"

    _history(
        conn, entry_id, "поступил" if action == "новый" else "изменился",
        decided_by="сервис",
        decision_type=decision.decision_type,
        owner=values.get("owner"),
        valid_until=values.get("valid_until"),
        comment=decision.reason if action == "новый" else f"{decision.reason} {describe_changes(changes)}",
        recommendation=rec,
        based_on_entry_id=decision.based_on.entry_id if decision.based_on else None,
    )
    if needs_risk(result, policy):
        upsert_risk_draft(conn, entry_id, result, policy, controls)
    conn.commit()
    return SubmitOutcome(entry_id, action, decision.status, decision.reason)


# ---------- сборщик: пропавшие объекты ----------


def mark_missing(conn: sqlite3.Connection, host: str, seen_ids: set[int],
                 unreadable_paths: list[str]) -> int:
    """Объекты этого компьютера, которых сборщик в этот раз не нашёл, отмечаем «не найден».

    Запись и историю не удаляем. Объекты из файлов, которые не прочитались,
    не трогаем: мы не знаем, есть они там или нет."""
    rows = conn.execute(
        "SELECT id, source_file FROM entries WHERE origin = ? AND program IS NOT NULL AND missing = 0",
        (host,),
    ).fetchall()
    count = 0
    for row in rows:
        if row["id"] in seen_ids:
            continue
        if any(row["source_file"].startswith(path) for path in unreadable_paths):
            continue
        db.update(conn, "entries", row["id"], {"missing": 1})
        _history(conn, row["id"], "не найден", decided_by="сервис",
                 comment="При проходе сборщика объекта на прежнем месте не оказалось.")
        count += 1
    conn.commit()
    return count


def changes_of(entry) -> list[dict]:
    return json.loads(entry["changes_json"] or "[]")


# ---------- решение человека ----------


def validate_decision(entry, allow: bool, owner: str, decided_by: str, valid_until: date | None,
                      comment: str, policy: Policy, today: date) -> list[str]:
    errors = []
    if not owner.strip():
        errors.append("Укажите владельца: кто отвечает за этот сервер или скилл.")
    if not decided_by.strip():
        errors.append("Укажите, кто принимает решение.")
    if allow:
        if valid_until is None:
            errors.append("Укажите срок допуска.")
        elif valid_until <= today:
            errors.append("Срок допуска должен быть позже сегодняшнего дня.")
        elif valid_until > today + timedelta(days=policy.max_term_days):
            errors.append(f"Срок допуска не может быть больше {policy.max_term_days} дней.")
        if entry["risk_level"] in ("high", "critical") and not comment.strip():
            errors.append("При уровне high и critical разрешить можно только с комментарием.")
    return errors


def decide(conn: sqlite3.Connection, entry_id: int, allow: bool, owner: str, decided_by: str,
           valid_until: date | None, comment: str, policy: Policy, today: date) -> list[str]:
    """Записать решение человека. Вернёт список ошибок; пустой список значит «записано»."""
    entry = db.get(conn, "entries", entry_id)
    if entry is None:
        return [f"Записи №{entry_id} нет в реестре."]
    errors = validate_decision(entry, allow, owner, decided_by, valid_until, comment, policy, today)
    if errors:
        return errors
    values = {
        "status": ALLOWED if allow else DENIED,
        "urgent": 0,
        "owner": owner.strip(),
        "valid_until": valid_until.isoformat() if allow and valid_until else None,
        "decided_at": now_iso(),
        "decided_by": decided_by.strip(),
        "decision_type": BY_HUMAN,
        "decided_fingerprint": entry["fingerprint"],
        "decided_parts_json": entry["parts_json"],  # по этой версии потом сравниваем изменения
        "changes_json": "[]",
        "comment": comment.strip(),
    }
    db.update(conn, "entries", entry_id, values)
    _history(conn, entry_id, "решение", decided_by=values["decided_by"], decision_type=BY_HUMAN,
             owner=values["owner"], valid_until=values["valid_until"], comment=values["comment"],
             recommendation=entry["recommendation"])
    conn.commit()
    return []


# ---------- чтение и статистика ----------


def list_entries(conn, statuses: list[str] | None = None, levels: list[str] | None = None) -> list[dict]:
    rows = [dict(r) for r in conn.execute("SELECT * FROM entries ORDER BY id DESC")]
    if statuses:
        rows = [r for r in rows if r["status"] in statuses]
    if levels:
        rows = [r for r in rows if r["risk_level"] in levels]
    return rows


def history(conn, entry_id: int) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT * FROM decisions WHERE entry_id = ? ORDER BY id", (entry_id,))]


def stats(conn) -> dict:
    def count(sql, params=()):
        return conn.execute(sql, params).fetchone()[0]

    marks = ", ".join("?" for _ in WAITING_STATUSES)
    human = conn.execute(
        "SELECT recommendation, status FROM decisions WHERE event = 'решение' AND decision_type = ?",
        (BY_HUMAN,),
    ).fetchall()
    return {
        "auto": count("SELECT COUNT(*) FROM entries WHERE decision_type = ?", (BY_REPEAT,)),
        "waiting": count(f"SELECT COUNT(*) FROM entries WHERE status IN ({marks})", WAITING_STATUSES),
        "urgent": count("SELECT COUNT(*) FROM entries WHERE urgent = 1"),
        "human_decisions": len(human),
        "matched": sum(1 for r in human if (r[0], r[1]) in ((REC_ALLOW, ALLOWED), (REC_DENY, DENIED))),
        "advised_allow_but_denied": sum(1 for r in human if r[0] == REC_ALLOW and r[1] == DENIED),
        "advised_deny_but_allowed": sum(1 for r in human if r[0] == REC_DENY and r[1] == ALLOWED),
        "unsure": sum(1 for r in human if r[0] not in (REC_ALLOW, REC_DENY)),
    }


# ---------- выгрузки ----------

CSV_COLUMNS = [
    ("id", "№"), ("name", "Имя"), ("kind", "Вид"), ("risk_level", "Риск"), ("status", "Статус"),
    ("owner", "Владелец"), ("valid_until", "Срок допуска"), ("decided_at", "Дата решения"),
    ("decided_by", "Кто решил"), ("decision_type", "Как решено"), ("recommendation", "Рекомендация"),
    ("source", "Источник"), ("version", "Версия"), ("fingerprint", "Отпечаток"),
    ("source_file", "Файл"), ("comment", "Комментарий"),
    ("origin", "Компьютер"), ("program", "Программа"), ("first_seen", "Впервые"),
    ("last_seen", "Последний раз"), ("missing", "Не найден (1 = да)"),
]


def csv_safe(value) -> str:
    """Excel считает формулой ячейку, которая начинается с = + - @ (и табуляции).
    Ставим впереди апостроф, тогда это просто текст."""
    text = "" if value is None else str(value)
    if text and text[0] in "=+-@\t\r":
        return "'" + text
    return text


def to_csv(rows: list[dict]) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer, delimiter=";")  # точку с запятой русский Excel открывает сам
    writer.writerow([title for _, title in CSV_COLUMNS])
    for row in rows:
        writer.writerow([csv_safe(row.get(column)) for column, _ in CSV_COLUMNS])
    return buffer.getvalue().encode("utf-8-sig")  # BOM, чтобы Excel понял UTF-8


def allowed_list(conn, today: date) -> list[dict]:
    """Список разрешённого с непросроченным допуском, для MCP-шлюза или другой системы.

    Один и тот же объект (вид и отпечаток) может быть разрешён на нескольких компьютерах.
    Шлюзу он нужен один раз: берём запись с самым дальним сроком."""
    rows = conn.execute(
        "SELECT * FROM entries WHERE status = ? AND valid_until >= ? ORDER BY valid_until DESC, id",
        (ALLOWED, today.isoformat()),
    ).fetchall()
    unique = {}
    for r in rows:
        unique.setdefault((r["kind"], r["fingerprint"]), r)
    return [
        {
            "name": r["name"],
            "kind": r["kind"],
            "source": r["source"],
            "version": r["version"],
            "hash": r["fingerprint"],
            "valid_until": r["valid_until"],
        }
        for r in sorted(unique.values(), key=lambda r: (r["name"], r["kind"]))
    ]


# ---------- активы ----------


def add_asset(conn, name: str, importance: str, description: str = "") -> list[str]:
    if not name.strip():
        return ["Укажите название актива."]
    if importance not in IMPORTANCE:
        return [f"Важность должна быть одной из: {', '.join(IMPORTANCE)}."]
    try:
        db.insert(conn, "assets", {"name": name.strip(), "importance": importance,
                                   "description": description.strip()})
    except sqlite3.IntegrityError:
        return [f"Актив «{name.strip()}» уже есть."]
    conn.commit()
    return []


def list_assets(conn) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM assets ORDER BY name")]


# ---------- риски ----------


def _risk_basis(result_findings: list[dict], policy: Policy, controls: dict[str, RuleControls]):
    """Находки, на которых держится риск, описание угрозы и меры по умолчанию."""
    min_level = LEVEL_ORDER[policy.risks.min_finding_level]
    rule_ids = sorted({f["rule_id"] for f in result_findings if LEVEL_ORDER[f["severity"]] >= min_level})
    threats = [controls[r].threat for r in rule_ids if r in controls]
    control_ids = []
    for r in rule_ids:
        for c in controls.get(r, RuleControls(threat="", controls=[])).controls:
            if c.id not in control_ids:
                control_ids.append(c.id)
    return rule_ids, " ".join(dict.fromkeys(threats)), control_ids


def upsert_risk_draft(conn, entry_id: int, result: ScanResult, policy: Policy,
                      controls: dict[str, RuleControls]) -> int:
    """Один объект = один риск. Черновик обновляется, если объект изменился."""
    findings = [f.model_dump(mode="json") for f in result.findings]
    rule_ids, scenario, control_ids = _risk_basis(findings, policy, controls)
    existing = conn.execute("SELECT * FROM risks WHERE entry_id = ?", (entry_id,)).fetchone()
    now = now_iso()

    if existing is None:
        proposed = propose_risk_level(result.risk_level, [], policy)
        return db.insert(conn, "risks", {
            "entry_id": entry_id, "created_at": now, "updated_at": now,
            "scenario": scenario, "finding_ids_json": json.dumps(rule_ids),
            "finding_level": result.risk_level, "proposed_level": proposed, "level": proposed,
            "control_ids_json": json.dumps(control_ids), "status": "черновик",
        })

    if existing["status"] == "черновик":
        asset_ids = json.loads(existing["asset_ids_json"])
        proposed = propose_risk_level(result.risk_level, _importances(conn, asset_ids), policy)
        changed_by_human = bool(existing["level_reason"].strip())
        db.update(conn, "risks", existing["id"], {
            "updated_at": now, "scenario": scenario, "finding_ids_json": json.dumps(rule_ids),
            "finding_level": result.risk_level, "proposed_level": proposed,
            "level": existing["level"] if changed_by_human else proposed,
        })
    return existing["id"]


def _importances(conn, asset_ids: list[int]) -> list[str]:
    if not asset_ids:
        return []
    marks = ", ".join("?" for _ in asset_ids)
    return [r[0] for r in conn.execute(f"SELECT importance FROM assets WHERE id IN ({marks})", asset_ids)]


def list_risks(conn) -> list[dict]:
    rows = conn.execute(
        """SELECT risks.*, entries.name AS object_name, entries.kind AS object_kind
           FROM risks JOIN entries ON entries.id = risks.entry_id ORDER BY risks.id DESC"""
    ).fetchall()
    return [dict(r) for r in rows]


def proposed_level_for(conn, risk_id: int, asset_ids: list[int], policy: Policy) -> str:
    risk = db.get(conn, "risks", risk_id)
    return propose_risk_level(risk["finding_level"], _importances(conn, asset_ids), policy)


def save_risk(conn, risk_id: int, policy: Policy, *, asset_ids: list[int], level: str, level_reason: str,
              owner: str, treatment: str | None, control_ids: list[str], due_date: date | None,
              status: str) -> list[str]:
    """Сохранить правки безопасника. Изменить уровень можно только с причиной."""
    risk = db.get(conn, "risks", risk_id)
    if risk is None:
        return [f"Риска №{risk_id} нет."]
    errors = []
    proposed = proposed_level_for(conn, risk_id, asset_ids, policy)
    if level not in LEVELS:
        errors.append("Неизвестный уровень риска.")
    elif level != proposed and not level_reason.strip():
        errors.append(f"Сервис предлагает уровень {proposed}. Чтобы поставить {level}, напишите причину.")
    if treatment is not None and treatment not in TREATMENTS:
        errors.append("Что делаем: снизить, принять или отказаться.")
    if status not in RISK_STATUSES:
        errors.append("Неизвестный статус риска.")
    if errors:
        return errors
    db.update(conn, "risks", risk_id, {
        "updated_at": now_iso(),
        "asset_ids_json": json.dumps(asset_ids),
        "proposed_level": proposed,
        "level": level,
        "level_reason": level_reason.strip() if level != proposed else "",
        "owner": owner.strip(),
        "treatment": treatment,
        "control_ids_json": json.dumps(control_ids),
        "due_date": due_date.isoformat() if due_date else None,
        "status": status,
    })
    conn.commit()
    return []
