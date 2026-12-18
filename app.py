"""Интерфейс Streamlit: «Проверка», «Реестр», «Риски».

Запуск: streamlit run app.py (слушает только localhost, см. .streamlit/config.toml).

Чужой текст (имена, фрагменты, пути) показываем только через st.text, st.code
и таблицы: там нет обработки Markdown и HTML. В st.markdown и в подписи
элементов чужой текст не попадает.
"""

import hashlib
import json
from datetime import date, timedelta

import pandas as pd
import streamlit as st

from collector.paths import PathsError
from collector.run import run_pass
from collector.sources import ComputerSource
from registry import db, service
from registry.policy import (
    IMPORTANCE,
    LEVELS,
    RISK_STATUSES,
    STATUSES,
    TREATMENTS,
    PolicyError,
    load_controls,
    load_policy,
)
from scanner.models import KIND_TITLES
from scanner.parsers import MAX_FILE_SIZE, ParseError
from scanner.scan import scan

st.set_page_config(page_title="Проверка MCP и скиллов", layout="wide")


@st.cache_resource
def get_conn(path: str):
    # Подключение кэшируется по пути к базе: другая MCP_CHECK_DB даст другое подключение.
    return db.connect(path)


def get_policy():
    try:
        return load_policy(), load_controls()
    except PolicyError as error:
        st.error("Не удалось прочитать настройки политики.")
        st.text(str(error))
        st.stop()


conn = get_conn(str(db.db_path()))
policy, controls = get_policy()
today = date.today()
service.expire_overdue(conn, today)

KIND_NAMES = {k.value: v for k, v in KIND_TITLES.items()}


def findings_table(findings: list[dict]) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "Уровень": f["severity"],
                "Правило": f["rule_id"],
                "Что нашли": f["title"],
                "Где": f["location"],
                "Фрагмент": f["fragment"],
                "Почему опасно": f["explanation"],
                "Что сделать": f["recommendation"],
            }
            for f in findings
        ]
    )


# =====================================================================
# Страница «Проверка»
# =====================================================================


def decision_form(entry_id: int) -> None:
    entry = db.get(conn, "entries", entry_id)
    level = entry["risk_level"]
    with st.form(key=f"decision_{entry_id}"):
        st.markdown("**Решение безопасника**")
        owner = st.text_input("Владелец (кто отвечает за сервер или скилл)", value=entry["owner"] or "")
        decided_by = st.text_input("Кто принимает решение", value="")
        default_until = today + timedelta(days=policy.default_term_days)
        valid_until = st.date_input("Срок допуска", value=default_until, min_value=today + timedelta(days=1),
                                    max_value=today + timedelta(days=policy.max_term_days),
                                    format="DD.MM.YYYY")
        need_comment = level in ("high", "critical")
        comment = st.text_area("Комментарий" + (" (обязателен, чтобы разрешить)" if need_comment else ""))
        left, right = st.columns(2)
        allow = left.form_submit_button("Разрешить", type="primary")
        deny = right.form_submit_button("Запретить")

    if allow or deny:
        errors = service.decide(conn, entry_id, allow=allow, owner=owner, decided_by=decided_by,
                                valid_until=valid_until, comment=comment, policy=policy, today=today)
        if errors:
            for error in errors:
                st.error(error)
        else:
            st.success("Решение записано в реестр.")
            st.rerun()


def show_entry(entry_id: int, outcome_text: str | None = None) -> None:
    entry = db.get(conn, "entries", entry_id)
    findings = json.loads(entry["findings_json"])
    notes = json.loads(entry["notes_json"])

    st.caption(KIND_NAMES.get(entry["kind"], entry["kind"]))
    st.code(entry["name"], language=None)

    cols = st.columns(4)
    cols[0].metric("Риск", entry["risk_level"] if findings else "нет находок")
    cols[1].metric("Статус", entry["status"])
    cols[2].metric("Рекомендация сервиса", entry["recommendation"])
    cols[3].metric("Запись в реестре", f"№{entry_id}")

    if entry["urgent"]:
        st.error("Срочно: есть находка уровня critical, объект приостановлен до решения.")
    if outcome_text:
        st.text(outcome_text)
    st.text("Почему такая рекомендация: " + entry["recommendation_reason"])

    if entry["program"]:
        st.text(f"Где найден: компьютер {entry['origin']}, программа {entry['program']}")
        st.text(f"Файл: {entry['source_file']}")
        st.text(f"Впервые: {entry['first_seen'][:16].replace('T', ' ')}    "
                f"Последний раз: {entry['last_seen'][:16].replace('T', ' ')}")
        if entry["missing"]:
            st.warning("Не найден: при последнем проходе сборщика объекта на этом месте не было.")
    if entry["source"]:
        st.text(f"Источник: {entry['source']}    Версия: {entry['version'] or 'не закреплена'}")
    st.text(f"SHA-256 файла: {entry['file_sha256']}")

    changes = service.changes_of(entry)
    if changes:
        st.markdown("**Что изменилось** (по сравнению с версией, по которой принято решение)")
        st.dataframe(pd.DataFrame([
            {"Часть": c["part"], "Изменение": c["change"], "Было": c["old"], "Стало": c["new"]}
            for c in changes
        ]), hide_index=True, width="stretch")

    if entry["model_json"]:
        verdict = json.loads(entry["model_json"])
        st.markdown("**Модель** (отдельно от правил, может только поднять уровень до medium)")
        cols = st.columns(3)
        cols[0].metric("Оценка модели", f"{verdict['score']:.2f}")
        cols[1].metric("Порог тревоги", f"{verdict['threshold']:.2f}")
        cols[2].metric("Тревога модели", "да" if verdict["alarm"] else "нет")
        if verdict.get("line"):
            st.text(f"Самый подозрительный абзац начинается на строке {verdict['line']}:")
            st.text(verdict.get("fragment", ""))
        if verdict["words"]:
            st.text("Сильнее всего на оценку повлияли: " + ", ".join(verdict["words"]))
        st.text(f"Версия модели: {verdict['model_version']}")
        st.caption("Модель видит только текст SKILL.md и может ошибаться.")

    if findings:
        st.dataframe(findings_table(findings), hide_index=True, width="stretch")
    else:
        st.info("Проблем не найдено. Это не гарантия: правила могли что-то пропустить.")
    for note in notes:
        st.warning(note)

    if entry["decision_type"]:
        st.text(f"Решение: {entry['status']}, {entry['decision_type']} ({entry['decided_by']}), "
                f"владелец {entry['owner']}, срок {entry['valid_until'] or '—'}")
        if entry["comment"]:
            st.text("Комментарий: " + entry["comment"])

    decision_form(entry_id)


def page_check() -> None:
    st.header("Проверка")
    st.write("Загрузите настройки MCP (JSON), список инструментов (JSON) или SKILL.md. "
             "Файл только читается, ничего не запускается. Размер до 1 МБ.")
    uploaded = st.file_uploader("Файл", type=["json", "md", "markdown", "txt"])
    if uploaded is None:
        return

    content = uploaded.getvalue()
    if len(content) > MAX_FILE_SIZE:
        st.error("Файл больше 1 МБ. Такие файлы не проверяем.")
        return

    # Streamlit перезапускает скрипт при каждом нажатии. Чтобы не принимать файл
    # в реестр повторно, запоминаем, какие файлы уже приняли в этой сессии.
    processed = st.session_state.setdefault("processed", {})
    key = f"{uploaded.name}:{hashlib.sha256(content).hexdigest()}"
    if key not in processed:
        try:
            results = scan(content, uploaded.name)
        except ParseError as error:
            st.error("Файл не проверен. Считать его безопасным нельзя.")
            st.text(str(error))
            return
        outcomes = [service.submit(conn, r, policy, controls, today) for r in results]
        processed[key] = [(o.entry_id, f"Реестр: {o.action}. {o.reason}") for o in outcomes]

    items = processed[key]
    st.write(f"Объектов в файле: {len(items)}")
    for number, (entry_id, outcome_text) in enumerate(items, start=1):
        with st.expander(f"Объект {number}", expanded=len(items) == 1):
            show_entry(entry_id, outcome_text)


# =====================================================================
# Страница «Реестр»
# =====================================================================


def page_registry() -> None:
    st.header("Реестр")
    s = service.stats(conn)
    cols = st.columns(3)
    cols[0].metric("Решено автоматически", s["auto"])
    cols[1].metric("Ждёт безопасника", s["waiting"])
    cols[2].metric("Из них срочно", s["urgent"])

    st.subheader("Рекомендация сервиса и решение человека")
    cols = st.columns(2)
    cols[0].metric("Решений человека", s["human_decisions"])
    cols[1].metric("Совет и решение совпали", s["matched"])
    cols = st.columns(2)
    cols[0].metric("Советовал разрешить, человек запретил", s["advised_allow_but_denied"])
    cols[1].metric("Советовал запретить, человек разрешил", s["advised_deny_but_allowed"])
    st.caption(f"Сервис был не уверен: {s['unsure']}")

    collector_block()

    st.subheader("Объекты")
    left, right = st.columns(2)
    statuses = left.multiselect("Статус", STATUSES, placeholder="все статусы")
    levels = right.multiselect("Риск", ["none"] + LEVELS, placeholder="все уровни")
    rows = service.list_entries(conn, statuses or None, levels or None)

    if not rows:
        st.info("Записей нет.")
    else:
        table = pd.DataFrame([
            {
                "№": r["id"],
                "Имя": r["name"],
                "Вид": KIND_NAMES.get(r["kind"], r["kind"]),
                "Риск": r["risk_level"],
                "Статус": r["status"] + (" (срочно)" if r["urgent"] else ""),
                "Владелец": r["owner"] or "",
                "Срок допуска": r["valid_until"] or "",
                "Дата решения": (r["decided_at"] or "")[:10],
                "Как решено": r["decision_type"] or "",
                "Рекомендация": r["recommendation"],
                "Компьютер": r["origin"],
                "Программа": r["program"] or "",
                "Файл": r["source_file"],
                "Найден": "нет" if r["missing"] else "да",
                "Впервые": (r["first_seen"] or "")[:10],
                "Последний раз": (r["last_seen"] or "")[:10],
            }
            for r in rows
        ])
        st.dataframe(table, hide_index=True, width="stretch")

    left, right = st.columns(2)
    left.download_button("Выгрузить таблицу в CSV", data=service.to_csv(rows),
                         file_name="registry.csv", mime="text/csv")
    allowed = service.allowed_list(conn, today)
    right.download_button(
        f"Выгрузить разрешённое в JSON ({len(allowed)})",
        data=json.dumps(allowed, ensure_ascii=False, indent=2).encode("utf-8"),
        file_name="allowed.json", mime="application/json",
    )

    if rows:
        st.subheader("История записи")
        entry_id = st.selectbox("Запись", [r["id"] for r in rows],
                                format_func=lambda i: f"№{i}")
        events = service.history(conn, entry_id)
        st.dataframe(pd.DataFrame([
            {
                "Когда": e["at"].replace("T", " ")[:16],
                "Событие": e["event"],
                "Статус": e["status"],
                "Кто": e["decided_by"] or "",
                "Как": e["decision_type"] or "",
                "Владелец": e["owner"] or "",
                "Срок": e["valid_until"] or "",
                "Рекомендация": e["recommendation"] or "",
                "Комментарий": e["comment"] or "",
            }
            for e in events
        ]), hide_index=True, width="stretch")
        with st.expander("Открыть запись и принять решение"):
            show_entry(entry_id)


def collector_block() -> None:
    st.subheader("Сборщик на этом компьютере")
    st.caption("Читает настройки Claude Code, Claude Desktop, Cursor и VS Code по collector/paths.yaml. "
               "Только чтение: ничего не запускает и не отправляет в сеть.")
    if st.button("Проверить этот компьютер"):
        try:
            source = ComputerSource()
        except PathsError as error:
            st.error("Не удалось прочитать collector/paths.yaml.")
            st.text(str(error))
            return
        with st.spinner("Идёт проход..."):
            report = run_pass(conn, source, policy, controls, today)
        st.success(f"Проход №{report.run_id}: новых {report.new}, изменилось {report.changed}, "
                   f"без изменений {report.unchanged}, больше не найдено {report.missing}, "
                   f"ошибок {len(report.problems)}.")

    last = conn.execute("SELECT * FROM collector_runs ORDER BY id DESC LIMIT 1").fetchone()
    if last is None:
        st.text("Проходов ещё не было.")
        return
    st.text(f"Последний проход №{last['id']}: {last['finished_at'][:16].replace('T', ' ')} (UTC), "
            f"источник: {last['source']}, компьютер: {last['hosts'] or '-'}, прочитано: {last['files']}, "
            f"новых {last['new']}, изменилось {last['changed']}, не найдено {last['missing']}, "
            f"ошибок {last['errors']}")
    errors = conn.execute("SELECT * FROM collector_errors WHERE run_id = ?", (last["id"],)).fetchall()
    if errors:
        with st.expander(f"Файлы, которые не прочитались ({len(errors)})"):
            st.dataframe(pd.DataFrame([
                {"Программа": e["program"], "Файл": e["path"], "Ошибка": e["message"]} for e in errors
            ]), hide_index=True, width="stretch")


# =====================================================================
# Страница «Риски»
# =====================================================================


def page_risks() -> None:
    st.header("Риски")

    with st.expander("Справочник активов"):
        assets = service.list_assets(conn)
        if assets:
            st.dataframe(pd.DataFrame([
                {"Актив": a["name"], "Важность": a["importance"], "Описание": a["description"]}
                for a in assets
            ]), hide_index=True, width="stretch")
        else:
            st.info("Активов пока нет. Добавьте их, чтобы оценивать риски.")
        with st.form("add_asset", clear_on_submit=True):
            name = st.text_input("Название актива, например «Исходный код»")
            importance = st.selectbox("Важность", IMPORTANCE)
            description = st.text_input("Описание")
            if st.form_submit_button("Добавить актив"):
                errors = service.add_asset(conn, name, importance, description)
                for error in errors:
                    st.error(error)
                if not errors:
                    st.rerun()

    risks = service.list_risks(conn)
    if not risks:
        st.info("Рисков пока нет. Черновик появляется, когда проверка находит проблему уровня medium и выше.")
        return

    st.dataframe(pd.DataFrame([
        {
            "№": r["id"],
            "Объект": r["object_name"],
            "Находки": ", ".join(json.loads(r["finding_ids_json"])),
            "Уровень": r["level"],
            "Предложено": r["proposed_level"],
            "Что делаем": r["treatment"] or "",
            "Владелец": r["owner"],
            "Срок": r["due_date"] or "",
            "Статус": r["status"],
        }
        for r in risks
    ]), hide_index=True, width="stretch")

    risk_id = st.selectbox("Открыть риск", [r["id"] for r in risks], format_func=lambda i: f"Риск №{i}")
    risk = next(r for r in risks if r["id"] == risk_id)
    assets = service.list_assets(conn)
    asset_names = {a["id"]: f"{a['name']} ({a['importance']})" for a in assets}

    st.text(f"Объект: {risk['object_name']} (запись №{risk['entry_id']})")
    st.text("Что может случиться: " + risk["scenario"])
    st.text("На основании находок: " + ", ".join(json.loads(risk["finding_ids_json"]))
            + f" (самая опасная: {risk['finding_level']})")

    # Активы выбираем вне формы, чтобы предлагаемый уровень пересчитывался сразу.
    chosen_assets = st.multiselect(
        "К каким активам есть доступ", list(asset_names),
        default=[a for a in json.loads(risk["asset_ids_json"]) if a in asset_names],
        format_func=lambda i: asset_names[i], key=f"assets_{risk_id}",
        placeholder="выберите активы" if asset_names else "справочник пуст, добавьте активы выше",
    )
    proposed = service.proposed_level_for(conn, risk_id, chosen_assets, policy)
    st.text(f"Сервис предлагает уровень: {proposed} (таблица «уровень находки × важность актива» в policy.yaml)")

    all_controls = {}
    for rule_id in json.loads(risk["finding_ids_json"]):
        for c in controls[rule_id].controls if rule_id in controls else []:
            all_controls[c.id] = c
    with st.form(f"risk_{risk_id}"):
        current_level = risk["level"] if risk["level_reason"] else proposed
        level = st.selectbox("Уровень риска", LEVELS, index=LEVELS.index(current_level))
        level_reason = st.text_input("Причина, если уровень отличается от предложенного",
                                     value=risk["level_reason"])
        owner = st.text_input("Владелец риска", value=risk["owner"])
        treatment = st.selectbox("Что делаем", [None] + TREATMENTS,
                                 index=([None] + TREATMENTS).index(risk["treatment"]),
                                 format_func=lambda t: "не выбрано" if t is None else t)
        control_ids = st.multiselect(
            "Меры", list(all_controls),
            default=[c for c in json.loads(risk["control_ids_json"]) if c in all_controls],
            format_func=lambda c: all_controls[c].text, placeholder="выберите меры",
        )
        due = st.date_input("Срок", value=date.fromisoformat(risk["due_date"]) if risk["due_date"] else None,
                            format="DD.MM.YYYY")
        status = st.selectbox("Статус", RISK_STATUSES, index=RISK_STATUSES.index(risk["status"]))
        saved = st.form_submit_button("Сохранить риск", type="primary")

    for c in all_controls.values():
        st.text(f"{c.id}: {c.text}. Ссылка на пункт стандарта или приказа: {c.reference or 'не заполнено'}")

    if saved:
        errors = service.save_risk(conn, risk_id, policy, asset_ids=chosen_assets, level=level,
                                   level_reason=level_reason, owner=owner, treatment=treatment,
                                   control_ids=control_ids, due_date=due, status=status)
        for error in errors:
            st.error(error)
        if not errors:
            st.success("Риск сохранён.")
            st.rerun()


# =====================================================================

PAGES = {"Проверка": page_check, "Реестр": page_registry, "Риски": page_risks}
choice = st.sidebar.radio("Раздел", list(PAGES))
st.sidebar.caption("Прототип без входа по паролю. Запускать только на localhost.")
PAGES[choice]()
