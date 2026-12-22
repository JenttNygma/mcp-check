"""Карточка объекта: итог, находки, модель, изменения, место, история и решение."""

import json
from datetime import timedelta

import pandas as pd
import streamlit as st

from registry import db, service
from ui.common import (BADGE_COLORS, KIND_NAMES, LEVEL_NAMES, Ctx, level_label, rule_title, source_label,
                       status_label, when)

FINDINGS_AS_CARDS = 12  # больше находок показываем таблицей


def decision_form(ctx: Ctx, entry) -> None:
    level = entry["risk_level"]
    st.caption("Разрешение действует до указанной даты. Решение и комментарий попадают в историю записи.")
    with st.form(key=f"decision_{entry['id']}"):
        left, right = st.columns(2)
        owner = left.text_input("Владелец (кто отвечает за сервер или скилл)", value=entry["owner"] or "")
        decided_by = right.text_input("Кто принимает решение", value="")
        default_until = ctx.today + timedelta(days=ctx.policy.default_term_days)
        valid_until = left.date_input("Срок допуска", value=default_until, min_value=ctx.today + timedelta(days=1),
                                      max_value=ctx.today + timedelta(days=ctx.policy.max_term_days),
                                      format="DD.MM.YYYY")
        need_comment = level in ("high", "critical")
        comment = st.text_area("Комментарий" + (" (обязателен, чтобы разрешить)" if need_comment else ""))
        b1, b2, _ = st.columns([1, 1, 3])
        allow = b1.form_submit_button("Разрешить", type="primary", icon=":material/check:", width="stretch")
        deny = b2.form_submit_button("Запретить", icon=":material/block:", width="stretch")

    if allow or deny:
        errors = service.decide(ctx.conn, entry["id"], allow=allow, owner=owner, decided_by=decided_by,
                                valid_until=valid_until, comment=comment, policy=ctx.policy, today=ctx.today)
        if errors:
            for error in errors:
                st.error(error)
        else:
            st.toast("Решение записано в реестр.", icon=":material/check_circle:")
            st.rerun()


def _finding_cards(findings: list[dict]) -> None:
    for f in findings:
        with st.container(border=True):
            # Заголовок только из наших строк: уровень и название правила по его id.
            st.markdown(f"{level_label(f['severity'])} · **{f['rule_id']}** · {rule_title(f['rule_id'])}")
            st.text("Где: " + f["location"])
            st.code(f["fragment"], language=None, wrap_lines=True)
            st.text("Почему опасно: " + f["explanation"])
            st.text("Что сделать: " + f["recommendation"])


def _findings_table(findings: list[dict]) -> None:
    st.dataframe(pd.DataFrame([
        {"Уровень": level_label(f["severity"]), "Правило": f["rule_id"], "Что нашли": f["title"],
         "Где": f["location"], "Фрагмент": f["fragment"], "Почему опасно": f["explanation"],
         "Что сделать": f["recommendation"]}
        for f in findings
    ]), hide_index=True, width="stretch", height=min(38 * (len(findings) + 1) + 4, 520))


def _model_block(entry) -> None:
    if not entry["model_json"]:
        st.info("Модель для этого объекта не запускалась: она работает только для скиллов, "
                "и её надо обучить (python -m ml.train).")
        return
    verdict = json.loads(entry["model_json"])
    st.caption("Модель показана отдельно от правил. Если правила молчат, а модель тревожит, "
               "появляется подсказка ML-01 уровня low: прочитать скилл вручную. "
               "Модель на настоящих скиллах часто ошибается, поэтому риск она не поднимает "
               "и понизить его тоже не может.")
    cols = st.columns(3)
    cols[0].metric("Оценка модели", f"{verdict['score']:.2f}", border=True)
    cols[1].metric("Порог тревоги", f"{verdict['threshold']:.2f}", border=True)
    cols[2].metric("Тревога модели", "да" if verdict["alarm"] else "нет", border=True)
    st.progress(min(max(verdict["score"], 0.0), 1.0))
    if verdict.get("line"):
        st.text(f"Самый подозрительный абзац начинается на строке {verdict['line']}:")
        st.code(verdict.get("fragment", ""), language=None, wrap_lines=True)
    if verdict["words"]:
        st.text("Сильнее всего на оценку повлияли: " + ", ".join(verdict["words"]))
    st.text(f"Версия модели: {verdict['model_version']}")


def _where_block(entry) -> None:
    rows = [("Откуда", source_label(entry["origin"], entry["program"]))]
    if entry["program"]:
        rows.append(("Программа или сборник", entry["program"]))
    rows += [("Файл", entry["source_file"]), ("Впервые", when(entry["first_seen"])),
             ("Последний раз", when(entry["last_seen"]))]
    if entry["source"]:
        rows += [("Источник", entry["source"]), ("Версия", entry["version"] or "не закреплена")]
    rows += [("SHA-256", entry["file_sha256"]), ("Запись в реестре", f"№{entry['id']}")]
    st.dataframe(pd.DataFrame(rows, columns=["Поле", "Значение"]), hide_index=True, width="stretch")
    if entry["missing"]:
        st.warning("Не найден: при последнем проходе сборщика объекта на этом месте не было.")


def _history_block(ctx: Ctx, entry) -> None:
    events = service.history(ctx.conn, entry["id"])
    st.dataframe(pd.DataFrame([
        {"Когда": when(e["at"]), "Событие": e["event"], "Статус": e["status"], "Кто": e["decided_by"] or "",
         "Как": e["decision_type"] or "", "Владелец": e["owner"] or "", "Срок": e["valid_until"] or "",
         "Рекомендация": e["recommendation"] or "", "Комментарий": e["comment"] or ""}
        for e in events
    ]), hide_index=True, width="stretch")


def show_entry(ctx: Ctx, entry_id: int, outcome_text: str | None = None) -> None:
    entry = db.get(ctx.conn, "entries", entry_id)
    findings = json.loads(entry["findings_json"])
    notes = json.loads(entry["notes_json"])
    level = entry["risk_level"] if findings else "none"

    with st.container(border=True):
        st.caption(KIND_NAMES.get(entry["kind"], entry["kind"]))
        st.code(entry["name"], language=None)  # чужое имя: только как текст
        badges = st.container(horizontal=True)
        with badges:
            st.badge(LEVEL_NAMES[level], color=BADGE_COLORS[level], icon=":material/shield:")
            st.badge(entry["status"], color="gray", icon=":material/flag:")
            st.badge("рекомендация: " + entry["recommendation"], color="violet", icon=":material/lightbulb:")
            if entry["missing"]:
                st.badge("не найден при последнем проходе", color="orange")
        if entry["urgent"]:
            st.error("Срочно: есть находка уровня critical, объект приостановлен до решения.",
                     icon=":material/emergency:")
        if outcome_text:
            st.text(outcome_text)
        st.text("Почему такая рекомендация: " + entry["recommendation_reason"])

        changes = service.changes_of(entry)
        tab_names = [f"Находки ({len(findings)})", "Модель", f"Изменения ({len(changes)})", "Где найден",
                     "История", "Решение"]
        t_find, t_model, t_changes, t_where, t_history, t_decision = st.tabs(tab_names)
        with t_find:
            if not findings:
                st.success("Проблем не найдено. Это не гарантия: правила могли что-то пропустить.",
                           icon=":material/verified:")
            elif len(findings) <= FINDINGS_AS_CARDS:
                _finding_cards(findings)
            else:
                _findings_table(findings)
            for note in notes:
                with st.container(border=True):
                    st.text("ℹ️ " + note)  # в заметках бывают чужие пути, поэтому st.text
        with t_model:
            _model_block(entry)
        with t_changes:
            if changes:
                st.caption("По сравнению с версией, по которой принято решение.")
                st.dataframe(pd.DataFrame([
                    {"Часть": c["part"], "Изменение": c["change"], "Было": c["old"], "Стало": c["new"]}
                    for c in changes
                ]), hide_index=True, width="stretch")
            else:
                st.info("Изменений нет: объект совпадает с версией, по которой принято решение.")
        with t_where:
            _where_block(entry)
        with t_history:
            _history_block(ctx, entry)
        with t_decision:
            if entry["decision_type"]:
                st.text(f"Сейчас: {status_label(entry['status'])}, {entry['decision_type']} "
                        f"({entry['decided_by']}), владелец {entry['owner']}, срок {entry['valid_until'] or '—'}")
                if entry["comment"]:
                    st.text("Комментарий: " + entry["comment"])
            decision_form(ctx, entry)
