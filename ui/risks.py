"""Страница «Риски»: черновики рисков и справочник активов."""

import json
from datetime import date

import pandas as pd
import streamlit as st

from registry import service
from registry.policy import IMPORTANCE, LEVELS, RISK_STATUSES, TREATMENTS
from ui.common import Ctx, level_label


def _assets(ctx: Ctx) -> None:
    with st.expander("Справочник активов", icon=":material/inventory_2:"):
        st.caption("Активы: к чему у сервера или скилла есть доступ (исходный код, почта, данные клиентов). "
                   "Чем важнее актив, тем выше предлагаемый уровень риска.")
        assets = service.list_assets(ctx.conn)
        if assets:
            st.dataframe(pd.DataFrame([
                {"Актив": a["name"], "Важность": a["importance"], "Описание": a["description"]} for a in assets
            ]), hide_index=True, width="stretch")
        else:
            st.info("Активов пока нет. Добавьте их, чтобы оценивать риски.")
        with st.form("add_asset", clear_on_submit=True):
            c1, c2 = st.columns([3, 1])
            name = c1.text_input("Название актива, например «Исходный код»")
            importance = c2.selectbox("Важность", IMPORTANCE)
            description = st.text_input("Описание")
            if st.form_submit_button("Добавить актив", icon=":material/add:"):
                errors = service.add_asset(ctx.conn, name, importance, description)
                for error in errors:
                    st.error(error)
                if not errors:
                    st.rerun()


def page(ctx: Ctx) -> None:
    st.title("Риски")
    st.caption("Черновик риска появляется сам, когда проверка находит проблему уровня medium и выше. "
               "Здесь его доводят до решения: уровень, владелец, меры и срок.")
    _assets(ctx)

    risks = service.list_risks(ctx.conn)
    if not risks:
        st.info("Рисков пока нет.")
        return

    counts = {s: sum(1 for r in risks if r["status"] == s) for s in RISK_STATUSES}
    cols = st.columns(len(RISK_STATUSES))
    for col, status in zip(cols, RISK_STATUSES):
        col.metric(status.capitalize(), counts[status], border=True)

    st.dataframe(pd.DataFrame([
        {
            "№": r["id"],
            "Объект": r["object_name"],
            "Находки": ", ".join(json.loads(r["finding_ids_json"])),
            "Уровень": level_label(r["level"]),
            "Предложено": r["proposed_level"],
            "Что делаем": r["treatment"] or "",
            "Владелец": r["owner"],
            "Срок": r["due_date"] or "",
            "Статус": r["status"],
        }
        for r in risks
    ]), hide_index=True, width="stretch", height=min(38 * (len(risks) + 1) + 4, 360))

    risk_id = st.selectbox("Открыть риск", [r["id"] for r in risks], format_func=lambda i: f"Риск №{i}")
    risk = next(r for r in risks if r["id"] == risk_id)
    assets = service.list_assets(ctx.conn)
    asset_names = {a["id"]: f"{a['name']} ({a['importance']})" for a in assets}

    with st.container(border=True):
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
        proposed = service.proposed_level_for(ctx.conn, risk_id, chosen_assets, ctx.policy)
        st.text(f"Сервис предлагает уровень: {proposed} (таблица «уровень находки × важность актива» в policy.yaml)")

        all_controls = {}
        for rule_id in json.loads(risk["finding_ids_json"]):
            for c in ctx.controls[rule_id].controls if rule_id in ctx.controls else []:
                all_controls[c.id] = c
        with st.form(f"risk_{risk_id}"):
            current_level = risk["level"] if risk["level_reason"] else proposed
            c1, c2 = st.columns(2)
            level = c1.selectbox("Уровень риска", LEVELS, index=LEVELS.index(current_level))
            owner = c2.text_input("Владелец риска", value=risk["owner"])
            level_reason = st.text_input("Причина, если уровень отличается от предложенного",
                                         value=risk["level_reason"])
            c1, c2, c3 = st.columns(3)
            treatment = c1.selectbox("Что делаем", [None] + TREATMENTS,
                                     index=([None] + TREATMENTS).index(risk["treatment"]),
                                     format_func=lambda t: "не выбрано" if t is None else t)
            due = c2.date_input("Срок", value=date.fromisoformat(risk["due_date"]) if risk["due_date"] else None,
                                format="DD.MM.YYYY")
            status = c3.selectbox("Статус", RISK_STATUSES, index=RISK_STATUSES.index(risk["status"]))
            control_ids = st.multiselect(
                "Меры", list(all_controls),
                default=[c for c in json.loads(risk["control_ids_json"]) if c in all_controls],
                format_func=lambda c: all_controls[c].text, placeholder="выберите меры",
            )
            saved = st.form_submit_button("Сохранить риск", type="primary", icon=":material/save:")

        for c in all_controls.values():
            st.text(f"{c.id}: {c.text}. Ссылка на пункт стандарта или приказа: {c.reference or 'не заполнено'}")

    if saved:
        errors = service.save_risk(ctx.conn, risk_id, ctx.policy, asset_ids=chosen_assets, level=level,
                                   level_reason=level_reason, owner=owner, treatment=treatment,
                                   control_ids=control_ids, due_date=due, status=status)
        for error in errors:
            st.error(error)
        if not errors:
            st.toast("Риск сохранён.", icon=":material/check_circle:")
            st.rerun()
