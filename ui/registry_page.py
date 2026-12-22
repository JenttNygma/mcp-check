"""Страница «Реестр»: поиск, фильтры, таблица и карточка выбранного объекта."""

import json

import pandas as pd
import streamlit as st

from registry import service
from registry.policy import STATUSES
from ui.common import KIND_SHORT, LEVELS_ALL, Ctx, level_label, source_label, status_label, when
from ui.entry import show_entry


def _filters(rows: list[dict]) -> list[dict]:
    with st.container(border=True):
        query = st.text_input("Поиск по имени, файлу или сборнику", placeholder="например: github, pdf, 1c",
                              icon=":material/search:")
        c1, c2, c3, c4 = st.columns(4)
        sources = sorted({source_label(r["origin"], r["program"]) for r in rows})
        chosen_sources = c1.multiselect("Откуда", sources, placeholder="отовсюду")
        kinds = c2.multiselect("Вид", list(KIND_SHORT), format_func=KIND_SHORT.get, placeholder="все виды")
        levels = c3.multiselect("Риск", LEVELS_ALL, format_func=level_label, placeholder="все уровни")
        statuses = c4.multiselect("Статус", STATUSES, format_func=status_label, placeholder="все статусы")
        t1, t2 = st.columns(2)
        only_alarm = t1.toggle("Только с тревогой (medium и выше)")
        only_hint = t2.toggle("Только с подсказкой модели (ML-01)",
                              help="Правила молчат, а модель просит прочитать скилл вручную. "
                                   "Модель часто ошибается, поэтому это уровень low.")
    q = query.strip().lower()
    result = []
    for r in rows:
        if q and q not in f"{r['name']} {r['source_file']} {r['program'] or ''}".lower():
            continue
        if chosen_sources and source_label(r["origin"], r["program"]) not in chosen_sources:
            continue
        if kinds and r["kind"] not in kinds:
            continue
        if levels and r["risk_level"] not in levels:
            continue
        if statuses and r["status"] not in statuses:
            continue
        if only_alarm and r["risk_level"] not in ("medium", "high", "critical"):
            continue
        if only_hint and '"ML-01"' not in r["findings_json"]:
            continue
        result.append(r)
    return result


def _table(rows: list[dict]) -> pd.DataFrame:
    order = {lv: i for i, lv in enumerate(reversed(LEVELS_ALL))}
    rows = sorted(rows, key=lambda r: (order[r["risk_level"]], -r["urgent"], r["name"].lower()))
    return pd.DataFrame([
        {
            "№": r["id"],
            "Риск": level_label(r["risk_level"]),
            "Имя": r["name"],
            "Вид": KIND_SHORT.get(r["kind"], r["kind"]),
            "Статус": status_label(r["status"]) + (" · срочно" if r["urgent"] else ""),
            "Находок": len(json.loads(r["findings_json"])),
            "Откуда": source_label(r["origin"], r["program"]),
            "Сборник или программа": r["program"] or "",
            "Последний раз": when(r["last_seen"])[:10],
            "Владелец": r["owner"] or "",
            "Срок допуска": r["valid_until"] or "",
        }
        for r in rows
    ])


def page(ctx: Ctx) -> None:
    st.title("Реестр")
    st.caption("Все проверенные объекты и решения по ним. Выберите строку, чтобы открыть карточку.")

    rows = service.list_entries(ctx.conn)
    if not rows:
        st.info("Реестр пуст. Проверьте файл на странице «Проверка» или запустите сбор.")
        return
    shown = _filters(rows)
    table = _table(shown)

    head = st.container(horizontal=True, vertical_alignment="center")
    with head:
        st.text(f"Показано {len(shown)} из {len(rows)}")
        st.download_button("CSV", data=service.to_csv(shown), file_name="registry.csv", mime="text/csv",
                           icon=":material/download:")
        allowed = service.allowed_list(ctx.conn, ctx.today)
        st.download_button(f"Разрешённое, JSON ({len(allowed)})",
                           data=json.dumps(allowed, ensure_ascii=False, indent=2).encode("utf-8"),
                           file_name="allowed.json", mime="application/json", icon=":material/download:")

    if table.empty:
        st.info("Под фильтры ничего не подходит.")
        return
    event = st.dataframe(
        table, hide_index=True, width="stretch", height=420, on_select="rerun", selection_mode="single-row",
        key="registry_table",
        column_config={
            "№": st.column_config.NumberColumn(width="small"),
            "Находок": st.column_config.NumberColumn(width="small"),
            "Имя": st.column_config.TextColumn(width="medium"),
        },
    )
    selected = event.selection.rows if event and event.selection else []
    if selected:
        entry_id = int(table.iloc[selected[0]]["№"])
    else:
        entry_id = st.selectbox("Или выберите запись по номеру", table["№"].tolist(),
                                format_func=lambda i: f"№{i}")
    show_entry(ctx, entry_id)
