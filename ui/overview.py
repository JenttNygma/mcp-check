"""Страница «Обзор»: главное на одном экране."""

import json
from collections import Counter

import altair as alt
import pandas as pd
import streamlit as st

from registry import service
from registry.policy import ALLOWED, DENIED
from ui.common import LEVEL_COLORS, LEVEL_NAMES, LEVELS_ALL, Ctx, rule_title, source_label, when


def _levels_chart(counts: Counter) -> alt.Chart:
    data = pd.DataFrame([{"Уровень": LEVEL_NAMES[lv], "code": lv, "Объектов": counts.get(lv, 0)}
                         for lv in LEVELS_ALL])
    order = [LEVEL_NAMES[lv] for lv in LEVELS_ALL]
    return (
        alt.Chart(data)
        .mark_bar(cornerRadiusEnd=4, height=22)
        .encode(
            x=alt.X("Объектов:Q", title=None, axis=alt.Axis(grid=True, tickMinStep=1)),
            y=alt.Y("Уровень:N", sort=order, title=None),
            color=alt.Color("code:N", scale=alt.Scale(domain=LEVELS_ALL, range=[LEVEL_COLORS[lv] for lv in LEVELS_ALL]),
                            legend=None),
            tooltip=["Уровень", "Объектов"],
        )
        .properties(height=190)
    )


def _empty_state() -> None:
    with st.container(border=True):
        st.markdown("#### С чего начать")
        st.markdown(
            "1. **Проверка**: загрузите настройки MCP (JSON), SKILL.md или скилл целиком в zip-архиве.\n"
            "2. **Сбор**: проверьте этот компьютер или загрузите каталог скиллов из папки.\n"
            "3. **Реестр**: примите решение по каждому объекту: разрешить или запретить."
        )


def page(ctx: Ctx) -> None:
    st.title("Обзор")
    st.caption("Проверка MCP-серверов и скиллов до того, как их разрешат. Проверка только читает текст: "
               "ничего не запускает и не отправляет в интернет.")

    rows = service.list_entries(ctx.conn)
    if not rows:
        _empty_state()
        return
    s = service.stats(ctx.conn)
    counts = Counter(r["risk_level"] for r in rows)
    status = Counter(r["status"] for r in rows)
    alarms = sum(counts[lv] for lv in ("medium", "high", "critical"))

    cols = st.columns(5)
    cols[0].metric("Объектов в реестре", len(rows), border=True)
    cols[1].metric("Ждут решения", s["waiting"], border=True)
    cols[2].metric("Срочно (critical)", s["urgent"], border=True)
    cols[3].metric("Разрешено", status.get(ALLOWED, 0), border=True)
    cols[4].metric("Запрещено", status.get(DENIED, 0), border=True)

    left, right = st.columns([3, 2])
    with left.container(border=True):
        st.markdown("##### Уровни риска")
        st.caption(f"С тревогой (medium и выше): {alarms} из {len(rows)}.")
        st.altair_chart(_levels_chart(counts), width="stretch")
    with right.container(border=True):
        st.markdown("##### Откуда объекты")
        by_source = Counter(source_label(r["origin"], r["program"]) for r in rows)
        alarm_by_source = Counter(source_label(r["origin"], r["program"]) for r in rows
                                  if r["risk_level"] in ("medium", "high", "critical"))
        st.dataframe(pd.DataFrame([
            {"Откуда": name, "Объектов": n, "С тревогой": alarm_by_source.get(name, 0)}
            for name, n in by_source.most_common()
        ]), hide_index=True, width="stretch", height=230)

    left, right = st.columns(2)
    with left.container(border=True):
        st.markdown("##### Чаще всего срабатывают")
        st.caption("Сколько объектов с находкой уровня medium и выше по каждому правилу.")
        per_rule = Counter()
        for r in rows:
            ids = {f["rule_id"] for f in json.loads(r["findings_json"])
                   if f["severity"] in ("medium", "high", "critical")}
            per_rule.update(ids)
        if per_rule:
            st.dataframe(pd.DataFrame([
                {"Правило": rule_id, "Что ищет": rule_title(rule_id), "Объектов": n}
                for rule_id, n in per_rule.most_common(10)
            ]), hide_index=True, width="stretch")
        else:
            st.text("Тревог нет.")
    with right.container(border=True):
        st.markdown("##### Последние проходы сборщика")
        runs = ctx.conn.execute("SELECT * FROM collector_runs ORDER BY id DESC LIMIT 6").fetchall()
        if runs:
            st.dataframe(pd.DataFrame([
                {"Когда (UTC)": when(r["finished_at"]), "Источник": r["source"], "Где": r["hosts"] or "—",
                 "Новых": r["new"], "Изменилось": r["changed"], "Ошибок": r["errors"]}
                for r in runs
            ]), hide_index=True, width="stretch")
        else:
            st.text("Проходов ещё не было. Запустите сбор на странице «Сбор».")

    st.caption(f"Решений человека: {s['human_decisions']}, из них совпали с советом сервиса: {s['matched']}. "
               f"Решено автоматически повтором прежнего решения: {s['auto']}.")
