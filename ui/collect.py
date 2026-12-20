"""Страница «Сбор»: этот компьютер и каталоги скиллов."""

import os
from pathlib import Path

import pandas as pd
import streamlit as st

from collector.paths import PathsError
from collector.run import run_pass
from collector.sources import CatalogSource, ComputerSource
from ui.common import Ctx, when


def _report(report) -> None:
    st.success(f"Проход №{report.run_id}: новых {report.new}, изменилось {report.changed}, "
               f"без изменений {report.unchanged}, больше не найдено {report.missing}, "
               f"ошибок {len(report.problems)}.", icon=":material/task_alt:")


def _computer(ctx: Ctx) -> None:
    with st.container(border=True):
        st.markdown("#### :material/computer: Этот компьютер")
        st.caption("Настройки MCP в Claude Code, Claude Desktop, Cursor и VS Code и скиллы Claude "
                   "(вместе со скриптами) по списку collector/paths.yaml. Только чтение.")
        try:
            source = ComputerSource()
        except PathsError as error:
            st.error("Не удалось прочитать collector/paths.yaml.")
            st.text(str(error))
            return
        with st.expander("Какие файлы будут прочитаны"):
            plan = source.plan()
            st.dataframe(pd.DataFrame([
                {"Программа": i.program, "Что": i.what, "Путь": str(i.path), "Статус": i.message or i.status,
                 "Путь сверен с документацией": "да" if i.verified else "нет"}
                for i in plan
            ]), hide_index=True, width="stretch")
            for warning in source.warnings:
                st.text("ℹ️ " + warning)
        if st.button("Проверить этот компьютер", type="primary", icon=":material/play_arrow:"):
            with st.spinner("Идёт проход..."):
                _report(run_pass(ctx.conn, source, ctx.policy, ctx.controls, ctx.today))


def _catalog(ctx: Ctx) -> None:
    with st.container(border=True):
        st.markdown("#### :material/folder_zip: Каталог скиллов")
        st.caption("Папка, в которой лежат папки скиллов или zip-архивы (например, репозитории, скачанные "
                   "с GitHub). Архивы не распаковываются. Каждый скилл проверяется целиком, со скриптами. "
                   "Большой каталог с обученной моделью проверяется несколько минут.")
        c1, c2 = st.columns([3, 1])
        folder = c1.text_input("Папка каталога", value=os.environ.get("MCP_CHECK_CATALOG", ""),
                               placeholder=r"например C:\Users\имя\datasets\skills_github")
        label = c2.text_input("Имя в реестре", placeholder="по имени папки")
        if st.button("Загрузить каталог", icon=":material/upload:", disabled=not folder.strip()):
            path = Path(folder.strip()).expanduser()
            if not path.is_dir():
                st.error("Такой папки нет.")
                return
            with st.spinner("Проверяю скиллы каталога..."):
                _report(run_pass(ctx.conn, CatalogSource(path, label.strip() or None), ctx.policy, ctx.controls,
                                 ctx.today))


def _history(ctx: Ctx) -> None:
    runs = ctx.conn.execute("SELECT * FROM collector_runs ORDER BY id DESC LIMIT 30").fetchall()
    st.subheader("Проходы")
    if not runs:
        st.text("Проходов ещё не было.")
        return
    st.dataframe(pd.DataFrame([
        {"№": r["id"], "Когда (UTC)": when(r["finished_at"]), "Источник": r["source"], "Где": r["hosts"] or "—",
         "Прочитано": r["files"], "Новых": r["new"], "Изменилось": r["changed"], "Не найдено": r["missing"],
         "Ошибок": r["errors"]}
        for r in runs
    ]), hide_index=True, width="stretch")
    run_id = st.selectbox("Ошибки прохода", [r["id"] for r in runs], format_func=lambda i: f"Проход №{i}")
    errors = ctx.conn.execute("SELECT * FROM collector_errors WHERE run_id = ?", (run_id,)).fetchall()
    if errors:
        st.dataframe(pd.DataFrame([
            {"Программа": e["program"], "Файл": e["path"], "Ошибка": e["message"]} for e in errors
        ]), hide_index=True, width="stretch")
    else:
        st.text("Ошибок в этом проходе не было.")


def page(ctx: Ctx) -> None:
    st.title("Сбор")
    st.caption("Сборщик сам находит настройки и скиллы и записывает их в реестр. Он только читает файлы: "
               "ничего не запускает, не меняет и не отправляет в сеть.")
    left, right = st.columns(2)
    with left:
        _computer(ctx)
    with right:
        _catalog(ctx)
    _history(ctx)
