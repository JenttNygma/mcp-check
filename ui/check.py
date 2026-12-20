"""Страница «Проверка»: загрузить файл и сразу увидеть результат."""

import hashlib

import streamlit as st

from registry import service
from scanner.parsers import MAX_FILE_SIZE, ParseError
from scanner.scan import scan
from ui.common import Ctx
from ui.entry import show_entry


def page(ctx: Ctx) -> None:
    st.title("Проверка")
    st.caption("Файл только читается: ничего не запускается и никуда не отправляется. Размер до 1 МБ.")

    with st.container(border=True):
        cols = st.columns(3)
        cols[0].markdown("**Настройки MCP**  \n`mcp.json`, `claude_desktop_config.json`: каждый сервер отдельно")
        cols[1].markdown("**Список инструментов**  \nответ сервера на `tools/list` в JSON")
        cols[2].markdown("**Скилл**  \n`SKILL.md` или вся папка скилла в zip: тогда проверяются и скрипты")
        uploaded = st.file_uploader("Файл для проверки", type=["json", "md", "markdown", "txt", "zip"])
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
            with st.spinner("Проверяю..."):
                results = scan(content, uploaded.name)
        except ParseError as error:
            st.error("Файл не проверен. Считать его безопасным нельзя.", icon=":material/error:")
            st.text(str(error))
            return
        outcomes = [service.submit(ctx.conn, r, ctx.policy, ctx.controls, ctx.today) for r in results]
        processed[key] = [(o.entry_id, f"Реестр: {o.action}. {o.reason}") for o in outcomes]

    items = processed[key]
    st.subheader(f"Объектов в файле: {len(items)}")
    if len(items) == 1:
        show_entry(ctx, items[0][0], items[0][1])
        return
    for number, (entry_id, outcome_text) in enumerate(items, start=1):
        with st.expander(f"Объект {number}"):
            show_entry(ctx, entry_id, outcome_text)
