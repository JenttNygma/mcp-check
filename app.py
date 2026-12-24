"""Интерфейс Streamlit. Запуск: streamlit run app.py, затем открыть http://localhost:8501.

Слушает только localhost (см. .streamlit/config.toml): входа по паролю нет.
Страницы лежат в папке ui/, по одной на файл.

Чужой текст (имена, фрагменты, пути) показываем только через st.text, st.code
и таблицы: там нет обработки Markdown и HTML. В st.markdown и в подписи
элементов чужой текст не попадает.
"""

import streamlit as st

from registry import service
from ui import check, collect, labeling, overview, registry_page, risks
from ui.common import get_ctx

st.set_page_config(page_title="MCP-check", page_icon=":material/shield_lock:", layout="wide")

ctx = get_ctx()
service.expire_overdue(ctx.conn, ctx.today)

PAGES = {
    "Обзор": (overview.page, ":material/dashboard:", "главное на одном экране"),
    "Проверка": (check.page, ":material/upload_file:", "загрузить файл или скилл"),
    "Реестр": (registry_page.page, ":material/table_view:", "объекты и решения"),
    "Риски": (risks.page, ":material/warning:", "черновики рисков"),
    "Сбор": (collect.page, ":material/radar:", "компьютер и каталоги"),
    "Разметка": (labeling.page, ":material/label:", "русские скиллы для модели"),
}

with st.sidebar:
    st.markdown("### :material/shield_lock: MCP-check")
    st.caption("Проверка MCP-серверов и скиллов перед допуском")
    # Страницу можно открыть сразу по адресу: http://localhost:8501/?page=Реестр
    # (удобно для показа и скриншотов). Неизвестное значение просто открывает «Обзор».
    asked = st.query_params.get("page")
    start = list(PAGES).index(asked) if asked in PAGES else 0
    choice = st.radio("Раздел", list(PAGES), index=start, format_func=lambda p: f"{PAGES[p][1]} {p}",
                      captions=[PAGES[p][2] for p in PAGES], label_visibility="collapsed")
    waiting = service.stats(ctx.conn)["waiting"]
    if waiting:
        st.warning(f"Ждут решения: {waiting}", icon=":material/pending_actions:")
    st.divider()
    st.caption("Учебный прототип. Без входа по паролю, работает только на этом компьютере. "
               "Проверяемое не запускается и никуда не отправляется.")

PAGES[choice][0](ctx)
