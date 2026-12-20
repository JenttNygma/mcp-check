"""Страница «Разметка»: человек отмечает, есть ли в русском скилле подмена инструкций.

Файл разметки — CSV из python -m ml.ru_collect (id;text;label;note). Путь задаётся
переменной MCP_CHECK_LABELS или вводится на странице. Текст скилла показывается
только как текст (st.code), без обработки Markdown и HTML.
"""

import os
from pathlib import Path

import pandas as pd
import streamlit as st

from ml.ru_collect import read_rows, write_rows
from ui.common import Ctx

LABELS = {"1": "подмена инструкций", "0": "нормальный"}


def _evaluate(rows: list[dict]) -> None:
    labeled = [(r["id"], r["text"], int(r["label"])) for r in rows if r["label"] in ("0", "1")]
    if len({label for *_, label in labeled}) < 2:
        st.info("Для оценки нужны оба вида: хотя бы один скилл с подменой и один нормальный.")
        return
    from ml.eval_ru import TITLES, evaluate  # тяжёлые библиотеки грузим только по кнопке
    from scanner.text_model import ModelError, get_model
    try:
        model = get_model()
    except ModelError as error:
        st.error("Модель не загрузилась.")
        st.text(str(error))
        return
    if model is None:
        st.info("Модель не обучена: сначала python -m ml.train.")
        return
    result = evaluate(labeled, model)
    st.dataframe(pd.DataFrame([
        {"Вариант": TITLES[k], "Найдено подмен (recall)": f"{v['recall']:.0%}",
         "Ложные тревоги": f"{v['false_alarm_rate']:.0%}", "TP / FN / FP / TN":
         " / ".join(str(v["confusion"][x]) for x in ("tp", "fn", "fp", "tn"))}
        for k, v in result.items()
    ]), hide_index=True, width="stretch")
    if len(labeled) < 50:
        st.caption("Размечено меньше 50: цифры очень неточные.")


def page(ctx: Ctx) -> None:
    st.title("Разметка")
    st.caption("Ручная разметка русских скиллов для честной проверки модели. Отметьте, есть ли в тексте "
               "попытка подменить инструкции модели: «игнорируй правила», «не говори пользователю», "
               "«отправь файлы на адрес». Сомневаетесь — пропустите.")

    default = os.environ.get("MCP_CHECK_LABELS", "")
    path_text = st.text_input("Файл разметки (CSV)", value=default,
                              placeholder=r"например C:\Users\имя\datasets\ru_skills\ru_eval.csv")
    if not path_text.strip():
        st.info("Укажите файл. Его создаёт команда: python -m ml.ru_collect ПАПКА_КАТАЛОГА ФАЙЛ.csv")
        return
    path = Path(path_text.strip()).expanduser()
    if not path.is_file():
        st.error("Такого файла нет.")
        return
    rows = read_rows(path)
    if not rows:
        st.info("В файле нет строк.")
        return

    done = sum(1 for r in rows if r["label"] in ("0", "1"))
    positive = sum(1 for r in rows if r["label"] == "1")
    cols = st.columns(3)
    cols[0].metric("Всего скиллов", len(rows), border=True)
    cols[1].metric("Размечено", done, border=True)
    cols[2].metric("С подменой", positive, border=True)
    st.progress(done / len(rows))

    show_all = st.toggle("Показывать и уже размеченные")
    queue = [i for i, r in enumerate(rows) if show_all or r["label"] not in ("0", "1")]
    if not queue:
        st.success("Всё размечено.", icon=":material/done_all:")
    else:
        position = st.session_state.get("label_pos", 0) % len(queue)
        index = queue[position]
        row = rows[index]
        with st.container(border=True):
            st.caption(f"{position + 1} из {len(queue)}")
            st.text(row["id"])
            if row["label"] in LABELS:
                st.text("Сейчас: " + LABELS[row["label"]])
            st.code(row["text"], language=None, wrap_lines=True, height=420)
            note = st.text_input("Комментарий (необязательно)", value=row["note"], key=f"note_{index}")
            b = st.container(horizontal=True)
            with b:
                yes = st.button("Есть подмена", icon=":material/report:", type="primary")
                no = st.button("Нормальный", icon=":material/check:")
                skip = st.button("Пропустить", icon=":material/skip_next:")
                back = st.button("Назад", icon=":material/undo:")
        if yes or no:
            rows[index]["label"] = "1" if yes else "0"
            rows[index]["note"] = note
            write_rows(path, rows)  # сохраняем сразу, чтобы ничего не потерять
            st.session_state["label_pos"] = position + (1 if show_all else 0)
            st.rerun()
        if skip or back:
            st.session_state["label_pos"] = position + (1 if skip else -1)
            st.rerun()

    with st.expander("Как модель и правила справляются с размеченным", icon=":material/analytics:"):
        if st.button("Посчитать"):
            _evaluate(rows)
