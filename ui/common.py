"""Общее для страниц: подключение к базе, цвета уровней, подписи.

Правило интерфейса: чужой текст (имена, пути, фрагменты, заметки с путями) показываем
только через st.text, st.code и таблицы, где нет обработки Markdown и HTML.
В st.markdown, заголовки и подписи элементов попадают только наши постоянные строки.
"""

from dataclasses import dataclass
from datetime import date

import streamlit as st

from registry import db
from registry.policy import PolicyError, load_controls, load_policy
from registry.service import MANUAL_ORIGIN
from scanner.models import KIND_TITLES
from scanner.rules import RULES
from scanner.script_rules import ALL_SCRIPT_RULES

LEVELS_ALL = ["none", "low", "medium", "high", "critical"]
LEVEL_NAMES = {"none": "нет находок", "low": "низкий", "medium": "средний", "high": "высокий",
               "critical": "критический"}
LEVEL_DOTS = {"none": "⚪", "low": "🔵", "medium": "🟡", "high": "🟠", "critical": "🔴"}
LEVEL_COLORS = {"none": "#94a3b8", "low": "#3b82f6", "medium": "#eab308", "high": "#f97316", "critical": "#dc2626"}
BADGE_COLORS = {"none": "gray", "low": "blue", "medium": "yellow", "high": "orange", "critical": "red"}
STATUS_ICONS = {"на проверке": "🕓", "приостановлен": "⛔", "разрешён": "✅", "запрещён": "🚫",
                "истёк срок": "⌛", "нужна повторная проверка": "🔁"}
KIND_NAMES = {k.value: v for k, v in KIND_TITLES.items()}
KIND_SHORT = {"mcp_server": "MCP-сервер", "tool_list": "Инструменты MCP", "skill": "Скилл"}

# Названия правил берём из кода, а не из базы: это наш текст, его можно показывать в Markdown.
RULE_TITLES = {rule_id: info.title for rule_id, info in RULES.items()}
RULE_TITLES.update({rule_id: info.title for rule_id, info in ALL_SCRIPT_RULES.items()})
RULE_TITLES["ML-01"] = "Модель: абзац похож на подмену инструкций"


@dataclass
class Ctx:
    conn: object
    policy: object
    controls: dict
    today: date


@st.cache_resource
def get_conn(path: str):
    # Подключение кэшируется по пути к базе: другая MCP_CHECK_DB даст другое подключение.
    return db.connect(path)


def get_ctx() -> Ctx:
    try:
        policy, controls = load_policy(), load_controls()
    except PolicyError as error:
        st.error("Не удалось прочитать настройки политики.")
        st.text(str(error))
        st.stop()
    return Ctx(get_conn(str(db.db_path())), policy, controls, date.today())


def level_label(level: str) -> str:
    return f"{LEVEL_DOTS.get(level, '')} {LEVEL_NAMES.get(level, level)}"


def status_label(status: str) -> str:
    return f"{STATUS_ICONS.get(status, '')} {status}"


def when(iso: str | None) -> str:
    """2026-12-21T10:05:00+00:00 -> 21.12.2026 10:05"""
    if not iso:
        return ""
    day, _, rest = iso.partition("T")
    y, m, d = day.split("-")
    return f"{d}.{m}.{y}" + (f" {rest[:5]}" if rest else "")


def source_label(origin: str, program: str | None) -> str:
    """Откуда объект: ручная загрузка, этот компьютер или каталог скиллов."""
    if not program or origin == MANUAL_ORIGIN:
        return "Ручная загрузка"
    if origin.startswith("каталог "):
        return "Каталог: " + origin[len("каталог "):]
    return "Компьютер: " + origin


def rule_title(rule_id: str) -> str:
    return RULE_TITLES.get(rule_id, "Правило")
