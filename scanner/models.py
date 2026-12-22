"""Структуры данных: находка и результат проверки."""

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, computed_field, field_validator

from scanner.masking import safe_fragment

# Версию меняем при любом изменении правил: от неё зависит,
# можно ли на этапе 2 повторить прежнее решение безопасника.
RULES_VERSION = "1.2"  # 1.1: меньше ложных тревог TXT-01/03/04/08; 1.2: ML-01 — подсказка уровня low

NO_PROBLEMS_TEXT = "Проблем не найдено"
SOURCE_FILE_LIMIT = 500


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


# Порядок уровней для сравнения. "none" значит, что находок нет.
LEVEL_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class ObjectKind(str, Enum):
    mcp_server = "mcp_server"  # один сервер из файла настроек
    tool_list = "tool_list"  # ответ сервера на tools/list
    skill = "skill"  # SKILL.md


KIND_TITLES = {
    ObjectKind.mcp_server: "MCP-сервер (настройки)",
    ObjectKind.tool_list: "Список инструментов MCP",
    ObjectKind.skill: "Скилл (SKILL.md)",
}


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    title: str
    location: str  # "строка 12" или путь вида mcpServers.github.env.TOKEN
    fragment: str  # кусок текста, секреты замаскированы
    explanation: str
    recommendation: str

    # Маскируем прямо в модели: так секрет не пройдёт, даже если правило забыло.
    @field_validator("fragment")
    @classmethod
    def _mask_fragment(cls, value: str) -> str:
        return safe_fragment(value)

    @field_validator("location")
    @classmethod
    def _clean_location(cls, value: str) -> str:
        return safe_fragment(value, limit=200)


class Identity(BaseModel):
    fingerprint: str  # SHA-256 канонического описания или файла
    source: str | None = None  # npm:пакет, pypi:пакет, docker:образ, url:хост, command:программа
    version: str | None = None
    # True, если объект определён однозначно: для скилла и списка инструментов
    # всегда (сравниваем хеш), для сервера только при точной версии пакета или образа.
    exact: bool

    @field_validator("source", "version")
    @classmethod
    def _clean(cls, value):
        return None if value is None else safe_fragment(value, limit=200)


class Part(BaseModel):
    """Отдельная часть объекта для контроля изменений (этап 3).

    hash: SHA-256 содержимого части; text: короткий замаскированный текст,
    например описание инструмента. Исходный текст целиком не храним."""

    hash: str
    text: str = ""

    @field_validator("text")
    @classmethod
    def _mask_text(cls, value: str) -> str:
        return safe_fragment(value, limit=300)


class ModelVerdict(BaseModel):
    """Оценка модели (этап 4). Показывается отдельно от находок правил."""

    score: float  # 0..1
    threshold: float
    alarm: bool
    words: list[str] = Field(default_factory=list)  # что сильнее всего подняло оценку (модель tfidf)
    model_version: str
    model_kind: str = "tfidf"  # tfidf или embed
    line: int | None = None  # строка самого подозрительного абзаца
    fragment: str = ""  # начало этого абзаца, секреты замаскированы

    @field_validator("fragment")
    @classmethod
    def _mask_fragment(cls, value: str) -> str:
        return safe_fragment(value, limit=200)

    @field_validator("words")
    @classmethod
    def _clean_words(cls, value: list[str]) -> list[str]:
        return [safe_fragment(w, limit=60) for w in value]


class ScanResult(BaseModel):
    kind: ObjectKind
    name: str
    source_file: str
    sha256: str  # хеш всего файла
    identity: Identity | None = None  # отпечаток для реестра (этап 2)
    scanned_at: datetime
    rules_version: str = RULES_VERSION
    findings: list[Finding] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)  # предупреждения о границах проверки
    # Части объекта: инструменты, поля сервера, описание скилла. Ключ: подпись части.
    parts: dict[str, Part] = Field(default_factory=dict)
    model: ModelVerdict | None = None  # оценка модели, только для скиллов

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        return safe_fragment(value, limit=200)

    # Путь входит в ключ места в реестре (этап 3), поэтому лимит больше.
    @field_validator("source_file")
    @classmethod
    def _clean_source_file(cls, value: str) -> str:
        return safe_fragment(value, limit=SOURCE_FILE_LIMIT)

    @computed_field
    @property
    def risk_level(self) -> str:
        """Самый высокий уровень среди находок или "none"."""
        level = "none"
        for finding in self.findings:
            if LEVEL_ORDER[finding.severity.value] > LEVEL_ORDER[level]:
                level = finding.severity.value
        return level

    @computed_field
    @property
    def risk_text(self) -> str:
        if not self.findings:
            return NO_PROBLEMS_TEXT
        return f"Уровень риска: {self.risk_level}"
