"""Политика компании: автоматические решения, рекомендации, уровень риска.

Здесь только логика, без базы данных. Всё настраивается в policy.yaml и controls.yaml.
"""

from dataclasses import dataclass
from datetime import date
from pathlib import Path

import yaml
from pydantic import BaseModel, ValidationError, field_validator

from scanner.models import LEVEL_ORDER, ScanResult

ROOT = Path(__file__).resolve().parent.parent

# Статусы в реестре
ON_REVIEW = "на проверке"
SUSPENDED = "приостановлен"
ALLOWED = "разрешён"
DENIED = "запрещён"
EXPIRED = "истёк срок"
RECHECK = "нужна повторная проверка"
STATUSES = [ON_REVIEW, SUSPENDED, ALLOWED, DENIED, EXPIRED, RECHECK]
WAITING_STATUSES = [ON_REVIEW, SUSPENDED, RECHECK]  # ждут безопасника

# Кто принял решение
BY_HUMAN = "человек"
BY_REPEAT = "повтор решения человека"

# Рекомендации сервиса
REC_ALLOW = "разрешить"
REC_DENY = "запретить"
REC_UNSURE = "не уверен"
RECOMMENDATIONS = [REC_ALLOW, REC_DENY, REC_UNSURE]

IMPORTANCE = ["низкая", "средняя", "высокая"]
TREATMENTS = ["снизить", "принять", "отказаться"]
RISK_STATUSES = ["черновик", "в работе", "закрыт"]
LEVELS = ["low", "medium", "high", "critical"]


class PolicyError(Exception):
    """policy.yaml или controls.yaml заполнены неправильно."""


# ---------- policy.yaml ----------


class AutoDecisions(BaseModel):
    repeat_human_allow: bool
    suspend_levels: list[str]

    @field_validator("suspend_levels")
    @classmethod
    def _levels(cls, value):
        for level in value:
            if level not in LEVELS:
                raise ValueError(f"неизвестный уровень {level}")
        return value


class Recommendation(BaseModel):
    by_level: dict[str, str]
    trusted_max_level: str

    @field_validator("by_level")
    @classmethod
    def _by_level(cls, value):
        missing = set(LEVEL_ORDER) - set(value)
        if missing:
            raise ValueError(f"нет рекомендации для уровней {sorted(missing)}")
        for rec in value.values():
            if rec not in RECOMMENDATIONS:
                raise ValueError(f"рекомендация «{rec}» не из списка {RECOMMENDATIONS}")
        return value


class RiskPolicy(BaseModel):
    min_finding_level: str
    matrix: dict[str, dict[str, str]]

    @field_validator("matrix")
    @classmethod
    def _matrix(cls, value):
        for finding_level, row in value.items():
            if finding_level not in LEVELS:
                raise ValueError(f"неизвестный уровень находки {finding_level}")
            if set(row) != set(IMPORTANCE):
                raise ValueError(f"в строке {finding_level} нужны столбцы {IMPORTANCE}")
            for level in row.values():
                if level not in LEVELS:
                    raise ValueError(f"неизвестный уровень риска {level}")
        return value


class Policy(BaseModel):
    auto_decisions: AutoDecisions
    recommendation: Recommendation
    trusted_sources: list[str] = []
    default_term_days: int
    max_term_days: int
    risks: RiskPolicy


def load_policy(path: Path = ROOT / "policy.yaml") -> Policy:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return Policy.model_validate(data)
    except (OSError, yaml.YAMLError, ValidationError) as error:
        raise PolicyError(f"Ошибка в {path}: {error}") from None


# ---------- controls.yaml ----------


class Control(BaseModel):
    id: str
    text: str
    reference: str = ""


class RuleControls(BaseModel):
    threat: str
    controls: list[Control]


def load_controls(path: Path = ROOT / "controls.yaml") -> dict[str, RuleControls]:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        return {rule_id: RuleControls.model_validate(item) for rule_id, item in data.items()}
    except (OSError, yaml.YAMLError, ValidationError, AttributeError) as error:
        raise PolicyError(f"Ошибка в {path}: {error}") from None


# ---------- рекомендация ----------


def is_trusted(source: str | None, policy: Policy) -> bool:
    if not source:
        return False
    return any(source.startswith(prefix) for prefix in policy.trusted_sources)


def recommend(result: ScanResult, policy: Policy, previously_denied: bool = False) -> tuple[str, str]:
    """Рекомендация сервиса и причина простыми словами. На решение не влияет."""
    level = result.risk_level
    if previously_denied:
        return REC_DENY, "Раньше человек запретил точно такой же объект."
    rec = policy.recommendation.by_level[level]
    source = result.identity.source if result.identity else None
    max_level = policy.recommendation.trusted_max_level
    if is_trusted(source, policy) and LEVEL_ORDER[level] <= LEVEL_ORDER[max_level]:
        return REC_ALLOW, f"Источник {source} в списке доверенных, находок выше {max_level} нет."
    if level == "none":
        return rec, "Проблем не найдено, но источник не из списка доверенных."
    return rec, f"Самая опасная находка уровня {level}."


# ---------- автоматическое решение ----------


@dataclass
class PreviousAllow:
    """Разрешение человека для точно такого же объекта."""

    entry_id: int
    valid_until: date
    rules_version: str
    owner: str
    decided_by: str


@dataclass
class AutoDecision:
    status: str
    urgent: bool
    decision_type: str | None = None  # BY_REPEAT, если решение повторено
    based_on: PreviousAllow | None = None
    reason: str = ""


def auto_decide(result: ScanResult, previous: PreviousAllow | None, policy: Policy,
                today: date, waiting_status: str = ON_REVIEW) -> AutoDecision:
    """Таблица решений из policy.yaml. Новый объект сервис сам не разрешает никогда.

    previous: разрешение человека для объекта с тем же отпечатком, если есть.
    waiting_status: какой статус ставить, если решать будет человек
    (на проверке для нового объекта, «нужна повторная проверка» для изменившегося).
    """
    exact = result.identity is not None and result.identity.exact

    # Строка 1: повтор разрешения человека
    if (
        policy.auto_decisions.repeat_human_allow
        and previous is not None
        and exact
        and previous.valid_until >= today
        and previous.rules_version == result.rules_version
    ):
        return AutoDecision(
            status=ALLOWED, urgent=False, decision_type=BY_REPEAT, based_on=previous,
            reason=f"Точно такой же объект разрешил человек (запись №{previous.entry_id}), "
                   f"допуск до {previous.valid_until:%d.%m.%Y}.",
        )

    # Строка 2: критичная находка
    if result.risk_level in policy.auto_decisions.suspend_levels:
        return AutoDecision(status=SUSPENDED, urgent=True,
                            reason=f"Есть находка уровня {result.risk_level}: приостановлено до решения безопасника.")

    # Строка 3: всё остальное к безопаснику
    if previous is not None and not exact:
        reason = "Похожий объект уже разрешали, но версия не закреплена: нужен человек."
    elif previous is not None and previous.rules_version != result.rules_version:
        reason = "Прежнее разрешение дано по другой версии правил: нужен человек."
    else:
        reason = "Решение принимает безопасник."
    return AutoDecision(status=waiting_status, urgent=False, reason=reason)


# ---------- уровень риска ----------


def propose_risk_level(finding_level: str, importances: list[str], policy: Policy) -> str:
    """Предложение по таблице «уровень находки × важность актива». Берём самый важный актив."""
    if not importances:
        return finding_level
    worst = max(importances, key=IMPORTANCE.index)
    return policy.risks.matrix[finding_level][worst]


def needs_risk(result: ScanResult, policy: Policy) -> bool:
    return LEVEL_ORDER[result.risk_level] >= LEVEL_ORDER[policy.risks.min_finding_level]
