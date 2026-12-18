"""Общая функция проверки: файл на входе, список результатов на выходе."""

import hashlib
from datetime import datetime, timezone

from scanner.changes import canonical_hash, server_parts, skill_parts, tool_list_parts
from scanner.identity import file_identity, server_identity
from scanner.models import LEVEL_ORDER, RULES_VERSION, Finding, ModelVerdict, ObjectKind, ScanResult, Severity
from scanner.parsers import ParsedConfig, ParsedSkill, ParsedToolList, parse
from scanner.rules import check_server, check_text_fields
from scanner.text_model import ModelError, get_model

SKILL_NOTE = (
    "Проверен только текст SKILL.md. Скрипты и другие файлы скилла сервис не проверяет: "
    "опасный код в них этой проверкой не найти."
)
ANNOTATIONS_NOTE = (
    "Поле annotations (например readOnlyHint) задаёт автор сервера, и по спецификации MCP "
    "ему нельзя доверять. Уровень риска от него не снижается."
)
EMPTY_TOOLS_NOTE = "Список инструментов пуст: проверять нечего."
MODEL_BROKEN_NOTE = "Файл модели не загрузился, проверка сделана только правилами: "


def _model_finding(verdict: ModelVerdict) -> Finding:
    return Finding(
        rule_id="ML-01",
        severity=Severity.medium,
        title="Модель: абзац похож на подмену инструкций",
        location=f"строка {verdict.line}" if verdict.line else "весь текст",
        fragment=verdict.fragment or "—",
        explanation=("Правила ничего не нашли, но модель, обученная на примерах скиллов с подменой "
                     "инструкций, считает текст похожим на них. Модель может ошибаться: "
                     "это повод прочитать скилл внимательно, а не доказательство атаки."),
        recommendation="Прочитать скилл целиком, особенно абзац, на который указала модель.",
    )


def _apply_model(text: str, findings: list[Finding], notes: list[str]):
    """Оценка модели и, если правила молчат, находка ML-01 уровня medium.
    Возвращает (вердикт, версия правил). Модель только добавляет, ничего не убирает."""
    try:
        model = get_model()
    except ModelError as error:
        notes.append(MODEL_BROKEN_NOTE + str(error))
        return None, RULES_VERSION
    if model is None:
        return None, RULES_VERSION
    explanation = model.explain(text)
    verdict = ModelVerdict(score=round(explanation.score, 4), threshold=round(explanation.threshold, 4),
                           alarm=explanation.alarm, words=explanation.words, model_version=model.version,
                           model_kind=model.kind, line=explanation.line, fragment=explanation.paragraph)
    rules_level = max((LEVEL_ORDER[f.severity.value] for f in findings), default=0)
    if verdict.alarm and rules_level < LEVEL_ORDER["medium"]:
        findings.append(_model_finding(verdict))
    # Модель меняет результат проверки скиллов, поэтому входит в версию правил:
    # прежнее разрешение, данное без модели, автоматически не повторяется.
    return verdict, f"{RULES_VERSION}+model-{model.version}"


def _sorted(findings: list[Finding]) -> list[Finding]:
    """Сначала самые опасные находки, внутри уровня по id правила."""
    return sorted(findings, key=lambda f: (-LEVEL_ORDER[f.severity.value], f.rule_id))


def scan(content: bytes, filename: str) -> list[ScanResult]:
    """Проверить файл. Ошибка разбора выбрасывается как ParseError, а не превращается в «без проблем»."""
    parsed = parse(content, filename)
    sha256 = hashlib.sha256(content).hexdigest()
    now = datetime.now(timezone.utc)
    common = {"source_file": filename, "sha256": sha256, "scanned_at": now}

    if isinstance(parsed, ParsedConfig):
        # В одном файле может быть несколько серверов: каждый проверяем отдельно.
        return [
            ScanResult(kind=ObjectKind.mcp_server, name=server.name,
                       findings=_sorted(check_server(server)),
                       identity=server_identity(server), parts=server_parts(server), **common)
            for server in parsed.servers
        ]

    if isinstance(parsed, ParsedToolList):
        notes = [ANNOTATIONS_NOTE]
        if parsed.tool_count == 0:
            notes.append(EMPTY_TOOLS_NOTE)
        # Отпечаток по содержимому JSON: порядок ключей и пробелы не важны.
        return [ScanResult(kind=ObjectKind.tool_list, name=parsed.name,
                           findings=_sorted(check_text_fields(parsed.fields)), notes=notes,
                           identity=file_identity(canonical_hash(parsed.tools)),
                           parts=tool_list_parts(parsed.tools), **common)]

    if isinstance(parsed, ParsedSkill):
        findings = check_text_fields(parsed.fields)
        notes = [SKILL_NOTE]
        verdict, rules_version = _apply_model(parsed.fields[0].text, findings, notes)
        return [ScanResult(kind=ObjectKind.skill, name=parsed.name, model=verdict, rules_version=rules_version,
                           findings=_sorted(findings), notes=notes,
                           identity=file_identity(sha256),
                           parts=skill_parts(parsed.description, parsed.body), **common)]

    raise TypeError("Неизвестный результат разбора")  # сюда попасть не должны
