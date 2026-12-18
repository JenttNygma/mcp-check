"""Общая функция проверки: файл на входе, список результатов на выходе."""

import hashlib
from datetime import datetime, timezone

from scanner.changes import canonical_hash, server_parts, skill_parts, tool_list_parts
from scanner.identity import file_identity, server_identity
from scanner.models import LEVEL_ORDER, Finding, ObjectKind, ScanResult
from scanner.parsers import ParsedConfig, ParsedSkill, ParsedToolList, parse
from scanner.rules import check_server, check_text_fields

SKILL_NOTE = (
    "Проверен только текст SKILL.md. Скрипты и другие файлы скилла сервис не проверяет: "
    "опасный код в них этой проверкой не найти."
)
ANNOTATIONS_NOTE = (
    "Поле annotations (например readOnlyHint) задаёт автор сервера, и по спецификации MCP "
    "ему нельзя доверять. Уровень риска от него не снижается."
)
EMPTY_TOOLS_NOTE = "Список инструментов пуст: проверять нечего."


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
        return [ScanResult(kind=ObjectKind.skill, name=parsed.name,
                           findings=_sorted(check_text_fields(parsed.fields)), notes=[SKILL_NOTE],
                           identity=file_identity(sha256),
                           parts=skill_parts(parsed.description, parsed.body), **common)]

    raise TypeError("Неизвестный результат разбора")  # сюда попасть не должны
