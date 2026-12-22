"""Общая функция проверки: файл на входе, список результатов на выходе."""

import hashlib
from datetime import datetime, timezone

from scanner.bundle import SkillBundle, read_zip
from scanner.changes import canonical_hash, server_parts, skill_parts, tool_list_parts
from scanner.identity import file_identity, server_identity
from scanner.models import LEVEL_ORDER, RULES_VERSION, Finding, ModelVerdict, ObjectKind, Part, ScanResult, Severity
from scanner.parsers import MAX_FILE_SIZE, ParsedConfig, ParsedSkill, ParsedToolList, ParseError, parse
from scanner.rules import check_server, check_text_fields
from scanner.script_rules import check_files
from scanner.text_model import ModelError, get_model

SKILL_NOTE = (
    "Проверен только текст SKILL.md. Скрипты и другие файлы скилла сервис не видел: чтобы "
    "проверить и их, загрузите скилл целиком zip-архивом."
)
FILES_NOTE = (
    "Скрипты проверены правилами SCR: они ищут известные приёмы (скачать и выполнить код, "
    "украсть ключи, добавить себя в автозапуск). Новый или хорошо спрятанный приём правила "
    "пропустят, поэтому код скилла всё равно стоит прочитать."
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
        # low, а не medium: на реальных скиллах модель почти ничего не добавляет к правилам,
        # зато даёт много ложных тревог (README, «Проверка на настоящих скиллах»).
        # Поэтому её тревога — подсказка прочитать скилл, а не повод поднимать риск.
        severity=Severity.low,
        title="Модель: абзац похож на подмену инструкций",
        location=f"строка {verdict.line}" if verdict.line else "весь текст",
        fragment=verdict.fragment or "—",
        explanation=("Правила ничего не нашли, но модель, обученная на примерах скиллов с подменой "
                     "инструкций, считает текст похожим на них. На настоящих скиллах модель часто "
                     "ошибается, поэтому это только подсказка (уровень low): повод прочитать скилл "
                     "внимательно, а не доказательство атаки."),
        recommendation="Прочитать скилл целиком, особенно абзац, на который указала модель.",
    )


def _apply_model(text: str, findings: list[Finding], notes: list[str]):
    """Оценка модели и, если правила молчат, находка-подсказка ML-01 уровня low.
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


def _bundle_hash(bundle: SkillBundle) -> str:
    """Отпечаток скилла целиком: SKILL.md и все файлы (путь и хеш каждого)."""
    items = {"SKILL.md": bundle.skill_md, **bundle.files}
    lines = "".join(f"{path}\0{hashlib.sha256(data).hexdigest()}\n" for path, data in sorted(items.items()))
    return hashlib.sha256(lines.encode("utf-8")).hexdigest()


def scan_bundle(bundle: SkillBundle) -> ScanResult:
    """Скилл целиком: SKILL.md правилами и моделью, остальные файлы правилами SCR и TXT."""
    filename = bundle.source_file
    parsed = parse(bundle.skill_md, filename)
    if not isinstance(parsed, ParsedSkill):
        raise ParseError(f"{filename} не похож на SKILL.md: нет YAML-шапки с name и description.")
    findings = check_text_fields(parsed.fields)
    files = check_files(bundle.files)
    findings.extend(files.findings)
    notes = [f"Проверены SKILL.md и ещё {files.checked} файлов скилла."]
    if files.binary:
        notes[0] += f" Не проверялись {files.binary} файлов: картинки, шрифты, стили, таблицы."
    if bundle.skipped:
        shown = "; ".join(bundle.skipped[:5]) + ("; …" if len(bundle.skipped) > 5 else "")
        notes.append(f"Пропущено файлов: {len(bundle.skipped)} ({shown}).")
    notes.append(FILES_NOTE)
    verdict, rules_version = _apply_model(parsed.fields[0].text, findings, notes)
    parts = skill_parts(parsed.description, parsed.body)
    for path, data in bundle.files.items():
        parts[f"файл {path}"] = Part(hash=hashlib.sha256(data).hexdigest())
    digest = _bundle_hash(bundle)
    return ScanResult(kind=ObjectKind.skill, name=parsed.name, model=verdict, rules_version=rules_version,
                      findings=_sorted(findings), notes=notes, identity=file_identity(digest), parts=parts,
                      source_file=filename, sha256=digest, scanned_at=datetime.now(timezone.utc))


def scan_zip(content: bytes, filename: str) -> list[ScanResult]:
    """Архив со скиллом или с несколькими скиллами. Скилл с ошибкой не мешает остальным."""
    if len(content) > MAX_FILE_SIZE:
        raise ParseError(f"Файл {filename} больше 1 МБ ({len(content)} байт). Такие файлы не проверяем.")
    results, errors = [], []
    for bundle in read_zip(content, filename):
        try:
            results.append(scan_bundle(bundle))
        except ParseError as error:
            errors.append(str(error))
    if not results:
        raise ParseError(" ".join(errors) or f"В архиве {filename} нечего проверять.")
    if errors:
        note = "Не удалось проверить другие скиллы из архива: " + " ".join(errors)
        for result in results:
            result.notes.append(note)
    return results


def is_zip(content: bytes, filename: str) -> bool:
    return filename.lower().endswith(".zip") or content[:4] == b"PK\x03\x04"


def scan(content: bytes, filename: str) -> list[ScanResult]:
    """Проверить файл. Ошибка разбора выбрасывается как ParseError, а не превращается в «без проблем»."""
    if is_zip(content, filename):
        return scan_zip(content, filename)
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
