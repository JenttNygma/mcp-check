"""Источники для сборщика. У каждого один метод collect().

- ComputerSource: файлы этого компьютера по collector/paths.yaml;
- EdrFolderSource: папка с JSON-файлами, которая изображает выгрузку из EDR;
- CatalogSource: каталог скиллов (папка или zip-архивы, например скачанные с GitHub).

Настоящий EDR позже подключается ещё одним классом с тем же методом collect(),
остальной код (проверка, реестр, интерфейс) менять не нужно.

Источники только читают. Ничего не запускают, не меняют и не отправляют в сеть.
"""

import json
import socket
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from glob import escape, glob
from pathlib import Path

from collector.extract import is_inside, load_json, mcp_sections, read_limited
from collector.paths import Target, load_targets
from scanner.bundle import SKILL_FILE, SKIP_DIRS, SkillBundle, read_folder, read_zip
from scanner.parsers import MAX_FILE_SIZE, ParseError

SKILL_DEPTH = 3  # <папка скиллов>/synced/<id>/<скилл>/SKILL.md: глубже не ищем
MAX_CATALOG_ZIP = 100 * 1024 * 1024
MAX_CATALOG_ENTRIES = 100_000

READ = "будет прочитан"
NO_FILE = "нет файла"
OUTSIDE = "пропущен: символическая ссылка ведёт за пределы папки"
EMPTY = "папка есть, скиллов в ней нет"
UNREADABLE = "не удалось просмотреть папку"


@dataclass
class Found:
    """Кусок для проверки: только раздел с серверами или SKILL.md."""

    host: str
    program: str
    path: str  # где лежит; для ~/.claude.json с указанием раздела
    content: bytes
    bundle: SkillBundle | None = None  # для скилла: SKILL.md и остальные файлы его папки


@dataclass
class Problem:
    host: str
    program: str
    path: str
    message: str


@dataclass
class Collected:
    source: str
    hosts: set[str] = field(default_factory=set)  # компьютеры, которые полностью просмотрены
    found: list[Found] = field(default_factory=list)
    problems: list[Problem] = field(default_factory=list)


class Source(ABC):
    name: str = ""

    @abstractmethod
    def collect(self) -> Collected:
        """Найти и прочитать настройки. Ошибка одного файла не останавливает остальные."""


def extract(fmt: str, raw: bytes, path: str, host: str, program: str) -> list[Found]:
    """Из прочитанного файла оставить то, что будем проверять."""
    if fmt == "skills_dir" or fmt == "skill":
        return [Found(host, program, path, raw)]
    data = load_json(raw, path)
    return [Found(host, program, where, content) for where, content in mcp_sections(data, path, fmt)]


# ---------- этот компьютер ----------


@dataclass
class PlanItem:
    program: str
    what: str
    format: str  # mcp_json, claude_json или skill
    path: Path
    status: str  # READ, NO_FILE, EMPTY, OUTSIDE или UNREADABLE
    verified: bool = True
    message: str = ""  # для UNREADABLE: что пошло не так


def _candidates(target: Target) -> list[Path]:
    if "*" in target.pattern:
        head, tail = target.pattern.split("*", 1)
        return sorted(Path(p) for p in glob(escape(head) + "*" + escape(tail)))
    return [Path(target.pattern)]


def _plan_target(target: Target) -> list[PlanItem]:
    items = []
    for path in _candidates(target):
        if target.format != "skills_dir":
            if not path.is_file():
                status = NO_FILE
            else:
                status = READ if is_inside(path, target.anchor) else OUTSIDE
            items.append(PlanItem(target.program, target.what, target.format, path, status, target.verified))
            continue
        # Папка скиллов: <папка>/<скилл>/SKILL.md, а также на пару уровней глубже
        # (Claude кладёт синхронизированные скиллы в skills/synced/<id>/<скилл>).
        if not path.is_dir():
            items.append(PlanItem(target.program, target.what, "skill", path, NO_FILE, target.verified))
            continue
        if not is_inside(path, target.anchor):
            items.append(PlanItem(target.program, target.what, "skill", path, OUTSIDE, target.verified))
            continue
        skills = [PlanItem(target.program, target.what, "skill", skill, READ if is_inside(skill, path) else OUTSIDE,
                           target.verified) for skill in find_skills(path)]
        items.extend(skills or [PlanItem(target.program, target.what, "skill", path, EMPTY, target.verified)])
    return items


def find_skills(folder: Path, depth: int = SKILL_DEPTH) -> list[Path]:
    """Все <папка скилла>/SKILL.md не глубже depth. В папку, где уже есть SKILL.md, не спускаемся:
    вложенное там относится к самому скиллу. Служебные папки (.trash, .staging) пропускаем."""
    found = []
    level = [folder]
    for _ in range(depth):
        next_level = []
        for current in level:
            for child in sorted(current.iterdir()):
                if not child.is_dir() or child.name.startswith(".") or child.name in SKIP_DIRS:
                    continue
                if child.is_symlink() and not is_inside(child, folder):
                    found.append(child / SKILL_FILE)  # отметится как ссылка наружу
                    continue
                if (child / SKILL_FILE).is_file():
                    found.append(child / SKILL_FILE)
                else:
                    next_level.append(child)
        level = next_level
    return found


class ComputerSource(Source):
    name = "этот компьютер"

    def __init__(self, paths_config: Path | None = None, host: str | None = None,
                 os_name: str | None = None, env: dict | None = None, home: Path | None = None):
        self.host = host or socket.gethostname()
        self.targets, self.warnings = load_targets(paths_config, os_name, env, home)

    def plan(self) -> list[PlanItem]:
        """Какие файлы будут прочитаны. Только проверяет, есть ли они; содержимое не открывает."""
        items = []
        for target in self.targets:
            try:
                items.extend(_plan_target(target))
            except OSError as error:  # нет прав на папку и т.п.: записываем и идём дальше
                items.append(PlanItem(target.program, target.what, target.format, Path(target.pattern),
                                      UNREADABLE, target.verified, f"{UNREADABLE}: {error.strerror}"))
        return items

    def collect(self) -> Collected:
        result = Collected(source=self.name, hosts={self.host})
        for item in self.plan():
            if item.status in (NO_FILE, EMPTY):
                continue
            if item.status in (OUTSIDE, UNREADABLE):
                result.problems.append(Problem(self.host, item.program, str(item.path),
                                               item.message or item.status))
                continue
            try:
                limit = MAX_FILE_SIZE if item.format == "skill" else None
                raw = read_limited(item.path, limit) if limit else read_limited(item.path)
                if item.format == "skill":
                    # Скилл целиком: SKILL.md и скрипты рядом с ним.
                    bundle = read_folder(item.path.parent, skill_md=raw)
                    result.found.append(Found(self.host, item.program, str(item.path), raw, bundle))
                    continue
                result.found.extend(extract(item.format, raw, str(item.path), self.host, item.program))
            except (OSError, ParseError) as error:
                message = str(error) if isinstance(error, ParseError) else f"Не удалось прочитать: {error.strerror}"
                result.problems.append(Problem(self.host, item.program, str(item.path), message))
        return result


# ---------- папка с выгрузкой EDR ----------

EDR_FORMATS = ("mcp_json", "claude_json", "skill")


class EdrFolderSource(Source):
    """Каждый файл *.json в папке: одна находка EDR (компьютер, программа, путь, текст файла)."""

    name = "папка EDR"

    def __init__(self, folder: Path):
        self.folder = Path(folder)

    def collect(self) -> Collected:
        result = Collected(source=self.name)
        if not self.folder.is_dir():
            result.problems.append(Problem("-", "EDR", str(self.folder), "Папки с выгрузкой нет."))
            return result
        for file in sorted(self.folder.glob("*.json")):
            host, program, where = "-", "EDR", str(file)
            try:
                if file.is_symlink() or not is_inside(file, self.folder):
                    raise ParseError(OUTSIDE)
                record = load_json(read_limited(file, 5 * MAX_FILE_SIZE), str(file))
                values = [record.get(k) for k in ("host", "program", "path", "format", "content")]
                if not all(isinstance(v, str) and v for v in values):
                    raise ParseError("Нужны поля host, program, path, format и content (строки).")
                host, program, path, fmt, content = values
                where = path  # дальше ошибка относится к исходному файлу на том компьютере
                if fmt not in EDR_FORMATS:
                    raise ParseError(f"format должен быть одним из: {', '.join(EDR_FORMATS)}.")
                result.hosts.add(host)
                result.found.extend(extract(fmt, content.encode("utf-8"), path, host, program))
            except (OSError, ParseError) as error:
                result.problems.append(Problem(host, program, where, str(error)))
        return result


# ---------- каталог скиллов ----------


class CatalogSource(Source):
    """Скиллы из папки: распакованные папки скиллов и zip-архивы (например, репозитории с GitHub).

    Архивы не распаковываются, читаются в памяти. «Компьютер» у таких записей — «каталог <имя>»,
    поэтому пропажа скилла из каталога не трогает записи этого компьютера."""

    name = "каталог скиллов"

    def __init__(self, folder: Path, label: str | None = None):
        self.folder = Path(folder)
        self.host = f"каталог {label or self.folder.name}"

    def collect(self) -> Collected:
        result = Collected(source=self.name, hosts={self.host})
        if not self.folder.is_dir():
            result.problems.append(Problem(self.host, "каталог", str(self.folder), "Папки каталога нет."))
            return result
        for entry in sorted(self.folder.iterdir()):
            program = entry.stem if entry.suffix.lower() == ".zip" else entry.name
            try:
                if entry.is_symlink():
                    raise ParseError(OUTSIDE)
                if entry.is_file() and entry.suffix.lower() == ".zip":
                    if entry.stat().st_size > MAX_CATALOG_ZIP:
                        raise ParseError(f"Архив больше {MAX_CATALOG_ZIP // (1024 * 1024)} МБ.")
                    bundles = read_zip(entry.read_bytes(), entry.name, max_entries=MAX_CATALOG_ENTRIES)
                elif entry.is_dir():
                    skills = [entry / SKILL_FILE] if (entry / SKILL_FILE).is_file() else find_skills(entry, depth=6)
                    bundles = [read_folder(skill.parent) for skill in skills if is_inside(skill, entry)]
                else:
                    continue
            except (OSError, ParseError) as error:
                message = str(error) if isinstance(error, ParseError) else f"Не удалось прочитать: {error.strerror}"
                result.problems.append(Problem(self.host, program, str(entry), message))
                continue
            for bundle in bundles:
                result.found.append(Found(self.host, program, bundle.source_file, bundle.skill_md, bundle))
        return result
