"""Источники для сборщика. У каждого один метод collect().

- ComputerSource: файлы этого компьютера по collector/paths.yaml;
- EdrFolderSource: папка с JSON-файлами, которая изображает выгрузку из EDR.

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
from scanner.parsers import MAX_FILE_SIZE, ParseError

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
        # Папка скиллов: <папка>/<скилл>/SKILL.md, глубже не идём.
        if not path.is_dir():
            items.append(PlanItem(target.program, target.what, "skill", path, NO_FILE, target.verified))
            continue
        if not is_inside(path, target.anchor):
            items.append(PlanItem(target.program, target.what, "skill", path, OUTSIDE, target.verified))
            continue
        skills = []
        for child in sorted(path.iterdir()):
            skill = child / "SKILL.md"
            if child.is_dir() and skill.is_file():
                status = READ if is_inside(skill, path) else OUTSIDE
                skills.append(PlanItem(target.program, target.what, "skill", skill, status, target.verified))
        items.extend(skills or [PlanItem(target.program, target.what, "skill", path, EMPTY, target.verified)])
    return items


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
