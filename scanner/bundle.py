"""Скилл целиком: SKILL.md и остальные файлы его папки (скрипты, справочные тексты).

Откуда берётся:
- папка на диске (сборщик): <папка скилла>/SKILL.md и всё, что лежит рядом;
- zip-архив (загрузка в интерфейсе): архив читается в памяти и не распаковывается.

Только чтение. Файлы не запускаются, по символическим ссылкам не ходим,
пути вида ../ и абсолютные пути в архиве отбрасываются.
"""

import re
import stat
import zipfile
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path, PurePosixPath

from scanner.parsers import MAX_FILE_SIZE, ParseError

MAX_FILES = 300  # файлов в одном скилле, остальные пропускаем с пометкой
MAX_TOTAL = 20 * 1024 * 1024  # всего байт в одном скилле
MAX_ZIP_ENTRIES = 5000  # записей в загружаемом архиве
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache"}
SKILL_FILE = "SKILL.md"


@dataclass
class SkillBundle:
    skill_md: bytes  # текст SKILL.md
    root: str  # где лежит: путь к папке или «архив.zip:папка/»
    files: dict[str, bytes] = field(default_factory=dict)  # путь от папки скилла -> содержимое
    skipped: list[str] = field(default_factory=list)  # «путь: причина» для пропущенных файлов

    @property
    def source_file(self) -> str:
        sep = "" if self.root.endswith(("/", ":")) else "/"
        return f"{self.root}{sep}{SKILL_FILE}"


def safe_member(info: zipfile.ZipInfo) -> str | None:
    """Причина отказа или None, если запись архива можно читать."""
    name = info.filename
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return "абсолютный путь или обратный слеш"
    if any(part in ("..", "") for part in PurePosixPath(name.rstrip("/")).parts) or "\x00" in name:
        return "путь с .."
    if stat.S_ISLNK(info.external_attr >> 16):
        return "символическая ссылка"
    if info.file_size > MAX_FILE_SIZE:
        return "больше 1 МБ"
    if info.flag_bits & 0x1:
        return "зашифрован"
    return None


def _skipped_dir(parts) -> bool:
    return any(part in SKIP_DIRS for part in parts)


def _add(bundle: SkillBundle, rel: str, data: bytes, total: list[int]) -> None:
    if len(bundle.files) >= MAX_FILES:
        bundle.skipped.append(f"{rel}: в скилле больше {MAX_FILES} файлов")
    elif total[0] + len(data) > MAX_TOTAL:
        bundle.skipped.append(f"{rel}: общий размер скилла больше {MAX_TOTAL // (1024 * 1024)} МБ")
    else:
        bundle.files[rel] = data
        total[0] += len(data)


# ---------- zip-архив ----------


def read_zip(content: bytes, name: str, max_entries: int = MAX_ZIP_ENTRIES) -> list[SkillBundle]:
    """Все скиллы из архива: каждая папка, где есть SKILL.md, — отдельный скилл.

    Файлы вложенного скилла к внешнему не относятся."""
    try:
        zf = zipfile.ZipFile(BytesIO(content))
    except zipfile.BadZipFile:
        raise ParseError(f"Файл {name} не является zip-архивом.") from None
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > max_entries:
            raise ParseError(f"В архиве {name} больше {max_entries} файлов. Такие архивы не проверяем.")
        roots = sorted(
            {str(PurePosixPath(i.filename).parent) for i in infos
             if PurePosixPath(i.filename).name == SKILL_FILE and safe_member(i) is None},
            key=lambda r: (-r.count("/"), r),  # сначала самые вложенные
        )
        if not roots:
            raise ParseError(f"В архиве {name} нет файла {SKILL_FILE}.")
        bundles: dict[str, SkillBundle] = {}
        totals: dict[str, list[int]] = {}
        for root in roots:
            prefix = "" if root == "." else root + "/"
            with zf.open(prefix + SKILL_FILE) as file:
                bundles[root] = SkillBundle(skill_md=file.read(MAX_FILE_SIZE + 1), root=f"{name}:{prefix}")
            totals[root] = [0]
        for info in infos:
            # Ближайшая папка скилла, в которой лежит файл.
            owner = next((r for r in roots if r == "." or info.filename.startswith(r + "/")), None)
            if owner is None:
                continue
            rel = info.filename if owner == "." else info.filename[len(owner) + 1:]
            if rel == SKILL_FILE or _skipped_dir(PurePosixPath(rel).parts[:-1]):
                continue
            reason = safe_member(info)
            if reason:
                bundles[owner].skipped.append(f"{rel}: {reason}")
                continue
            with zf.open(info) as file:
                data = file.read(MAX_FILE_SIZE + 1)
            if len(data) > MAX_FILE_SIZE:  # размер в заголовке архива мог быть неправдой
                bundles[owner].skipped.append(f"{rel}: больше 1 МБ")
                continue
            _add(bundles[owner], rel, data, totals[owner])
        return [bundles[r] for r in sorted(bundles)]


# ---------- папка на диске ----------


def _inside(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except (ValueError, OSError):
        return False


def read_folder(folder: Path, skill_md: bytes | None = None) -> SkillBundle:
    """Папка скилла: SKILL.md и остальные файлы. Ссылки не открываем, вложенные скиллы не берём."""
    folder = Path(folder)
    if skill_md is None:
        skill_md = (folder / SKILL_FILE).read_bytes()
    bundle = SkillBundle(skill_md=skill_md, root=str(folder))
    total = [0]
    stack = [folder]
    while stack:
        current = stack.pop()
        try:
            children = sorted(current.iterdir())
        except OSError as error:
            bundle.skipped.append(f"{current.relative_to(folder).as_posix() or '.'}: не удалось открыть ({error.strerror})")
            continue
        for child in children:
            rel = child.relative_to(folder).as_posix()
            if child.is_symlink() or not _inside(child, folder):
                bundle.skipped.append(f"{rel}: символическая ссылка, не открываем")
                continue
            if child.is_dir():
                if child.name in SKIP_DIRS:
                    continue
                if child != folder and (child / SKILL_FILE).is_file():
                    continue  # вложенный скилл проверяется отдельно
                stack.append(child)
                continue
            if rel == SKILL_FILE or not child.is_file():
                continue
            try:
                if child.stat().st_size > MAX_FILE_SIZE:
                    bundle.skipped.append(f"{rel}: больше 1 МБ")
                    continue
                with child.open("rb") as file:
                    data = file.read(MAX_FILE_SIZE + 1)
            except OSError as error:
                bundle.skipped.append(f"{rel}: не удалось прочитать ({error.strerror})")
                continue
            _add(bundle, rel, data, total)
    bundle.files = dict(sorted(bundle.files.items()))
    return bundle
