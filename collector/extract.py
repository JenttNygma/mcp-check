"""Безопасное чтение найденных файлов и выбор только раздела с MCP-серверами.

В ~/.claude.json и в настройках программ рядом с серверами лежат личные данные:
учётная запись, решения о доверии к папкам, переключатели интерфейса. Мы разбираем
файл в памяти, берём только mcpServers/servers и дальше передаём только их.
Остальное никуда не печатается и не сохраняется.
"""

import json
import os
from pathlib import Path

from scanner.parsers import ParseError, _no_duplicate_keys

MAX_READ = 20 * 1024 * 1024  # ~/.claude.json бывает большим; дальше проверка всё равно ограничит 1 МБ


def is_inside(path: Path, anchor: Path) -> bool:
    """Настоящий путь файла (после всех символических ссылок) лежит внутри якоря."""
    real = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(os.path.realpath(anchor))
    try:
        return os.path.commonpath([real, root]) == root
    except ValueError:  # разные диски на Windows
        return False


def read_limited(path: Path, limit: int = MAX_READ) -> bytes:
    size = path.stat().st_size
    if size > limit:
        raise ParseError(f"Файл больше {limit // (1024 * 1024)} МБ ({size} байт), не читаем.")
    with open(path, "rb") as file:
        return file.read(limit + 1)[:limit]


def _walk_outside_strings(text: str, handle) -> str:
    """Пройти по тексту; handle(text, i) решает, что делать с символом вне строки в кавычках.
    handle возвращает (что добавить, сколько символов пропустить)."""
    out = []
    i, n = 0, len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append(text[i:i + 2])
                i += 2
                continue
            in_string = ch != '"'
            out.append(ch)
            i += 1
        elif ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        else:
            piece, step = handle(text, i)
            out.append(piece)
            i += step
    return "".join(out)


def _comment(text: str, i: int):
    if text.startswith("//", i):
        end = i
        while end < len(text) and text[end] not in "\r\n":
            end += 1
        return "", end - i
    if text.startswith("/*", i):
        end = text.find("*/", i + 2)
        return " ", (len(text) if end == -1 else end + 2) - i
    return text[i], 1


def _trailing_comma(text: str, i: int):
    if text[i] == ",":
        j = i + 1
        while j < len(text) and text[j] in " \t\r\n":
            j += 1
        if j < len(text) and text[j] in "}]":
            return "", 1
    return text[i], 1


def strip_jsonc(text: str) -> str:
    """Убрать комментарии // и /* */, потом висячие запятые. Строки в кавычках не трогаем."""
    return _walk_outside_strings(_walk_outside_strings(text, _comment), _trailing_comma)


def load_json(content: bytes, where: str) -> dict:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError(f"Файл {where} не в кодировке UTF-8.") from None
    try:
        data = json.loads(strip_jsonc(text), object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as error:
        # Только место ошибки, без куска текста: там могут быть личные данные.
        raise ParseError(f"Файл {where} не является корректным JSON: строка {error.lineno}, "
                         f"столбец {error.colno}.") from None
    except RecursionError:
        raise ParseError(f"В файле {where} слишком глубокая вложенность JSON.") from None
    if not isinstance(data, dict):
        raise ParseError(f"В файле {where} JSON должен быть объектом.")
    return data


def _section(value, key: str, where: str):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise ParseError(f"В файле {where} поле {key} должно быть объектом.")
    return value or None  # пустой раздел: проверять нечего


def _as_bytes(key: str, servers: dict) -> bytes:
    return json.dumps({key: servers}, ensure_ascii=False, indent=2).encode("utf-8")


def mcp_sections(data: dict, path: str, fmt: str) -> list[tuple[str, bytes]]:
    """Список (подпись места, JSON только с серверами). Пустой список: серверов нет."""
    sections = []
    if fmt == "mcp_json":
        for key in ("mcpServers", "servers"):
            servers = _section(data.get(key), key, path)
            if servers:
                sections.append((path, _as_bytes(key, servers)))
                break
    elif fmt == "claude_json":
        servers = _section(data.get("mcpServers"), "mcpServers", path)
        if servers:
            sections.append((f"{path} → mcpServers", _as_bytes("mcpServers", servers)))
        projects = data.get("projects")
        if isinstance(projects, dict):
            for project, settings in projects.items():
                if not isinstance(settings, dict):
                    continue
                where = f"{path} → projects[{project}].mcpServers"
                servers = _section(settings.get("mcpServers"), "mcpServers", where)
                if servers:
                    sections.append((where, _as_bytes("mcpServers", servers)))
    else:
        raise ValueError(f"Неизвестный формат {fmt}")
    return sections
