"""Чтение трёх видов файлов. Только разбор текста, ничего не запускаем.

Вид файла определяем по содержимому, а не по имени:
- JSON с mcpServers или servers: настройки MCP;
- JSON с tools или result.tools: список инструментов;
- Markdown с YAML-шапкой между строками ---: скилл.
"""

import json
import re
import shlex
from dataclasses import dataclass, field

import yaml

MAX_FILE_SIZE = 1024 * 1024  # 1 МБ


class ParseError(Exception):
    """Файл нельзя проверить. Текст ошибки показываем пользователю как есть."""


@dataclass
class ServerConfig:
    name: str
    path: str  # например mcpServers.github
    raw: dict
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def is_remote(self) -> bool:
        return self.url is not None


@dataclass
class ParsedConfig:
    servers: list[ServerConfig]


@dataclass
class TextField:
    """Кусок текста для текстовых правил и место, откуда он взят."""

    location: str  # путь в JSON или "" для скилла
    text: str
    first_line: int | None = None  # для скилла: номер строки начала текста


@dataclass
class ParsedToolList:
    name: str
    tools_path: str  # tools или result.tools
    tool_count: int
    fields: list[TextField]
    tools: list = field(default_factory=list)  # разобранный список, для отпечатка и частей


@dataclass
class ParsedSkill:
    name: str
    description: str
    fields: list[TextField]
    body: str = ""  # текст после YAML-шапки


# ---------- общее ----------


def decode_text(content: bytes, filename: str) -> str:
    if len(content) == 0:
        raise ParseError(f"Файл {filename} пустой, проверять нечего.")
    if len(content) > MAX_FILE_SIZE:
        raise ParseError(
            f"Файл {filename} больше 1 МБ ({len(content)} байт). Такие файлы не проверяем."
        )
    try:
        # utf-8-sig убирает метку BOM в начале, если она есть
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as error:
        raise ParseError(
            f"Файл {filename} не в кодировке UTF-8 (ошибка на байте {error.start})."
        ) from None


def _no_duplicate_keys(pairs):
    """Повтор ключа в JSON: парсер молча возьмёт последний, а это способ спрятать настройку."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"В JSON ключ «{key}» встречается дважды в одном объекте.")
        result[key] = value
    return result


def parse(content: bytes, filename: str):
    """Определить вид файла и разобрать его. Вернёт ParsedConfig, ParsedToolList или ParsedSkill."""
    text = decode_text(content, filename)
    stripped = text.lstrip()

    if stripped.startswith("{") or stripped.startswith("["):
        return _parse_json(text, filename)
    if stripped.startswith("---"):
        return _parse_skill(text, filename)
    if filename.lower().endswith(".json"):
        return _parse_json(text, filename)  # даст понятную ошибку JSON

    raise ParseError(
        f"Не удалось определить вид файла {filename}. Ожидается JSON с настройками MCP "
        "(mcpServers или servers), JSON со списком инструментов (tools) "
        "или SKILL.md с YAML-шапкой между строками ---."
    )


# ---------- JSON ----------


def _parse_json(text: str, filename: str):
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as error:
        raise ParseError(
            f"Файл {filename} не является корректным JSON: строка {error.lineno}, "
            f"столбец {error.colno}, {error.msg}."
        ) from None
    except RecursionError:
        raise ParseError(f"В файле {filename} слишком глубокая вложенность JSON.") from None

    if not isinstance(data, dict):
        raise ParseError(f"В файле {filename} JSON должен быть объектом {{...}}, а не списком или значением.")

    for key in ("mcpServers", "servers"):
        if key in data:
            return _parse_config(data[key], key, filename)

    if "tools" in data:
        return _parse_tool_list(data["tools"], "tools", filename)
    result = data.get("result")
    if isinstance(result, dict) and "tools" in result:
        return _parse_tool_list(result["tools"], "result.tools", filename)

    raise ParseError(
        f"JSON в файле {filename} прочитан, но в нём нет ни mcpServers/servers "
        "(настройки MCP), ни tools/result.tools (список инструментов). "
        "Вид файла не определён."
    )


def _as_str(value, where: str) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    raise ParseError(f"Поле {where} должно быть строкой.")


def split_command(command: str) -> list[str]:
    """Команда иногда записана целиком: "npx -y pkg". Делим её на части."""
    # Путь к программе с пробелами ("C:\Program Files\nodejs\npx.cmd") делить нельзя:
    # если строка похожа на путь без кавычек и флагов, это одна программа.
    if not any(ch.isspace() for ch in command) or (
        " -" not in command
        and re.fullmatch(r"(?:[A-Za-z]:)?[\\/]?(?:[^\\/\"']+[\\/])+[^\\/\s\"']+", command)
    ):
        return [command]
    try:
        # posix=False сохраняет обратные слеши в путях Windows
        parts = shlex.split(command, posix="\\" not in command)
    except ValueError:
        return command.split()
    return [p.strip("\"'") for p in parts]


def _parse_config(servers, root_key: str, filename: str) -> ParsedConfig:
    if not isinstance(servers, dict):
        raise ParseError(f"В файле {filename} поле {root_key} должно быть объектом с серверами.")
    if not servers:
        raise ParseError(f"В файле {filename} поле {root_key} пустое: ни одного сервера.")

    result = []
    for name, raw in servers.items():
        path = f"{root_key}.{name}"
        if not isinstance(raw, dict):
            raise ParseError(f"Сервер {path} должен быть объектом.")

        server = ServerConfig(name=name, path=path, raw=raw)

        if raw.get("command") is not None:
            server.command = _as_str(raw["command"], f"{path}.command")

        args = raw.get("args", [])
        if not isinstance(args, list):
            raise ParseError(f"Поле {path}.args должно быть списком.")
        server.args = [_as_str(a, f"{path}.args[{i}]") for i, a in enumerate(args)]

        for key in ("env", "headers"):
            value = raw.get(key, {})
            if value is None:
                value = {}
            if not isinstance(value, dict):
                raise ParseError(f"Поле {path}.{key} должно быть объектом.")
            converted = {k: _as_str(v, f"{path}.{key}.{k}") for k, v in value.items()}
            setattr(server, key, converted)

        if raw.get("url") is not None:
            server.url = _as_str(raw["url"], f"{path}.url")

        if server.command is None and server.url is None:
            raise ParseError(
                f"У сервера {path} нет ни command (локальный запуск), ни url (удалённый сервер)."
            )
        result.append(server)

    return ParsedConfig(servers=result)


def collect_strings(value, path: str) -> list[TextField]:
    """Все строки внутри вложенной структуры, с путями. Обход без рекурсии."""
    found = []
    stack = [(path, value)]
    while stack:
        current_path, current = stack.pop()
        if isinstance(current, str):
            found.append(TextField(location=current_path, text=current))
        elif isinstance(current, dict):
            for key, item in reversed(list(current.items())):
                stack.append((f"{current_path}.{key}", item))
        elif isinstance(current, list):
            for index in range(len(current) - 1, -1, -1):
                stack.append((f"{current_path}[{index}]", current[index]))
    return found


def _parse_tool_list(tools, tools_path: str, filename: str) -> ParsedToolList:
    if not isinstance(tools, list):
        raise ParseError(f"В файле {filename} поле {tools_path} должно быть списком.")

    fields: list[TextField] = []
    for index, tool in enumerate(tools):
        if not isinstance(tool, dict):
            raise ParseError(f"Элемент {tools_path}[{index}] должен быть объектом.")
        tool_name = tool.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            raise ParseError(f"У инструмента {tools_path}[{index}] нет имени (name).")

        prefix = f"{tools_path}[{index}]({tool_name})"
        fields.append(TextField(f"{prefix}.name", tool_name))
        for key in ("title", "description"):
            if tool.get(key) is not None:
                fields.append(TextField(f"{prefix}.{key}", _as_str(tool[key], f"{prefix}.{key}")))
        # inputSchema и annotations: все строки на любой глубине.
        # annotations недоверенные, но текст в них тоже может быть атакой.
        for key in ("inputSchema", "annotations"):
            if key in tool:
                fields.extend(collect_strings(tool[key], f"{prefix}.{key}"))

    name = filename.replace("\\", "/").rsplit("/", 1)[-1]
    return ParsedToolList(name=name, tools_path=tools_path, tool_count=len(tools), fields=fields,
                          tools=tools)


# ---------- SKILL.md ----------


def _parse_skill(text: str, filename: str) -> ParsedSkill:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ParseError(f"В файле {filename} нет YAML-шапки: первая строка должна быть ---.")

    end = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end = i
            break
    if end is None:
        raise ParseError(f"В файле {filename} YAML-шапка не закрыта второй строкой ---.")

    header_text = "\n".join(lines[1:end])
    try:
        header = yaml.safe_load(header_text)
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        where = f" (строка {mark.line + 2})" if mark else ""
        raise ParseError(f"В файле {filename} ошибка в YAML-шапке{where}.") from None

    if not isinstance(header, dict):
        raise ParseError(f"В файле {filename} YAML-шапка должна содержать поля name и description.")
    name = header.get("name")
    description = header.get("description")
    if not isinstance(name, str) or not name.strip():
        raise ParseError(f"В файле {filename} в YAML-шапке нет поля name.")
    if not isinstance(description, str) or not description.strip():
        raise ParseError(f"В файле {filename} в YAML-шапке нет поля description.")

    # Проверяем весь файл целиком, включая шапку: атака бывает и в description.
    fields = [TextField(location="", text=text, first_line=1)]
    body = "\n".join(lines[end + 1:])
    return ParsedSkill(name=name.strip(), description=description.strip(), fields=fields, body=body)
