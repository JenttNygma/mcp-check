"""Контроль изменений: из чего состоит объект и что поменялось между версиями.

Каждый объект делим на части и для каждой храним хеш и короткий замаскированный текст:
- список инструментов: по части на инструмент, текст = описание;
- сервер из конфига: команда, аргументы, адрес, имена переменных и заголовков;
- скилл: описание из YAML-шапки и текст после шапки (для текста только хеш).

JSON сравниваем по содержимому: перед хешем ключи сортируются, пробелы убираются,
поэтому другой порядок ключей или отступы изменением не считаются.
"""

import hashlib
import json
from urllib.parse import urlsplit

from scanner.models import Part
from scanner.parsers import ServerConfig
from scanner.rules import program_name

ADDED = "появился"
REMOVED = "пропал"
CHANGED = "изменился"


def canonical_hash(value) -> str:
    """SHA-256 от JSON с отсортированными ключами и без лишних пробелов."""
    text = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _host(url: str | None) -> str:
    if not url:
        return ""
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def server_parts(server: ServerConfig) -> dict[str, Part]:
    # Как и на этапе 2, аргументы и адрес целиком не храним: там бывают пути и токены.
    # Текстом остаются имя программы, хост и имена переменных, остальное только хешем.
    env_names = sorted(server.env)
    header_names = sorted(k.lower() for k in server.headers)
    return {
        "команда": Part(hash=canonical_hash(server.command), text=program_name(server.command or "")),
        "аргументы": Part(hash=canonical_hash(server.args), text=""),
        "адрес": Part(hash=canonical_hash(server.url), text=_host(server.url)),
        "переменные окружения (имена)": Part(hash=canonical_hash(env_names), text=", ".join(env_names)),
        "заголовки (имена)": Part(hash=canonical_hash(header_names), text=", ".join(header_names)),
    }


def tool_list_parts(tools: list) -> dict[str, Part]:
    parts = {}
    for tool in tools:
        name = str(tool.get("name"))
        key = f"инструмент {name}"
        number = 2
        while key in parts:  # одинаковые имена тоже различаем
            key = f"инструмент {name} ({number})"
            number += 1
        description = tool.get("description")
        parts[key] = Part(hash=canonical_hash(tool),
                          text=description if isinstance(description, str) else "")
    return parts


def skill_parts(description: str, body: str) -> dict[str, Part]:
    return {
        "описание": Part(hash=canonical_hash(description), text=description),
        "текст скилла": Part(hash=canonical_hash(body), text=""),
    }


def diff_parts(old: dict, new: dict) -> list[dict]:
    """Что появилось, пропало или изменилось. На входе словари {подпись: {hash, text}}."""
    changes = []
    for key in sorted(set(old) | set(new)):
        before, after = old.get(key), new.get(key)
        if before is None:
            changes.append({"part": key, "change": ADDED, "old": "", "new": after["text"]})
        elif after is None:
            changes.append({"part": key, "change": REMOVED, "old": before["text"], "new": ""})
        elif before["hash"] != after["hash"]:
            changes.append({"part": key, "change": CHANGED, "old": before["text"], "new": after["text"]})
    return changes


def describe_changes(changes: list[dict], limit: int = 5) -> str:
    """Коротко для истории: «изменился инструмент read_file; появился инструмент upload»."""
    if not changes:
        return "Отличий по частям нет (изменилась версия правил или форма записи)."
    items = [f"{c['change']}: {c['part']}" for c in changes[:limit]]
    if len(changes) > limit:
        items.append(f"и ещё {len(changes) - limit}")
    return "Изменения: " + "; ".join(items) + "."
