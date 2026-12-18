"""Чтение collector/paths.yaml: какие файлы и папки смотреть на этом компьютере.

Здесь только превращаем шаблоны путей в настоящие пути. Файлы не читаются.
"""

import os
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent
DEFAULT_PATHS_FILE = ROOT / "paths.yaml"
FORMATS = ("mcp_json", "claude_json", "skills_dir")


class PathsError(Exception):
    """paths.yaml заполнен неправильно."""


@dataclass
class Target:
    program: str
    what: str
    format: str
    pattern: str  # путь после подстановок, может содержать *
    anchor: Path  # папка, за пределы которой нельзя уходить по ссылкам
    verified: bool = True


def paths_file() -> Path:
    """Файл можно подменить переменной MCP_CHECK_PATHS (так делают тесты)."""
    return Path(os.environ.get("MCP_CHECK_PATHS", DEFAULT_PATHS_FILE))


def platform_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def substitutions(env: dict, home: Path) -> dict[str, str]:
    claude_dir = env.get("CLAUDE_CONFIG_DIR")
    return {
        "{home}": str(home),
        "{appdata}": env.get("APPDATA") or str(home / "AppData" / "Roaming"),
        "{xdg_config}": env.get("XDG_CONFIG_HOME") or str(home / ".config"),
        "{claude_dir}": claude_dir or str(home / ".claude"),
        "{claude_json}": str(Path(claude_dir) / ".claude.json") if claude_dir else str(home / ".claude.json"),
        "{copilot_home}": env.get("COPILOT_HOME") or str(home / ".copilot"),
    }


def _expand(template: str, subs: dict[str, str], fmt: str) -> tuple[str, Path]:
    """Подставить значения. Вернёт путь и «якорь»: папку, внутри которой должен остаться файл."""
    anchor = None
    for token, value in subs.items():
        if template.startswith(token):
            anchor = Path(value)
            if token == "{claude_json}":
                anchor = Path(value).parent  # якорь для файла: его папка
            break
    for token, value in subs.items():
        template = template.replace(token, value)
    if "{" in template:
        raise PathsError(f"Неизвестная подстановка в пути {template}")
    path = Path(template)
    if not (path.is_absolute() or template.startswith("/")):  # /etc/... для macOS и Linux
        raise PathsError(f"Путь {template} должен быть полным.")
    if anchor is None:
        # Путь без подстановки: якорь сама папка скиллов или папка, где лежит файл.
        before_star = Path(template.split("*", 1)[0])
        anchor = before_star if fmt == "skills_dir" and "*" not in template else before_star.parent
    return str(path), anchor


def load_targets(config: Path | None = None, os_name: str | None = None,
                 env: dict | None = None, home: Path | None = None) -> tuple[list[Target], list[str]]:
    """Список мест для этого компьютера и предупреждения (например, нет папки проекта)."""
    config = Path(config) if config else paths_file()
    os_name = os_name or platform_name()
    env = dict(os.environ) if env is None else env
    home = home or Path.home()
    try:
        data = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as error:
        raise PathsError(f"Не удалось прочитать {config}: {error}") from None
    if not isinstance(data, dict):
        raise PathsError(f"{config}: ожидается словарь с разделами global, projects, project_files.")

    subs = substitutions(env, home)
    targets, warnings = [], []

    for item in data.get("global") or []:
        fmt = item.get("format")
        if fmt not in FORMATS:
            raise PathsError(f"{config}: у записи {item.get('program')} неизвестный format {fmt}")
        for template in item.get(os_name) or item.get("all") or []:
            pattern, anchor = _expand(str(template), subs, fmt)
            targets.append(Target(item["program"], item.get("what", ""), fmt, pattern, anchor,
                                  bool(item.get("verified", True))))

    if not data.get("projects"):
        warnings.append("Папки проектов не указаны: впишите их в collector/paths.yaml, раздел projects.")
    for project in data.get("projects") or []:
        project_dir = Path(os.path.expandvars(str(project))).expanduser()
        if not project_dir.is_absolute():
            warnings.append(f"Папка проекта {project} указана не полным путём и пропущена.")
            continue
        if not project_dir.is_dir():
            warnings.append(f"Папки проекта {project_dir} нет.")
            continue
        for item in data.get("project_files") or []:
            fmt = item.get("format")
            if fmt not in FORMATS:
                raise PathsError(f"{config}: в project_files неизвестный format {fmt}")
            targets.append(Target(item["program"], item.get("what", ""), fmt,
                                  str(project_dir / item["path"]), project_dir))
    return targets, warnings
