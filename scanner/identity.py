"""«Отпечаток» объекта: по нему реестр понимает, что объект точно такой же.

Для скилла отпечаток это хеш файла. Для списка инструментов (с этапа 3) это хеш
содержимого JSON: порядок ключей и пробелы на него не влияют.
Для сервера из конфига в отпечаток входят команда, аргументы (там пакет,
версия и папки), адрес и имена переменных окружения и заголовков.
Имя сервера в отпечаток не входит: его придумывает автор файла.
Значения переменных тоже не входят: там секреты, и они могут меняться.
Сам канонический текст никуда не сохраняется, только его SHA-256.
"""

import hashlib
import json
from urllib.parse import urlsplit

from scanner.models import Identity
from scanner.parsers import ServerConfig
from scanner.rules import (
    EXACT_VERSION_RE,
    NPX_VALUE_FLAGS,
    UVX_VALUE_FLAGS,
    _package_args,
    command_chains,
    docker_image_pinned,
    docker_run_parts,
    program_name,
)


def file_identity(sha256: str) -> Identity:
    return Identity(fingerprint=sha256, exact=True)


def _npm_source(spec: str):
    at = spec.rfind("@")
    if at > 0:
        name, version = spec[:at], spec[at + 1:]
        return f"npm:{name}", version, bool(EXACT_VERSION_RE.fullmatch(version))
    return f"npm:{spec}", None, False


def _py_source(spec: str):
    if "==" in spec:
        name, version = spec.split("==", 1)
        return f"pypi:{name}", version, "*" not in version
    if "@" in spec and "://" not in spec:
        name, version = spec.rsplit("@", 1)
        return f"pypi:{name}", version, version not in ("latest", "")
    return f"pypi:{spec}", None, False


def _docker_source(image: str):
    if "@" in image:
        name, digest = image.split("@", 1)
        return f"docker:{name}", digest, docker_image_pinned(image)
    last = image.rsplit("/", 1)[-1]
    if ":" in last:
        name, tag = image.rsplit(":", 1)
        return f"docker:{name}", tag, docker_image_pinned(image)
    return f"docker:{image}", None, False


def _source_and_version(server: ServerConfig):
    """Откуда берётся код сервера и какая версия. Возвращает (источник, версия, закреплена ли)."""
    if server.url:
        try:
            host = urlsplit(server.url).hostname or server.url
        except ValueError:
            host = server.url
        return f"url:{host}", None, False  # удалённый сервер может поменяться в любой момент

    for chain in command_chains(server):
        prog = program_name(chain[0][0])
        if prog in ("npx", "bunx"):
            packages = _package_args(chain[1:], NPX_VALUE_FLAGS, {"-p", "--package"})
            if packages:
                return _npm_source(packages[0][0])
        if prog == "uvx":
            packages = _package_args(chain[1:], UVX_VALUE_FLAGS, {"--from"})
            if packages:
                return _py_source(packages[0][0])
        if prog in ("docker", "podman"):
            image, _ = docker_run_parts(chain)
            if image:
                return _docker_source(image[0])
    return f"command:{program_name(server.command or '')}", None, False


def server_identity(server: ServerConfig) -> Identity:
    canonical = {
        "command": server.command,
        "args": server.args,
        "env_names": sorted(server.env),
        "url": server.url,
        "header_names": sorted(k.lower() for k in server.headers),
    }
    text = json.dumps(canonical, sort_keys=True, ensure_ascii=False)
    source, version, pinned = _source_and_version(server)
    return Identity(
        fingerprint=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        source=source,
        version=version,
        exact=pinned,
    )
