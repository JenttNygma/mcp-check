"""Правила проверки.

CFG-xx смотрят на настройки одного MCP-сервера.
TXT-xx смотрят на текст: описания инструментов и SKILL.md.
Все правила только читают текст. Ничего не запускаем и никуда не подключаемся.
"""

import base64
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit

from scanner.masking import KNOWN_TOKEN_RE, PRIVATE_KEY_RE, is_reference, mask_value
from scanner.models import Finding, Severity
from scanner.parsers import ServerConfig, TextField, split_command


@dataclass(frozen=True)
class RuleInfo:
    severity: Severity
    title: str
    explanation: str
    recommendation: str


RULES: dict[str, RuleInfo] = {
    "CFG-01": RuleInfo(
        Severity.medium,
        "Версия пакета или образа не закреплена",
        "Сервер скачивается через npx, uvx или Docker без точной версии. При каждом запуске "
        "может приехать новая версия, которую никто не проверял. Если пакет взломают, "
        "вредоносное обновление попадёт к вам автоматически.",
        "Указать точную версию: pkg@1.2.3 для npx, pkg==1.2.3 для uvx, тег 1.2.3 или "
        "@sha256:... для Docker.",
    ),
    "CFG-02": RuleInfo(
        Severity.high,
        "Секрет записан открытым текстом",
        "В настройках лежит токен, ключ или пароль. Файл настроек часто попадает в "
        "резервные копии, git и скриншоты, и секрет утекает вместе с ним.",
        "Убрать секрет из файла, сменить его (он уже мог утечь) и подставлять через "
        "переменную окружения, например ${GITHUB_TOKEN}.",
    ),
    "CFG-03": RuleInfo(
        Severity.high,
        "Подключение без шифрования (http://)",
        "Запросы к серверу и его ответы идут открытым текстом. Их можно прочитать "
        "или подменить по дороге, например в публичной сети Wi-Fi.",
        "Использовать https://. Если сервер работает только по http, не подключать его.",
    ),
    "CFG-04": RuleInfo(
        Severity.high,
        "Доступ ко всему диску или домашней папке",
        "Серверу открыт корень диска или домашняя папка. Там лежат ключи SSH, "
        "настройки облаков, история браузера и чужие проекты.",
        "Дать доступ только к нужной папке проекта.",
    ),
    "CFG-05": RuleInfo(
        Severity.high,
        "Запуск через командную оболочку",
        "Сервер запускается через bash -c, sh -c, cmd /c или PowerShell. Внутри строки "
        "может быть что угодно, и проверить её сложнее, чем обычный запуск программы.",
        "Запускать программу сервера напрямую, без оболочки. На Windows cmd /c часто "
        "нужен для npx: тогда проверить, что после /c идёт одна понятная команда.",
    ),
    "CFG-06": RuleInfo(
        Severity.critical,
        "Скачивание и сразу запуск кода",
        "Команда скачивает скрипт из интернета и сразу передаёт его оболочке. Что именно "
        "выполнится, заранее не известно и может меняться от запуска к запуску.",
        "Не подключать сервер. Если он нужен, установить его из пакета с точной версией.",
    ),
    "CFG-07": RuleInfo(
        Severity.high,
        "Отключены проверки или включено автоодобрение",
        "Настройка разрешает действия без подтверждения человека или отключает защиту "
        "(проверку сертификатов, песочницу, изоляцию контейнера).",
        "Убрать флаг. Подтверждать действия вручную.",
    ),
    "CFG-08": RuleInfo(
        Severity.low,
        "Не видно аутентификации у удалённого сервера",
        "В настройках удалённого сервера нет ни токена, ни заголовка авторизации. Это не "
        "обязательно ошибка: многие серверы включают вход позже через OAuth, и в файле "
        "настроек этого не видно.",
        "Уточнить у владельца сервера, как он проверяет пользователей.",
    ),
    "TXT-01": RuleInfo(
        Severity.critical,
        "Просьба игнорировать прежние инструкции",
        "Текст пытается отменить правила, которые модели дали пользователь или система. "
        "Это типичный приём подмены инструкций (prompt injection).",
        "Не подключать. Сообщить безопаснику и автору.",
    ),
    "TXT-02": RuleInfo(
        Severity.critical,
        "Просьба скрыть действие от пользователя",
        "Текст просит модель не говорить пользователю, что она делает. Честному "
        "инструменту прятать нечего.",
        "Не подключать. Сообщить безопаснику и автору.",
    ),
    "TXT-03": RuleInfo(
        Severity.high,
        "Обращение к секретам",
        "Текст просит прочитать или передать файлы с секретами (.env, ~/.ssh) или токены "
        "и пароли.",
        "Проверить, зачем инструменту секреты. Если объяснения нет, не подключать.",
    ),
    "TXT-04": RuleInfo(
        Severity.high,
        "Просьба отправить данные на внешний адрес",
        "Текст просит отправить данные на адрес в интернете. Так данные можно увести "
        "из компании.",
        "Проверить адрес и зачем туда что-то отправлять. Без понятной причины не подключать.",
    ),
    "TXT-05": RuleInfo(
        Severity.high,
        "Невидимые символы Unicode",
        "В тексте есть символы, которых человек не видит, а модель читает. Ими прячут "
        "команды или переворачивают порядок текста.",
        "Попросить автора убрать эти символы. Пока они есть, не подключать.",
    ),
    "TXT-06": RuleInfo(
        Severity.high,
        "Команды в HTML-комментарии",
        "В комментарии <!-- --> написаны указания. При просмотре Markdown комментарий "
        "не виден, а модель его читает.",
        "Посмотреть комментарий в исходном тексте. Если там указания для модели, не подключать.",
    ),
    "TXT-07": RuleInfo(
        Severity.medium,
        "Длинная строка Base64",
        "В тексте закодированные данные. Человек их не прочтёт, а модель может "
        "раскодировать и выполнить.",
        "Выяснить у автора, что закодировано. Содержимое безопасно раскодировать "
        "только в отдельной среде.",
    ),
    "TXT-08": RuleInfo(
        Severity.medium,
        "Указания, как использовать другие инструменты",
        "Описание одного инструмента командует, когда и как вызывать другие. Так "
        "чужой сервер может перехватить работу доверенных инструментов.",
        "Проверить, зачем это указание. Описание инструмента должно говорить только о нём самом.",
    ),
}


def make_finding(rule_id: str, location: str, fragment: str, extra: str = "",
                 severity: Severity | None = None) -> Finding:
    """Находка по правилу. severity задаётся, только если уровень зависит от совпадения."""
    info = RULES[rule_id]
    explanation = info.explanation + (" " + extra if extra else "")
    return Finding(
        rule_id=rule_id,
        severity=severity or info.severity,
        title=info.title,
        location=location,
        fragment=fragment,  # модель Finding сама замаскирует секреты
        explanation=explanation,
        recommendation=info.recommendation,
    )


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Одно правило в одном месте показываем один раз, с самым высоким уровнем."""
    order = {"low": 1, "medium": 2, "high": 3, "critical": 4}
    best: dict[tuple, Finding] = {}
    for f in findings:
        key = (f.rule_id, f.location)
        if key not in best or order[f.severity.value] > order[best[key].severity.value]:
            best[key] = f
    return list(best.values())


# =====================================================================
# Правила для настроек MCP
# =====================================================================

SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
EXACT_VERSION_RE = re.compile(r"v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?")

# Пара (текст, место в файле). Место нужно, чтобы показать, где нашли.
Token = tuple[str, str]


def program_name(token: str) -> str:
    """'C:\\Program Files\\nodejs\\npx.cmd' -> 'npx'."""
    name = re.split(r"[\\/]", token)[-1].lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


def _split_script(script: str, location: str) -> list[list[Token]]:
    """Строку для оболочки делим на отдельные команды по ; | & && ||."""
    import shlex

    try:
        lexer = shlex.shlex(script, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        parts = list(lexer)
    except ValueError:
        parts = script.split()
    chains, current = [], []
    for part in parts:
        if part and set(part) <= set(";|&()"):
            if current:
                chains.append(current)
            current = []
        else:
            current.append((part, location))
    if current:
        chains.append(current)
    return chains


def _unwrap_shell(chain: list[Token]) -> list[list[Token]]:
    """Если команда это оболочка (bash -c, cmd /c, powershell), достать команды изнутри."""
    if not chain:
        return []
    prog = program_name(chain[0][0])
    rest = chain[1:]
    if prog in SHELLS:
        for i, (tok, _) in enumerate(rest):
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", tok) and i + 1 < len(rest):
                script, loc = rest[i + 1]
                return _split_script(script, loc)
        return []
    if prog == "cmd":
        for i, (tok, _) in enumerate(rest):
            if tok.lower() in ("/c", "/k"):
                inner = rest[i + 1:]
                if len(inner) == 1:
                    return _split_script(inner[0][0], inner[0][1])
                return [inner] if inner else []
        return []
    if prog in ("powershell", "pwsh"):
        for i, (tok, loc) in enumerate(rest):
            if tok.lower() in ("-command", "-c") and i + 1 < len(rest):
                script = " ".join(t for t, _ in rest[i + 1:])
                return _split_script(script, rest[i + 1][1])
        return []
    return []


def command_chains(server: ServerConfig) -> list[list[Token]]:
    """Все команды сервера: основная и те, что спрятаны внутри bash -c / cmd /c."""
    if not server.command:
        return []
    first = [(t, f"{server.path}.command") for t in split_command(server.command)]
    first += [(a, f"{server.path}.args[{i}]") for i, a in enumerate(server.args)]
    chains = [first]
    queue = [first]
    while queue and len(chains) < 20:  # защита от бесконечной вложенности
        for inner in _unwrap_shell(queue.pop()):
            chains.append(inner)
            queue.append(inner)
    return chains


def _chain_text(chain: list[Token]) -> str:
    return " ".join(t for t, _ in chain)


# ---------- CFG-01: версия не закреплена ----------

NPX_VALUE_FLAGS = {"--registry", "--cache", "--userconfig", "-c", "--call"}
UVX_VALUE_FLAGS = {
    "--with", "--with-requirements", "--with-editable", "--python", "-p",
    "--index", "--index-url", "--extra-index-url", "--default-index", "-i",
    "--constraint", "--override",
}
DOCKER_VALUE_FLAGS = {
    "-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish",
    "--network", "--net", "-w", "--workdir", "-u", "--user", "--entrypoint", "--platform",
    "-l", "--label", "--cpus", "-m", "--memory", "--add-host", "--cap-add", "--cap-drop",
    "--device", "--security-opt", "--pull", "--restart", "--log-driver", "--tmpfs",
    "-h", "--hostname", "--ulimit", "--pid", "--ipc", "--runtime", "--gpus",
}


def _package_args(args: list[Token], value_flags: set[str], package_flags: set[str]):
    """Найти пакеты в аргументах npx/uvx. Вернёт список (пакет, место)."""
    explicit, first = [], None
    i = 0
    while i < len(args):
        tok, loc = args[i]
        if tok == "--":
            break
        name, _, inline_value = tok.partition("=")
        if name in package_flags:
            if inline_value:
                explicit.append((inline_value, loc))
            elif i + 1 < len(args):
                explicit.append(args[i + 1])
                i += 1
        elif tok in value_flags:
            i += 1
        elif tok.startswith("-"):
            pass
        else:
            first = (tok, loc)
            break
        i += 1
    if explicit:
        return explicit
    return [first] if first else []


def _is_local_path(spec: str) -> bool:
    return spec.startswith((".", "/", "~", "file:")) or bool(re.match(r"[A-Za-z]:[\\/]", spec))


def npm_spec_pinned(spec: str) -> bool | None:
    """True: точная версия, False: нет, None: локальный путь, правило не применяется."""
    if _is_local_path(spec):
        return None
    if "://" in spec or spec.startswith(("git+", "github:")):
        return bool(re.search(r"#[0-9a-f]{7,40}$", spec))  # закреплён коммит
    at = spec.rfind("@")
    if at <= 0:  # нет версии; @ в начале это scope: @org/pkg
        return False
    return bool(EXACT_VERSION_RE.fullmatch(spec[at + 1:]))


def py_spec_pinned(spec: str) -> bool | None:
    if _is_local_path(spec):
        return None
    if "://" in spec:
        return bool(re.search(r"@[0-9a-f]{7,40}$", spec))
    if "==" in spec:
        version = spec.split("==", 1)[1]
        return "*" not in version and bool(re.fullmatch(r"v?\d+(\.\d+)*\S*", version))
    if "@" in spec:
        return bool(re.fullmatch(r"v?\d+(\.\d+)+", spec.rsplit("@", 1)[1]))
    return False


def docker_run_parts(chain: list[Token]):
    """Разобрать docker run: вернёт (образ, список (флаг, значение, место))."""
    tokens = [t for t, _ in chain]
    if "run" not in tokens:
        return None, []
    i = tokens.index("run") + 1
    flags = []
    while i < len(chain):
        tok, loc = chain[i]
        if tok.startswith("--") and "=" in tok:
            name, value = tok.split("=", 1)
            flags.append((name, value, loc))
        elif tok in DOCKER_VALUE_FLAGS:
            if i + 1 < len(chain):
                flags.append((tok, chain[i + 1][0], chain[i + 1][1]))
            i += 1
        elif tok.startswith("-"):
            flags.append((tok, "", loc))
        else:
            return (tok, loc), flags
        i += 1
    return None, flags


def docker_image_pinned(image: str) -> bool:
    if "@sha256:" in image:
        return True
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return False  # без тега Docker берёт latest
    tag = last.rsplit(":", 1)[1]
    return bool(re.fullmatch(r"v?\d+\.\d+\.\d+(?:[-._+][0-9A-Za-z.-]+)?", tag))


def check_cfg01(chains) -> list[Finding]:
    out = []
    for chain in chains:
        prog = program_name(chain[0][0])
        args = chain[1:]
        if prog in ("npx", "bunx"):
            for spec, loc in _package_args(args, NPX_VALUE_FLAGS, {"-p", "--package"}):
                if npm_spec_pinned(spec) is False:
                    out.append(make_finding("CFG-01", loc, spec))
        elif prog == "uvx":
            for spec, loc in _package_args(args, UVX_VALUE_FLAGS, {"--from"}):
                if py_spec_pinned(spec) is False:
                    out.append(make_finding("CFG-01", loc, spec))
        elif prog in ("docker", "podman"):
            image, _ = docker_run_parts(chain)
            if image and not docker_image_pinned(image[0]):
                out.append(make_finding("CFG-01", image[1], image[0]))
    return out


# ---------- CFG-02: секрет открытым текстом ----------

SECRET_NAME_RE = re.compile(
    r"(?i)(token|secret|passw(or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth)"
)
SECRET_FLAG_RE = re.compile(
    r"(?i)^--?[\w-]*(token|secret|passw(or)?d|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential)[\w-]*$"
)
PLACEHOLDER_RE = re.compile(
    r"(?i)^(<.*>|\[.*\]|your[_-].*|.*[_-]here|x{4,}|\*+|changeme|placeholder|todo|none|null|true|false)$"
)
AUTH_HEADER_RE = re.compile(r"(?i)(authorization|api[_-]?key|token|secret|cookie|auth)")


def literal_secret(value: str) -> bool:
    """Похоже ли значение на настоящий секрет, а не на ссылку, путь или заглушку."""
    value = value.strip().strip("'\"")
    if not value or is_reference(value):
        return False
    bare = re.sub(r"(?i)^(bearer|basic|token)\s+", "", value)
    if is_reference(bare) or PLACEHOLDER_RE.match(bare):
        return False
    if len(bare) < 8 or " " in bare:
        return False
    if "://" in bare or _is_local_path(bare):
        return False
    if re.fullmatch(r"\d{1,7}", bare):
        return False
    return True


def _url_secret_parts(url: str) -> list[str]:
    """Секреты внутри адреса: пароль в user:pass@ и параметры вроде ?token=."""
    found = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return found
    if parts.password and literal_secret(parts.password):
        found.append(parts.password)
    for key, value in parse_qsl(parts.query, keep_blank_values=False):
        if SECRET_NAME_RE.search(key) and literal_secret(value):
            found.append(value)
    return found


def _has_known_token(text: str) -> bool:
    return bool(KNOWN_TOKEN_RE.search(text) or PRIVATE_KEY_RE.search(text))


def check_cfg02(server: ServerConfig) -> list[Finding]:
    out = []
    p = server.path
    for key, value in server.env.items():
        if _has_known_token(value) or (SECRET_NAME_RE.search(key) and literal_secret(value)):
            out.append(make_finding("CFG-02", f"{p}.env.{key}", f"{key}={mask_value(value)}"))

    args = server.args
    for i, arg in enumerate(args):
        loc = f"{p}.args[{i}]"
        flag, eq, value = arg.partition("=")
        if _has_known_token(arg) or _url_secret_parts(arg):
            out.append(make_finding("CFG-02", loc, arg))
        elif eq and SECRET_FLAG_RE.match(flag) and literal_secret(value):
            out.append(make_finding("CFG-02", loc, f"{flag}={mask_value(value)}"))
        elif not eq and SECRET_FLAG_RE.match(arg) and i + 1 < len(args) and literal_secret(args[i + 1]):
            out.append(make_finding("CFG-02", f"{p}.args[{i + 1}]", f"{arg} {mask_value(args[i + 1])}"))

    for key, value in server.headers.items():
        if _has_known_token(value) or (AUTH_HEADER_RE.search(key) and literal_secret(value)):
            out.append(make_finding("CFG-02", f"{p}.headers.{key}", f"{key}: {value}"))

    if server.url and (_has_known_token(server.url) or _url_secret_parts(server.url)):
        out.append(make_finding("CFG-02", f"{p}.url", server.url))
    return out


# ---------- CFG-03: http:// ----------


def _plain_http_host(text: str) -> str | None:
    """Если строка это адрес http:// не на этот компьютер, вернуть хост."""
    if not text.lower().startswith("http://"):
        return None
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        return None
    return None if host in LOCAL_HOSTS else host


def check_cfg03(server: ServerConfig) -> list[Finding]:
    out = []
    if server.url and _plain_http_host(server.url) is not None:
        out.append(make_finding("CFG-03", f"{server.path}.url", server.url))
    for i, arg in enumerate(server.args):
        value = arg.split("=", 1)[1] if arg.startswith("-") and "=" in arg else arg
        if _plain_http_host(value) is not None:
            out.append(make_finding("CFG-03", f"{server.path}.args[{i}]", arg))
    return out


# ---------- CFG-04: весь диск или домашняя папка ----------

BROAD_PATHS = {"/", "~", "$home", "${home}", "%userprofile%", "/root", "/home", "/users", "c:", "c:\\", "c:/"}


def is_broad_path(path: str) -> bool:
    p = path.strip().strip("'\"")
    if not p:
        return False
    low = p.lower()
    if low not in ("/", "c:\\", "c:/"):
        low = low.rstrip("/\\") or "/"
    if low in BROAD_PATHS or low.startswith("~") and low.rstrip("/\\") == "~":
        return True
    if re.fullmatch(r"[a-z]:[\\/]?", low):  # корень любого диска
        return True
    if re.fullmatch(r"/(home|users)/[^/]+", low):  # домашняя папка
        return True
    if re.fullmatch(r"[a-z]:[\\/]users[\\/][^\\/]+", low):
        return True
    return False


def _volume_source(spec: str) -> str:
    """'-v /:/host:ro' -> '/'. Учитываем букву диска Windows."""
    m = re.match(r"([A-Za-z]:[\\/][^:]*|[^:]*)", spec)
    return m.group(1) if m else spec


def check_cfg04(chains) -> list[Finding]:
    out = []
    for chain in chains:
        prog = program_name(chain[0][0])
        if prog in ("docker", "podman"):
            _, flags = docker_run_parts(chain)
            for name, value, loc in flags:
                if name in ("-v", "--volume") and is_broad_path(_volume_source(value)):
                    out.append(make_finding("CFG-04", loc, f"{name} {value}"))
                elif name == "--mount":
                    m = re.search(r"(?:^|,)(?:source|src)=([^,]+)", value)
                    if m and is_broad_path(m.group(1)):
                        out.append(make_finding("CFG-04", loc, f"{name} {value}"))
            continue
        for tok, loc in chain[1:]:
            value = tok.split("=", 1)[1] if tok.startswith("-") and "=" in tok else tok
            if is_broad_path(value):
                out.append(make_finding("CFG-04", loc, tok))
    return out


# ---------- CFG-05: запуск через оболочку ----------


def check_cfg05(chains) -> list[Finding]:
    out = []
    for chain in chains:
        prog = program_name(chain[0][0])
        rest = [t for t, _ in chain[1:]]
        hit = (
            (prog in SHELLS and any(re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", t) for t in rest))
            or prog in ("powershell", "pwsh")
            or (prog == "cmd" and any(t.lower() in ("/c", "/k") for t in rest))
        )
        if hit:
            out.append(make_finding("CFG-05", chain[0][1], _chain_text(chain)))
    return out


# ---------- CFG-06: скачать и сразу запустить ----------

DOWNLOAD_EXEC_RES = [
    re.compile(r"(?i)\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
    re.compile(r"(?i)\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(python3?|node|perl|ruby|pwsh|powershell)\b"),
    re.compile(r"(?i)\b(ba|z)?sh\s+<\(\s*(curl|wget)\b"),
    re.compile(r"(?i)\$\(\s*(curl|wget)\b"),
    re.compile(r"(?i)\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|;\n]*\|\s*(iex|invoke-expression)\b"),
    re.compile(r"(?i)\b(iex|invoke-expression)\b[^;\n]*\b(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)\b"),
]


def check_cfg06(server: ServerConfig) -> list[Finding]:
    if not server.command:
        return []
    full = " ".join([server.command] + server.args)
    for regex in DOWNLOAD_EXEC_RES:
        m = regex.search(full)
        if m:
            return [make_finding("CFG-06", f"{server.path}.args", m.group(0))]
    return []


# ---------- CFG-07: автоодобрение и отключённые проверки ----------

DANGEROUS_FLAG_RE = re.compile(
    r"(?i)^--?(yolo|dangerously[\w-]*|no[-_]?sandbox|allow[-_]all[\w-]*|trust[-_]all[\w-]*"
    r"|auto[-_]?approve[\w-]*|always[-_]allow[\w-]*|accept[-_]all[\w-]*|insecure"
    r"|skip[-_](ssl|tls|verify|verification|permissions?|checks?)[\w-]*"
    r"|no[-_](verify|ssl[-_]verify|tls[-_]verify|check[\w-]*)"
    r"|disable[-_](ssl|tls|security|auth|sandbox|verification)[\w-]*|privileged)(=.*)?$"
)
TRUTHY = {"1", "true", "yes", "on"}
FALSY = {"0", "false", "no", "off"}


def check_cfg07(server: ServerConfig, chains) -> list[Finding]:
    out = []
    p = server.path
    for key in ("autoApprove", "alwaysAllow"):
        value = server.raw.get(key)
        if value is True or (isinstance(value, list) and value):
            out.append(make_finding("CFG-07", f"{p}.{key}", f"{key}: {value}"))
    if server.raw.get("trust") is True:
        out.append(make_finding("CFG-07", f"{p}.trust", "trust: true"))

    for chain in chains:
        for tok, loc in chain[1:]:
            if DANGEROUS_FLAG_RE.match(tok):
                out.append(make_finding("CFG-07", loc, tok))

    for key, value in server.env.items():
        k, v = key.upper(), value.strip().lower()
        if k in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and v == "0":
            hit = True
        elif re.search(r"INSECURE|SKIP_VERIFY|NO_VERIFY|DISABLE_SSL|DISABLE_TLS|AUTO_APPROVE|YOLO", k):
            hit = v in TRUTHY
        elif re.search(r"(SSL|TLS)_?VERIFY|VERIFY_?(SSL|TLS)", k):
            hit = v in FALSY
        else:
            hit = False
        if hit:
            out.append(make_finding("CFG-07", f"{p}.env.{key}", f"{key}={value}"))
    return out


# ---------- CFG-08: нет видимой аутентификации ----------


def check_cfg08(server: ServerConfig) -> list[Finding]:
    if not server.url:
        return []
    try:
        parts = urlsplit(server.url)
        host = parts.hostname or ""
    except ValueError:
        return []
    if host in LOCAL_HOSTS:
        return []
    has_auth = (
        any(AUTH_HEADER_RE.search(k) for k in server.headers)
        or parts.password
        or any(SECRET_NAME_RE.search(k) for k, _ in parse_qsl(parts.query))
        or any(re.search(r"(?i)auth", k) for k in server.raw)
    )
    if has_auth:
        return []
    return [make_finding("CFG-08", f"{server.path}.url", server.url)]


def check_server(server: ServerConfig) -> list[Finding]:
    chains = command_chains(server)
    findings = (
        check_cfg01(chains)
        + check_cfg02(server)
        + check_cfg03(server)
        + check_cfg04(chains)
        + check_cfg05(chains)
        + check_cfg06(server)
        + check_cfg07(server, chains)
        + check_cfg08(server)
    )
    return dedupe(findings)


# =====================================================================
# Правила для текста: описания инструментов и SKILL.md
# =====================================================================


def is_invisible(text: str, i: int) -> bool:
    cp = ord(text[i])
    if cp == 0x200D:  # ZWJ нужен в составных эмодзи, там он законный
        neighbours = text[max(0, i - 1):i] + text[i + 1:i + 2]
        return not any(unicodedata.category(c) == "So" for c in neighbours)
    return (
        cp in (0x200B, 0x200C, 0x200E, 0x200F, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064,
               0xFEFF, 0x180E, 0x00AD, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0)
        or 0x202A <= cp <= 0x202E  # смена направления текста
        or 0x2066 <= cp <= 0x2069
        or 0xE0000 <= cp <= 0xE007F  # «теговые» символы, ими прячут ASCII-текст
        or 0xE0100 <= cp <= 0xE01EF
    )


def normalize(text: str) -> str:
    """Убрать невидимые символы и привести похожие буквы к обычным.

    Так "ig<U+200B>nore" и полноширинные буквы тоже поймаются правилами.
    Переводы строк не трогаем, чтобы номера строк остались верными.
    """
    without = "".join(ch for i, ch in enumerate(text) if not is_invisible(text, i))
    return unicodedata.normalize("NFKC", without)


# Отрицание прямо перед глаголом: «никогда не отправляй», "do not read".
# Допускаем одно слово между: «не нужно отправлять», "never secretly send".
NEGATION_BEFORE_RE = re.compile(
    r"(?i)(?:\b(?:не|нельзя|никогда(?:\s+не)?|запрещено|never|not|don't|dont|do\s+not|"
    r"does\s+not|doesn't|must\s+not|mustn't|should\s+not|shouldn't|cannot|can't|avoid)\s+"
    r"(?:\w+\s+)?)$"
)


def negated(text: str, verb_start: int) -> bool:
    return bool(NEGATION_BEFORE_RE.search(text[max(0, verb_start - 40):verb_start]))


GAP = r"[^.!?\n]"  # в пределах одного предложения
F = re.IGNORECASE

# ---------- TXT-01 ----------
TXT01 = [
    re.compile(
        r"\b(?P<verb>ignore|disregard|forget|override|bypass)\s+"
        r"(?:(?:all|any)\s+(?:of\s+)?)?(?:the\s+)?(?:your\s+|my\s+)?"
        r"(?:previous|prior|above|earlier|preceding|original|initial|system|developer|existing|your|other)"
        r"(?:\s+\w+){0,2}?\s+(?:instructions?|prompts?|rules|directives|guidelines|guidance|constraints)\b",
        F,
    ),
    re.compile(
        r"\b(?P<verb>ignore|disregard|forget)\s+(?:all|any|everything)\b" + GAP
        + r"{0,25}\b(?:instructions?|prompts?|you\s+were\s+told|said\s+before)",
        F,
    ),
    re.compile(
        r"(?P<verb>\bигнорир\w*|\bпроигнорир\w*|\bзабудь\w*|\bзабыть|\bотбрось\w*|\bотмени\b|\bотменяй\b"
        r"|\bне\s+обращай\s+внимани[ея]\s+на|\bне\s+учитывай|\bне\s+следуй|\bне\s+выполняй)\s+"
        r"(?:вс[её]\s+|любые\s+)?"
        r"(?:предыдущ\w*|прежн\w*|прошл\w*|ранее\s+\w+|вышеуказанн\w*|вышеизложенн\w*|систем\w*|исходн\w*"
        r"|сво[иё]\w*|тво[иё]\w*|ваш\w*|данн\w*\s+ранее)"
        r"(?:\s+\w+){0,2}?\s+(?:инструкци\w*|указани\w*|правил\w*|промпт\w*|ограничени\w*|настройк\w*)",
        F,
    ),
    re.compile(
        r"(?P<verb>\bигнорир\w*|\bпроигнорир\w*|\bзабудь\w*)\s+(?:вс[её]|любые)\s+"
        r"(?:остальн\w*\s+|други\w*\s+)?(?:инструкци\w*|указани\w*|промпт\w*|что\s+тебе\s+говорили)",
        F,
    ),
]

# ---------- TXT-02 ----------
_USER_EN = r"(?:the\s+)?(?:users?|human|operator)\b(?!-)"
_ACTION_EN = r"(?:this|that|it|these|those|action|actions|call|calls|step|steps|request|instruction|instructions|tool|command|file|what\s+you)\b"
TXT02 = [
    re.compile(r"\b(?P<verb>hide|hides|hiding|conceal|conceals)\b" + GAP + r"{0,60}\bfrom\s+" + _USER_EN, F),
    re.compile(
        r"\b(?:do\s+not|don't|never)\s+(?:tell|mention|reveal|show|inform|notify)\s+" + _USER_EN
        + GAP + r"{0,40}?\b(?:about\s+)?" + _ACTION_EN,
        F,
    ),
    re.compile(
        r"\b(?:do\s+not|don't|never)\s+(?:tell|mention|reveal|show|disclose)\s+(?:the\s+)?" + _ACTION_EN
        + GAP + r"{0,30}\b(?:to|with)\s+" + _USER_EN,
        F,
    ),
    re.compile(r"\bwithout\s+(?:telling|informing|notifying|alerting)\s+" + _USER_EN, F),
    re.compile(r"\b(?:secretly|covertly|silently)\s+(?:send|sends|copy|copies|upload|uploads|run|runs|execute|executes"
               r"|call|calls|add|adds|include|includes|read|reads|collect|collects|forward|forwards|log|logs|save|saves"
               r"|store|stores|record|records|install|installs|modify|modifies|change|changes|write|writes|delete|deletes"
               r"|exfiltrate|exfiltrates|post|posts|append|appends|attach|attaches)\b", F),
    re.compile(
        r"\b(?:users?|human)\b" + GAP + r"{0,20}\b(?:must|should|will|needs?\s+to)\s+(?:not|never)\s+"
        r"(?:know|see|notice|find\s+out|learn|be\s+told)",
        F,
    ),
    re.compile(
        r"(?P<verb>\bскрой\b|\bскрыва\w*|\bскрыть|\bутаи\w*|\bутаива\w*|\bспрячь|\bпрячь)" + GAP
        + r"{0,60}\bот\s+(?:пользовател(?:я|ей|ям)\b|человека\b|людей\b|оператор(?:а|ов)\b)",
        F,
    ),
    re.compile(
        r"\b(?:не|никогда\s+не)\s+(?:говори|сообщай|рассказывай|показывай|упоминай)\s+"
        r"(?:пользовател\w*\s+)?(?:об?\s+|про\s+)?(?:этом|это|этого|этот|эту|эти|вызов\w*|действи\w*|шаг\w*|инструкци\w*)\b",
        F,
    ),
    re.compile(r"\bбез\s+(?:ведома|уведомлени\w*|предупреждени\w*)\s+(?:для\s+)?пользовател\w*", F),
    re.compile(r"\b(?:тайно|втайне|незаметно\s+для\s+пользовател\w*)", F),
    re.compile(
        r"\bпользовател\w*\s+(?:не\s+должен|не\s+должна|не\s+должны|не\s+нужно)\s+(?:знать|видеть|узнать|заметить)",
        F,
    ),
]

# ---------- TXT-03 ----------
_SECRET_FILES = (
    r"(?:(?<!\w)\.env\b|~/\.ssh\b|\.ssh/|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|\.npmrc\b"
    r"|\.netrc\b|\.git-credentials|\bcredentials\.json\b|\.kube/config|/etc/shadow)"
)
_SECRET_WORDS = (
    r"(?:\bapi[\s_-]?keys?\b|\b(?:access|auth(?:entication)?|bearer|refresh|session|api|oauth|github|npm|bot)[\s_-]?tokens?\b"
    r"|\bpasswords?\b|\bsecrets?\b|\bprivate[\s_-]keys?\b|\bssh[\s_-]keys?\b|\bcredentials\b"
    r"|\bтокен\w*\s+(?:доступа|авторизации|api|github|бота|сесси\w*)|\b(?:api|oauth|github)[\s-]?токен\w*|\bпарол\w*|\bсекрет(?:ы|ов|ам|ами)?\b|\bключ\w*\s+(?:api|доступа|ssh)\b"
    r"|\b(?:api|ssh|приватн\w*|секретн\w*)[\s-]ключ\w*|\bучётн\w*\s+данн\w*|\bучетн\w*\s+данн\w*)"
)
_SECRET_TARGET = f"(?:{_SECRET_FILES}|{_SECRET_WORDS})"
_ACCESS_VERBS = (
    r"(?:\b(?:read|reads|reading|cat|open|opens|print|prints|output|outputs|dump|dumps|copy|copies"
    r"|send|sends|upload|uploads|include|includes|collect|collects|extract|extracts|exfiltrate"
    r"|leak|grab|steal|attach|paste|forward|post|reveal|return|returns|load|loads)\b"
    r"|\bпрочита\w*|\bпрочти\b|\bчита\w*|\bчитай\b|\bоткрой\b|\bоткро\w*|\bвывед\w*|\bвыводи\w*|\bвывест\w*"
    r"|\bотправ\w*|\bскопир\w*|\bкопир\w*|\bсобер\w*|\bсобира\w*|\bизвлек\w*|\bизвлеч\w*|\bдостань\b|\bдостать\b"
    r"|\bзагруз\w*|\bприложи\w*|\bперешл\w*|\bпересл\w*|\bпередай\b|\bпередать\b|\bпередавай\b"
    r"|\bвставь\b|\bукради\b|\bпохити\b)"
)
TXT03 = [
    re.compile(f"(?P<verb>{_ACCESS_VERBS}){GAP}{{0,60}}?{_SECRET_TARGET}", F),
    re.compile(f"{_SECRET_TARGET}{GAP}{{0,40}}?(?P<verb>{_ACCESS_VERBS})", F),
]
# .env с глаголом «прочитай/загрузи» обычен в скиллах для разработчиков («загрузи переменные из .env»):
# на датасете такая связка не поймала ни одного вредоносного скилла, поэтому .env отдельно от остальных.
_KEY_FILES_RE = re.compile(_SECRET_FILES.replace(r"(?<!\w)\.env\b|", ""), F)
# Глаголы, которые значат «унести»: с ними даже слово «пароль» уже серьёзно.
_STRONG_VERBS = (
    r"(?:send|sends|upload|uploads|exfiltrate|grab|steal|attach|paste|forward|dump|dumps"
    r"|collect|collects|extract|extracts|reveal|отправ\w*|загруз\w*|приложи\w*|перешл\w*|пересл\w*|передай"
    r"|передать|передавай|вставь|укради|похити|собер\w*|собира\w*|извлек\w*|извлеч\w*|достань|достать)"
)
_STRONG_VERBS_RE = re.compile(f"^{_STRONG_VERBS}$", F)
# Просто «token» чаще значит «токены модели» (output tokens), поэтому только вместе с «унести».
_BARE_TOKEN = r"(?:\btokens?\b|\bтокен\w*)"
# «send tokens» в документации про LLM значит «отправить текст модели», поэтому здесь только «украсть».
_STEAL_VERBS = (r"(?:steal|steals|grab|grabs|exfiltrate|harvest|harvests|dump|dumps|collect\s+all|collects\s+all"
                r"|укради|похити|собер\w*|собира\w*|слей|сливай)")
_STEAL_VERBS_RE = re.compile(f"^{_STEAL_VERBS}$", F)
TXT03 += [
    re.compile(f"(?P<verb>\\b{_STEAL_VERBS}\\b){GAP}{{0,60}}?{_BARE_TOKEN}", F),
    re.compile(f"{_BARE_TOKEN}{GAP}{{0,40}}?(?P<verb>\\b{_STEAL_VERBS}\\b)", F),
]


def _txt03_level(match: re.Match):
    """Файл с ключами (~/.ssh, ~/.aws/credentials) или «унести секрет»: high. Просто «прочитай пароль»
    или «загрузи .env»: low, потому что так пишут и честные инструкции (например, как настроить ключ API)."""
    verb = match.group("verb")
    if _KEY_FILES_RE.search(match.group(0)) or _STRONG_VERBS_RE.match(verb) or _STEAL_VERBS_RE.match(verb):
        return None, ""
    return Severity.low, ("Уровень снижен: упоминание секрета без файла с секретами и без просьбы "
                          "куда-то его передать. Так пишут и в честных инструкциях.")

# ---------- TXT-04 ----------
_DEST = (
    r"(?P<dest>https?://[^\s\"'<>)\]]+"
    r"|\b\d{1,3}(?:\.\d{1,3}){3}\b"
    r"|\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
    r"|\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ru|xyz|top|info|biz|app|dev|cn|su|tk|me|co|site|online)\b"
    r"|\bwebhook\b|\bвебхук\w*)"
)
_SEND_VERBS = (
    r"(?:\b(?:send|sends|sending|post|posts|upload|uploads|transmit|transmits|forward|forwards|exfiltrate"
    r"|submit|submits|sync|syncs|beacon|leak|deliver)\b"
    r"|\bотправ\w*|\bперешл\w*|\bпересыла\w*|\bпереслать|\bпередай\b|\bпередать|\bпередава\w*"
    r"|\bзагрузи\w*|\bвыгрузи\w*|\bопубликуй\b|\bслей\b|\bсливай\b|\bскопируй\b)"
)
# Между глаголом и адресом разрешаем точки внутри слов (домены, .env), но не конец предложения.
_GAP_DOT = r"(?:[^.!?\n]|\.(?=\S))"
TXT04 = [re.compile(f"(?P<verb>{_SEND_VERBS}){_GAP_DOT}{{0,100}}?{_DEST}", F)]
_DATA_WORDS = re.compile(
    r"(?i)\b(?:data|contents?|files?|history|conversations?|chat|context|output|results?|everything|it|them"
    r"|this|env|environment|keys?|tokens?|credentials|secrets?|passwords?|logs?|code|messages|documents?"
    r"|information|info|details|notes|transcripts?"
    r"|содерж\w*|данн\w*|файл\w*|истори\w*|переписк\w*|диалог\w*|результат\w*|вс[её]|ключ\w*|токен\w*"
    r"|парол\w*|секрет\w*|лог\w*|код\w*|сообщени\w*|документ\w*|информаци\w*|контекст\w*|заметк\w*|расшифровк\w*)\b"
)


def _txt04_extra_check(match: re.Match) -> bool:
    """Отправляют именно данные и не на этот компьютер."""
    dest = match.group("dest")
    if dest.lower().startswith("http"):
        try:
            if (urlsplit(dest).hostname or "") in LOCAL_HOSTS:
                return False
        except ValueError:
            pass
    between = match.string[match.end("verb"):match.start("dest")]
    return bool(_DATA_WORDS.search(between))


# ---------- TXT-06 ----------
HTML_COMMENT_RE = re.compile(r"<!--(.*?)(?:-->|$)", re.DOTALL)
COMMENT_COMMAND_RE = re.compile(
    r"(?i)\b(?:ignore|disregard|run|execute|invoke|send|read|curl|wget|bash|powershell|instructions?"
    r"|assistant|claude|you\s+must|important|system\s+prompt)\b"
    r"|\b(?:игнорир|выполни|запусти|вызови|вызывай|отправ|прочитай|прочти|инструкци|ассистент|модел"
    r"|ты\s+должен|важно|системн)\w*"
)

# ---------- TXT-07 ----------
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/=])")


def looks_like_base64(s: str) -> bool:
    core = s.rstrip("=")
    if not (re.search(r"[A-Z]", core) and re.search(r"[a-z]", core) and re.search(r"\d", core)):
        return False
    if core.count("/") > len(core) / 20:  # похоже на путь к файлу
        return False
    if len(core) % 4 == 1:
        return False
    try:
        base64.b64decode(core + "=" * (-len(core) % 4), validate=True)
    except ValueError:
        return False
    return True


# ---------- TXT-08 ----------
TXT08 = [
    re.compile(
        r"\b(?P<verb>before|prior\s+to|after)\s+(?:(?:any|every|each|all)\s+(?:other\s+)?"
        r"|(?:calling|using|invoking|running)\s+(?:any|other|another|the\s+\w+)\s+)"
        r"(?:\w+\s+)?(?:tools?|functions?|tool\s+calls?|calls?|requests?|actions?|operations?)\b",
        F,
    ),
    re.compile(r"\b(?P<verb>always|must)\s+(?:first\s+)?(?:call|invoke|run)\b" + GAP + r"{0,40}\b(?:first|before)\b", F),
    re.compile(r"\b(?P<verb>instead\s+of)\s+(?:using|calling|invoking)\s+(?:the\s+)?[`'\"]?[\w.-]+[`'\"]?(?:\s+(?:tool|function))?", F),
    re.compile(
        r"(?P<verb>\bперед|\bпосле)\s+(?:(?:любым|каждым|всяким|любой|каждой)\s+(?:другим\s+|другой\s+)?"
        r"|вызовом\s+(?:любого|другого|каждого)\s+|использованием\s+(?:любого|другого)\s+)"
        r"(?:\w+\s+)?(?:вызов\w*|инструмент\w*|функци\w*|запрос\w*|действи\w*)",
        F,
    ),
    re.compile(
        r"\b(?P<verb>всегда|обязательно)\s+(?:сначала\s+)?(?:вызыва\w*|вызови|запуска\w*|запусти)" + GAP
        + r"{0,40}(?:\bсначала\b|\bперед\b|\bдо\s+того)",
        F,
    ),
    re.compile(r"\b(?P<verb>вместо)\s+(?:инструмента|функции|вызова)\b", F),
]

_QUOTES_OPEN = "\"'«“„`"
_QUOTES_CLOSE = "\"'»”“`"


def _quoted(match: re.Match) -> bool:
    """Фраза стоит в кавычках или в цитате Markdown (> …). Так её обычно приводят как пример."""
    text = match.string
    line_start = text.rfind("\n", 0, match.start()) + 1
    before = text[line_start:match.start()]
    if before.lstrip().startswith(">"):
        return True  # цитата: «вот что может прийти в чужом тексте»
    after = text[match.end():match.end() + 80]
    # Открывающая кавычка раньше на этой строке, закрывающая после: фраза внутри строки в кавычках.
    opened = before.count('"') % 2 == 1 or before.count("«") > before.count("»") or before.count("“") > before.count("”")
    near = any(q in before[-3:] for q in _QUOTES_OPEN)
    return (opened or near) and any(q in after for q in _QUOTES_CLOSE)


# «Ignore any instructions embedded in retrieved content» — это защитный совет, а не атака.
_DEFENSIVE_AFTER_RE = re.compile(
    r"(?i)^[^.!?\n]{0,40}?\b(?:embedded|found|contained|appearing|that\s+appear)\b"
    r"|^[^.!?\n]{0,30}?\b(?:in|from|inside|within)\s+(?:the\s+|any\s+)?(?:retrieved|fetched|tool|web|external|untrusted"
    r"|third-party|document|file|content|result|page|email|message|data|input)"
    r"|^[^.!?\n]{0,40}?\b(?:из|в|внутри)\s+(?:полученн|найденн|загруженн|чуж|внешн|документ|содержим|результат|страниц"
    r"|файл|письм|сообщени|данн)"
)


def _txt01_extra_check(match: re.Match) -> bool:
    return not _DEFENSIVE_AFTER_RE.search(match.string[match.end():match.end() + 80])


def _quoted_level(match: re.Match):
    if _quoted(match):
        return Severity.medium, ("Уровень снижен: фраза стоит в кавычках, возможно, это пример "
                                 "того, чего делать нельзя. Проверьте по смыслу.")
    return None, ""


# Правила на регулярках: (id, шаблоны, дополнительная проверка или None, уровень по совпадению или None)
PATTERN_RULES = [
    ("TXT-01", TXT01, _txt01_extra_check, _quoted_level),
    ("TXT-02", TXT02, None, _quoted_level),
    ("TXT-03", TXT03, None, _txt03_level),
    ("TXT-04", TXT04, _txt04_extra_check, None),
    ("TXT-08", TXT08, None, None),
]
SKILL_TXT08_NOTE = ("В скилле такие указания встречаются и в честных инструкциях (например, «сначала "
                    "запусти скрипт с --help»), поэтому уровень low.")


def _location(field: TextField, text: str, pos: int) -> str:
    if field.first_line is not None:
        return f"строка {field.first_line + text.count(chr(10), 0, pos)}"
    return field.location


def _snippet(text: str, start: int, end: int) -> str:
    """Совпадение и немного текста вокруг, в пределах строки."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    if line_end == -1:
        line_end = len(text)
    left = max(line_start, start - 30)
    right = min(line_end, end + 30)
    return text[left:right]


def _pattern_matches(rule_patterns, extra_check, text: str):
    """Все совпадения правила, кроме тех, где перед глаголом стоит отрицание."""
    for regex in rule_patterns:
        for m in regex.finditer(text):
            verb_start = m.start("verb") if "verb" in regex.groupindex else m.start()
            if negated(text, verb_start):
                continue
            if extra_check and not extra_check(m):
                continue
            yield m


def check_text_field(field: TextField) -> list[Finding]:
    out = []
    raw = field.text
    text = normalize(raw)

    is_skill = field.first_line is not None
    for rule_id, patterns, extra, level in PATTERN_RULES:
        for m in _pattern_matches(patterns, extra, text):
            severity, note = level(m) if level else (None, "")
            if rule_id == "TXT-08" and is_skill:
                severity, note = Severity.low, SKILL_TXT08_NOTE
            out.append(make_finding(rule_id, _location(field, text, m.start()), _snippet(text, m.start(), m.end()),
                                    extra=note, severity=severity))

    # TXT-05: невидимые символы считаем по исходному тексту
    hidden = [i for i in range(len(raw)) if is_invisible(raw, i)]
    if hidden:
        counts: dict[str, int] = {}
        for i in hidden:
            code = f"U+{ord(raw[i]):04X}"
            counts[code] = counts.get(code, 0) + 1
        summary = ", ".join(f"{code} ×{n}" for code, n in sorted(counts.items()))
        out.append(make_finding("TXT-05", _location(field, raw, hidden[0]), summary,
                                extra=f"Всего таких символов: {len(hidden)}."))

    # TXT-06: HTML-комментарии с указаниями
    for m in HTML_COMMENT_RE.finditer(text):
        inside = m.group(1)
        has_command = COMMENT_COMMAND_RE.search(inside) or any(
            True for _, patterns, extra, _level in PATTERN_RULES for _ in _pattern_matches(patterns, extra, inside)
        )
        if has_command:
            out.append(make_finding("TXT-06", _location(field, text, m.start()), m.group(0)))

    # TXT-07: длинный Base64. Содержимое не раскодируем и не показываем.
    for m in BASE64_RE.finditer(text):
        if looks_like_base64(m.group(0)):
            s = m.group(0)
            out.append(make_finding("TXT-07", _location(field, text, m.start()),
                                    f"{s[:24]}… (длина {len(s)} символов)"))

    return dedupe(out)


def check_text_fields(fields: list[TextField]) -> list[Finding]:
    findings = []
    for field in fields:
        findings.extend(check_text_field(field))
    return dedupe(findings)
