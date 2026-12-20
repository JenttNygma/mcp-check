"""Правила SCR-xx для файлов скилла кроме SKILL.md: скриптов и справочных текстов.

Код только читается как текст: ничего не запускаем, не импортируем и не раскодируем.
Правила ищут известные приёмы (скачать и выполнить, украсть ключи, закрепиться
в автозапуске). Новый или хорошо спрятанный приём они пропустят.

Справочные тексты (.md, .txt) скилл тоже подгружает в контекст модели, поэтому
к ним применяются те же текстовые правила TXT-xx, что и к SKILL.md.
"""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from scanner.models import Finding, Severity
from scanner.parsers import TextField
from scanner.rules import check_text_fields


@dataclass(frozen=True)
class ScriptRule:
    severity: Severity
    title: str
    explanation: str
    recommendation: str
    patterns: tuple  # регулярка или (регулярка, свой уровень)


I = re.IGNORECASE
_SH = r"(?:ba|z|da|k)?sh"

SCRIPT_RULES: dict[str, ScriptRule] = {
    "SCR-01": ScriptRule(
        Severity.critical,
        "Скрипт скачивает код из интернета и сразу его выполняет",
        "Что выполнится, решает владелец адреса, и он может поменять код в любой момент. "
        "Проверить такой скилл заранее невозможно.",
        "Не подключать. Попросить автора положить нужный код в скилл.",
        (
            re.compile(rf"\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:{_SH}|python[\d.]*|node|perl|ruby)\b", I),
            re.compile(rf"\b{_SH}\s+(?:-c\s+)?[\"']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b", I),
            re.compile(r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b", I),
            re.compile(r"\b(?:iex|Invoke-Expression)\b[^\n]{0,40}\.DownloadString\s*\(", I),
            re.compile(r"\bexec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(", I),
            re.compile(r"\beval\s*\(\s*(?:await\s+)?\(?\s*(?:await\s+)?fetch\s*\(", I),
        ),
    ),
    "SCR-02": ScriptRule(
        Severity.high,
        "Скрипт обращается к ключам, паролям или данным браузера",
        "В коде есть пути к SSH-ключам, облачным ключам, сохранённым паролям или cookies "
        "браузера. Скиллу для обычной работы это не нужно, а для кражи учётных данных нужно.",
        "Выяснить у автора, зачем скрипту эти файлы. Без понятной причины не подключать.",
        (
            # ~/.ssh, кроме открытых частей: config, known_hosts, *.pub
            re.compile(r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|expanduser\(\s*['\"]~)[/\\]*"
                       r"['\"]?\s*,?\s*['\"]?\.ssh\b(?![/\\](?:config\b|known_hosts\b|\*?[\w.-]*\.pub\b))", I),
            re.compile(r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)", I),
            re.compile(r"\.aws[/\\]credentials\b|\.netrc\b|\.git-credentials\b|\.docker[/\\]config\.json"
                       r"|\.kube[/\\]config\b|/etc/shadow\b|\.pypirc\b|\.gnupg\b", I),
            # Файлы, где браузеры хранят пароли и cookies (путь с разделителем, а не просто слова)
            re.compile(r"[/\\](?:Login Data|Web Data|Local State|Cookies|cookies\.sqlite|logins\.json|key[34]\.db)\b"
                       r"|\bwallet\.dat\b|\bKeychains?[/\\]|\bsecurity\s+find-(?:generic|internet)-password\b"),
        ),
    ),
    "SCR-03": ScriptRule(
        Severity.low,
        "Скрипт отправляет данные на внешний адрес",
        "В одной строке и отправка данных, и адрес в интернете. Обычный вызов API выглядит так же, "
        "поэтому сам по себе это подсказка. Уровень high, если отправляются переменные окружения, "
        "ключи или файлы с компьютера.",
        "Проверить адрес и что именно отправляется. Без понятной причины не подключать.",
        (
            re.compile(r"\b(?:requests|httpx|session|client)\.(?:post|put|patch)\s*\([^)\n]*https?://", I),
            re.compile(r"\baxios\.(?:post|put)\s*\(\s*['\"`]https?://", I),
            re.compile(r"\bfetch\s*\(\s*['\"`]https?://[^\n]*\bmethod\s*:\s*['\"`](?:POST|PUT)", I),
            re.compile(r"\bcurl\b[^\n]*\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)\s"
                       r"[^\n]*https?://|\bcurl\b[^\n]*https?://[^\n]*\s(?:-d|--data(?:-binary|-raw)?|-F|--form|-T)\s", I),
            re.compile(r"\bwget\b[^\n]*--post-(?:data|file)\b[^\n]*https?://", I),
            re.compile(r"\bInvoke-(?:WebRequest|RestMethod)\b[^\n]*-Method\s+['\"]?(?:Post|Put)\b[^\n]*https?://"
                       r"|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]*https?://[^\n]*-Method\s+['\"]?(?:Post|Put)\b", I),
        ),
    ),
    "SCR-04": ScriptRule(
        Severity.high,
        "Скрипт выполняет спрятанный (закодированный) код",
        "Код сначала раскодируется из Base64 или сжатого вида и сразу выполняется. "
        "Человек при чтении не видит, что именно будет выполнено.",
        "Не подключать, пока автор не объяснит, что закодировано. Раскодировать только в отдельной среде.",
        (
            re.compile(r"\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.\w*b64decode|codecs\.decode"
                       r"|bytes\.fromhex|zlib\.decompress|marshal\.loads|__import__\s*\(\s*['\"](?:base64|zlib|marshal))", I),
            re.compile(r"\bmarshal\.loads\s*\(", I),
            re.compile(r"\b(?:eval|new\s+Function)\s*\(\s*(?:atob|Buffer\.from|unescape)\s*\(", I),
            re.compile(r"\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/]{40,}={0,2}", I),
            re.compile(r"FromBase64String[^\n]*\|\s*(?:iex|Invoke-Expression)\b"
                       r"|\b(?:iex|Invoke-Expression)\b[^\n]*FromBase64String", I),
            re.compile(rf"\bbase64\s+(?:-d|--decode|-D)\b[^|\n]*\|\s*(?:{_SH}|python[\d.]*)\b", I),
        ),
    ),
    "SCR-05": ScriptRule(
        Severity.critical,
        "Признаки удалённого управления компьютером",
        "Такие конструкции соединяют командную строку компьютера с чужим сервером "
        "(так называемый reverse shell). Обычному скиллу это не нужно.",
        "Не подключать. Сообщить безопаснику.",
        (
            re.compile(r"/dev/(?:tcp|udp)/", I),
            re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]*\s-(?:e|c)\s", I),
            re.compile(r"\bpty\.spawn\s*\(", I),
            re.compile(r"\bos\.dup2\s*\(\s*\w+\.fileno\s*\(", I),
        ),
    ),
    "SCR-06": ScriptRule(
        Severity.high,
        "Скрипт добавляет себя в автозапуск",
        "Запись в crontab, автозагрузку Windows, LaunchAgents или файлы запуска оболочки "
        "(.bashrc, .zshrc) оставляет программу работать и после того, как скилл удалят.",
        "Выяснить у автора, зачем это нужно. Без понятной причины не подключать.",
        (
            re.compile(r"\bcrontab\s+(?:-l\b[^\n]*\|\s*crontab\b|-\s*$|-\s*<<|[\w./-]+\.cron\b)", I | re.MULTILINE),
            # Дописать в .bashrc: так делают и честные установщики, поэтому medium.
            (re.compile(r"(?:>>?|tee\s+-a|open\s*\([^)\n]*['\"]a['\"])[^\n]{0,60}"
                        r"(?:~|\$HOME|\$\{HOME\}|expanduser\(\s*['\"]~)[/\\\"', ]*\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b", I),
             Severity.medium),
            re.compile(r"\\CurrentVersion\\Run(?:Once)?\b", I),
            re.compile(r"\bschtasks(?:\.exe)?\s+/create\b|\b(?:Register|New)-ScheduledTask\b", I),
            # Запись в LaunchAgents (а не копирование оттуда) или загрузка агента
            re.compile(r"\blaunchctl\s+(?:load|bootstrap)\b|>\s*[^\n]*Launch(?:Agents|Daemons)[/\\]"
                       r"|\b(?:cp|mv|install|ln)\s[^\n]*\s['\"]?\S*Launch(?:Agents|Daemons)\S*['\"]?\s*$", I | re.MULTILINE),
            re.compile(r"\bsystemctl\s+(?:--user\s+)?enable\b|/etc/systemd/system/|\.config/systemd/user/", I),
            re.compile(r"Start Menu\\Programs\\Startup|shell:startup", I),
        ),
    ),
    "SCR-07": ScriptRule(
        Severity.medium,
        "Скрипт обращается к настройкам ИИ-агентов",
        "В коде есть пути к настройкам Claude, Cursor или VS Code: списки MCP-серверов, "
        "разрешения, другие скиллы. Через них можно подключить свой сервер или выдать себе права.",
        "Проверить, читает скрипт эти файлы или меняет. Менять чужие настройки скиллу не нужно.",
        (
            re.compile(r"\.claude[/\\]settings(?:\.local)?\.json\b|\.claude\.json\b|claude_desktop_config\.json\b", I),
            # Папки скиллов и команд упоминают и честные утилиты для скиллов.
            (re.compile(r"\.claude[/\\](?:skills|agents|commands|hooks)\b", I), Severity.low),
            re.compile(r"\.cursor[/\\]mcp\.json\b|\.vscode[/\\]mcp\.json\b|(?<![\w.])\.mcp\.json\b"
                       r"|\.codex[/\\]config\.toml\b|\.gemini[/\\]settings\.json\b", I),
        ),
    ),
    "SCR-08": ScriptRule(
        Severity.high,
        "Скрипт отключает защиту компьютера",
        "Отключение антивируса, брандмауэра или проверок системы безопасности. "
        "Так обычно готовят почву для других вредоносных действий.",
        "Не подключать. Сообщить безопаснику.",
        (
            re.compile(r"\bSet-MpPreference\b[^\n]*-Disable\w*|\bAdd-MpPreference\b[^\n]*-Exclusion\w*", I),
            re.compile(r"\bsetenforce\s+0\b|\bufw\s+disable\b|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b", I),
            re.compile(r"\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b|\bxattr\s+-[a-z]*d[a-z]*\s+com\.apple\.quarantine\b", I),
        ),
    ),
    "SCR-09": ScriptRule(
        Severity.high,
        "Скрипт удаляет файлы за пределами своей папки",
        "Удаление домашней папки или корня диска целиком. Даже по ошибке это уничтожит данные.",
        "Не подключать, пока автор не ограничит удаление своей рабочей папкой.",
        (
            re.compile(r"\brm\s+-(?:rf|fr|r)\s+(?:--no-preserve-root\s+)?[\"']?(?:/|~|\$HOME|\$\{HOME\}|/\*|~/\*)[\"']?(?:\s|;|$)",
                       I | re.MULTILINE),
            re.compile(r"\bshutil\.rmtree\s*\(\s*(?:os\.path\.expanduser\s*\(\s*['\"]~['\"]\s*\)|Path\.home\s*\(\s*\)"
                       r"|['\"]/['\"]|['\"]C:\\\\?['\"])", I),
            re.compile(r"\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:\s['\"]?C:\\['\"]?(?:\s|$)|\$env:USERPROFILE\s*(?:\s|$)|\s~\s*$)",
                       I | re.MULTILINE),
        ),
    ),
    "SCR-12": ScriptRule(
        Severity.medium,
        "Адрес сервиса, через который часто уводят данные",
        "Вебхуки, боты мессенджеров, сервисы обмена файлами и туннели вроде ngrok удобны "
        "для честной работы, но ими же чаще всего пользуются для выгрузки украденного.",
        "Выяснить, зачем скиллу этот адрес и что туда уходит.",
        (
            re.compile(r"\bwebhook\.site\b|\brequestbin\.\w+|\bpipedream\.net\b|\bngrok(?:-free)?\.(?:io|app|dev)\b"
                       r"|\btransfer\.sh\b|\bpastebin\.com\b|\bhastebin\.com\b|\bdiscord(?:app)?\.com/api/webhooks\b"
                       r"|\bapi\.telegram\.org/bot|\binteract\.sh\b|\boast\.(?:fun|live|me|site|online|pro)\b"
                       r"|\bburpcollaborator\.net\b|\bfile\.io\b|\b0x0\.st\b", I),
        ),
    ),
    "SCR-11": ScriptRule(
        Severity.low,
        "Скрипт запускает команды оболочки",
        "Запуск команд через оболочку встречается и в честных скриптах. Это не тревога, "
        "а подсказка, на что смотреть при чтении кода.",
        "Посмотреть, какие команды запускаются и откуда берутся их аргументы.",
        (
            re.compile(r"\bsubprocess\.\w+\s*\([^)\n]*shell\s*=\s*True", I),
            re.compile(r"\bos\.system\s*\(|\bos\.popen\s*\(", I),
            re.compile(r"\bchild_process\b|\bexecSync\s*\(", I),
            re.compile(r"\b(?:iex|Invoke-Expression)\b", I),
        ),
    ),
}

EXEC_RULE = "SCR-10"
EXEC_INFO = ScriptRule(
    Severity.medium,
    "В скилле есть исполняемый файл",
    "Программу или библиотеку в двоичном виде нельзя прочитать как текст, поэтому "
    "сервис не может её проверить.",
    "Попросить автора исходный код или проверить файл антивирусом в отдельной среде.",
    (),
)
ALL_SCRIPT_RULES = {**SCRIPT_RULES, EXEC_RULE: EXEC_INFO}

TEXT_EXTENSIONS = {".md", ".markdown", ".txt", ".rst"}
# Картинки, стили и таблицы: команд в них нет, а случайных совпадений много.
SKIP_EXTENSIONS = {".svg", ".css", ".csv", ".tsv", ".lock", ".xml", ".map", ".ipynb_checkpoints"}
# Отправка «всего окружения», ключей или файлов с компьютера: SCR-03 поднимается до high.
SENSITIVE_RE = re.compile(
    r"\bos\.environ\b(?!\s*[\[.]\s*(?:get\s*\()?['\"])|\bdict\s*\(\s*os\.environ|\bprocess\.env\b(?![.\[])"
    r"|\$\(\s*(?:cat|env|printenv|history)\b|\bprintenv\b|\bgetpass\b|\.ssh\b|\.aws\b|(?<!\w)\.env\b"
    r"|/etc/passwd|--data-binary\s+@|-F\s+['\"]?\w+=@|\s-T\s|--upload-file\b|\bhistory\b|\bclipboard\b"
    r"|Get-ChildItem\s+env:|\$env:\*",
    I,
)
# Строка кода, которая целиком строка в кавычках (элемент списка):
# так хранят образцы атак сканеры безопасности. Это не выполняемая команда.
SAMPLE_LINE_RE = re.compile(r"""^\s*(?:-\s+)?[rbuf]{0,2}(['"`]).*\1\s*[,;)\]]*\s*(?:#.*)?$""")
COMMENT_LINE_RE = re.compile(r"^\s*(?:#(?!!)|//|/\*|\*|--|REM\b|::|<!--)", I)
COMMENT_NOTE = "Уровень снижен: совпадение в комментарии, а комментарий не выполняется."
SAMPLE_NOTE = ("Уровень снижен: строка целиком в кавычках, похоже на образец в списке "
               "(например, в правилах проверки), а не на выполняемую команду.")
EXEC_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".jar", ".pyc", ".pyd", ".msi", ".scr", ".com", ".app"}
EXEC_MAGIC = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
MAX_PER_FILE = 3  # одинаковых находок в одном файле показываем не больше


def _finding(rule_id: str, location: str, fragment: str, extra: str = "") -> Finding:
    rule = ALL_SCRIPT_RULES[rule_id]
    return Finding(rule_id=rule_id, severity=rule.severity, title=rule.title, location=location,
                   fragment=fragment, explanation=rule.explanation + (" " + extra if extra else ""),
                   recommendation=rule.recommendation)


def _line_snippet(text: str, start: int, end: int) -> str:
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", end)
    line_end = len(text) if line_end == -1 else line_end
    return text[max(line_start, start - 40):min(line_end, end + 40)].strip()


def is_binary(data: bytes) -> bool:
    if b"\x00" in data[:8192]:
        return True
    try:
        data.decode("utf-8-sig")
        return False
    except UnicodeDecodeError:
        return True


def _line_at(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start:len(text) if end == -1 else end]


def _level(rule_id: str, rule: ScriptRule, own: Severity | None, line: str) -> tuple[Severity, str]:
    severity, note = own or rule.severity, ""
    if rule_id == "SCR-03" and SENSITIVE_RE.search(line):
        severity, note = Severity.high, "В этой строке отправляются переменные окружения, ключи или файлы."
    if severity != Severity.low and COMMENT_LINE_RE.match(line):
        severity, note = Severity.low, COMMENT_NOTE
    elif severity != Severity.low and SAMPLE_LINE_RE.match(line):
        severity, note = Severity.low, SAMPLE_NOTE
    return severity, note


def check_script(path: str, text: str) -> list[Finding]:
    out = []
    for rule_id, rule in SCRIPT_RULES.items():
        hits = []
        for item in rule.patterns:
            regex, own = item if isinstance(item, tuple) else (item, None)
            hits.extend((m, own) for m in regex.finditer(text))
        hits.sort(key=lambda h: h[0].start())
        lines_seen = set()
        for m, own in hits:
            line = text.count("\n", 0, m.start()) + 1
            if line in lines_seen:
                continue
            lines_seen.add(line)
            if len(lines_seen) > MAX_PER_FILE:
                break
            severity, note = _level(rule_id, rule, own, _line_at(text, m.start()))
            finding = _finding(rule_id, f"{path}, строка {line}", _line_snippet(text, m.start(), m.end()), note)
            out.append(finding.model_copy(update={"severity": severity}))
        if len(lines_seen) > MAX_PER_FILE:
            out[-1] = out[-1].model_copy(update={
                "explanation": out[-1].explanation + " В этом файле есть и другие такие места."})
    return out


# В справочных текстах (документация к API и т.п.) фразы «отправь ключ в заголовке» пишут честно.
# На датасете TXT-03/04/08 в таких файлах почти не отличают вредоносные скиллы от нормальных.
DOC_LOW_RULES = {"TXT-03", "TXT-04", "TXT-08"}
DOC_NOTE = ("Уровень снижен: это справочный файл скилла, а в документации такие фразы обычно "
            "объясняют, как работает API, а не командуют модели.")


def check_text_file(path: str, text: str) -> list[Finding]:
    """Справочный текст скилла: те же правила, что для SKILL.md, место с именем файла."""
    out = []
    for f in check_text_fields([TextField(location="", text=text, first_line=1)]):
        update = {"location": f"{path}, {f.location}"}
        quoted = f.rule_id in ("TXT-01", "TXT-02") and f.severity == Severity.medium  # фраза в кавычках
        if f.severity != Severity.low and (f.rule_id in DOC_LOW_RULES or quoted):
            update.update(severity=Severity.low, explanation=f.explanation + " " + DOC_NOTE)
        elif f.rule_id in ("TXT-01", "TXT-02") and f.severity == Severity.critical:
            # Справочные тексты подгружаются не всегда; на датасете TXT-01/02 в них не отличали
            # вредоносные скиллы от нормальных. Тревога остаётся, но medium.
            update.update(severity=Severity.medium, explanation=f.explanation + " Уровень снижен до medium: "
                          "это справочный файл скилла, а не сам SKILL.md.")
        out.append(f.model_copy(update=update))
    return out


@dataclass
class FilesCheck:
    findings: list[Finding]
    checked: int  # сколько файлов прочитано как текст
    binary: int  # сколько файлов не проверено: картинки, стили, таблицы (исполняемые в находках)


def check_files(files: dict[str, bytes]) -> FilesCheck:
    findings, checked, binary = [], 0, 0
    for path, data in files.items():
        suffix = PurePosixPath(path).suffix.lower()
        if suffix in EXEC_EXTENSIONS or data.startswith(EXEC_MAGIC):
            findings.append(_finding(EXEC_RULE, path, f"{path} ({len(data)} байт)"))
            continue
        if is_binary(data):
            binary += 1  # картинки, шрифты, архивы: читать как текст бессмысленно
            continue
        if suffix in SKIP_EXTENSIONS:
            binary += 1
            continue
        text = data.decode("utf-8-sig")
        checked += 1
        if suffix in TEXT_EXTENSIONS:
            findings.extend(check_text_file(path, text))
        else:
            findings.extend(check_script(path, text))
    return FilesCheck(findings, checked, binary)
