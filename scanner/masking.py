"""Маскировка секретов и очистка чужого текста перед выводом.

Всё, что попадает в находку (фрагмент, место в файле, имя объекта),
проходит через эти функции. Так секрет не утечёт в отчёт, базу или лог,
даже если какое-то правило забыло его замаскировать.
"""

import re
import unicodedata

MASK = "***"

# Значения короче этой длины скрываем целиком: у короткого пароля
# первые 4 символа это уже большая его часть.
MIN_LEN_TO_SHOW_PREFIX = 12

# Ссылки на переменные: ${TOKEN}, ${env:TOKEN}, ${input:token}, $TOKEN, %TOKEN%.
# Это не секрет, а указание взять его из окружения.
REFERENCE_RE = re.compile(
    r"\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}"
)

# Форматы известных токенов. Срабатывают где угодно, даже без подсказки в имени.
KNOWN_TOKEN_RE = re.compile(
    r"""
    ghp_[A-Za-z0-9]{20,}            # GitHub, личный токен
  | gh[ousr]_[A-Za-z0-9]{20,}       # GitHub, другие токены
  | github_pat_[A-Za-z0-9_]{20,}
  | glpat-[A-Za-z0-9_-]{20,}        # GitLab
  | sk-[A-Za-z0-9_-]{20,}           # OpenAI, Anthropic и похожие
  | xox[abprs]-[A-Za-z0-9-]{10,}    # Slack
  | AKIA[0-9A-Z]{16}                # AWS access key id
  | AIza[0-9A-Za-z_-]{35}           # Google API key
  """,
    re.VERBOSE,
)

PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
    re.DOTALL,
)

# Слова в имени переменной, флага или заголовка, после которых идёт секрет.
SECRET_NAME_WORDS = r"(?:token|secret|password|passwd|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|authorization|credential)"

# name=value и name: value, где в name есть слово-секрет.
ASSIGNMENT_RE = re.compile(
    r"(?i)([\w-]*" + SECRET_NAME_WORDS + r"[\w-]*[\"']?\s*[=:]\s*[\"']?)((?![$%{]|(?:bearer|basic|token)\s)[^\s\"'&,;}]+)"
)
# Флаг командной строки и значение через пробел: --token abc...
CLI_FLAG_RE = re.compile(
    r"(?i)(--?[\w-]*" + SECRET_NAME_WORDS + r"[\w-]*\s+[\"']?)((?![$%{]|(?:bearer|basic|token)\s)[^\s\"'-][^\s\"']*)"
)
# Authorization: Bearer xxx / Basic xxx / token xxx
AUTH_SCHEME_RE = re.compile(r"(?i)\b(bearer|basic|token)(\s+)([A-Za-z0-9._~+/=-]{8,})")
# Пароль в адресе: https://user:password@host
URL_USERINFO_RE = re.compile(r"(://[^/\s:@]+:)([^@\s/]+)(@)")
# Секрет в параметрах адреса: ?token=xxx
URL_QUERY_RE = re.compile(
    r"(?i)([?&](?:[\w-]*(?:token|key|secret|password|sig|signature|auth)[\w-]*)=)([^&#\s]+)"
)


def is_reference(value: str) -> bool:
    """True, если значение целиком состоит из ссылок на переменные (и пробелов)."""
    rest = REFERENCE_RE.sub("", value)
    rest = re.sub(r"(?i)\b(bearer|basic|token)\b", "", rest)
    return rest.strip() == "" and value.strip() != ""


def mask_value(value: str) -> str:
    """Первые 4 символа и ***. Короткие значения скрываем полностью."""
    if value.endswith(MASK):
        return value  # уже замаскировано
    if REFERENCE_RE.fullmatch(value):
        return value  # ${TOKEN} показывать можно
    if len(value) < MIN_LEN_TO_SHOW_PREFIX:
        return MASK
    return value[:4] + MASK


def _mask_group(match: re.Match, group: int) -> str:
    """Заменить одну группу совпадения на маску, остальное оставить."""
    start, end = match.span(group)
    whole_start = match.start()
    text = match.group(0)
    secret = text[start - whole_start:end - whole_start]
    return text[:start - whole_start] + mask_value(secret) + text[end - whole_start:]


def mask_secrets_in_text(text: str) -> str:
    """Найти в произвольном тексте всё похожее на секрет и замаскировать."""
    text = PRIVATE_KEY_RE.sub("-----BEGIN PRIVATE KEY-----" + MASK, text)
    text = KNOWN_TOKEN_RE.sub(lambda m: mask_value(m.group(0)), text)
    text = URL_USERINFO_RE.sub(lambda m: _mask_group(m, 2), text)
    text = URL_QUERY_RE.sub(lambda m: _mask_group(m, 2), text)
    text = AUTH_SCHEME_RE.sub(lambda m: _mask_group(m, 3), text)
    text = ASSIGNMENT_RE.sub(lambda m: _mask_group(m, 2), text)
    text = CLI_FLAG_RE.sub(lambda m: _mask_group(m, 2), text)
    return text


def make_printable(text: str) -> str:
    """Заменить управляющие и невидимые символы на видимую запись вида <U+200B>.

    Чужой текст может содержать escape-последовательности терминала,
    невидимые символы и символы смены направления. Показываем их явно.
    """
    out = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
        elif unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cs", "Zl", "Zp") or (
            0xE0000 <= ord(ch) <= 0xE01EF
        ):
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def safe_fragment(text: str, limit: int = 160) -> str:
    """Маскировка секретов, очистка и обрезка до limit символов."""
    cleaned = make_printable(mask_secrets_in_text(text))
    cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit] + "…"
    return cleaned
