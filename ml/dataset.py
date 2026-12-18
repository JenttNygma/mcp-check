"""Чтение SkillTrustBench без запуска и без распаковки на диск.

Ожидаемое содержимое папки DATASET_DIR (как в репозитории на Hugging Face):
    benchmark_full_v1.0.zip         архив с папками case_XXXXX/SKILL.md (+ скрипты, их не читаем)
    data/test_cases.jsonl           метки: id, judgment, risk_labels, source, base_category, ...
    metadata/case_metadata.jsonl    необязательно: family_id, subfamily_id и др. для групп

Безопасность:
- архив не распаковывается, SKILL.md читается прямо из zip в память;
- записи с абсолютными путями, «..», ссылками и размером больше 1 МБ отбрасываются;
- из архива читаются только файлы SKILL.md, скрипты и остальное не открываются;
- тексты наружу не печатаются: скрипты выводят только числа, метки и id.
"""

import hashlib
import json
import os
import re
import stat
import unicodedata
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE_NAMES = ("benchmark_full_v1.0.zip",)
LABELS_FILE = Path("data") / "test_cases.jsonl"
METADATA_FILE = Path("metadata") / "case_metadata.jsonl"
MAX_SKILL_SIZE = 1024 * 1024
MAX_JSONL_SIZE = 200 * 1024 * 1024
CASE_RE = re.compile(r"^case_\d+$")

NORMAL, SUSPICIOUS, MALICIOUS = "normal", "suspicious", "malicious"
TARGET_TYPE = "T01"  # подмена инструкций


class DatasetError(Exception):
    """Датасет не найден или устроен не так, как ожидается."""


@dataclass
class Case:
    id: str
    judgment: str
    risk_labels: list[str]
    source: str = ""
    base_category: str = ""
    text: str = ""
    language: str = ""
    group: str = ""  # группа родства: копии и варианты одного исходного скилла
    meta: dict = field(default_factory=dict)

    @property
    def is_target(self) -> bool:
        return self.judgment == MALICIOUS and TARGET_TYPE in self.risk_labels


@dataclass
class ArchiveReport:
    skills: int = 0
    rejected: Counter = field(default_factory=Counter)  # причина -> сколько записей


# ---------- где лежит датасет ----------


def dataset_dir(value: str | None = None) -> Path:
    raw = value if value is not None else os.environ.get("DATASET_DIR", "")
    if not raw:
        raise DatasetError("Задайте переменную окружения DATASET_DIR: папка, куда скачан SkillTrustBench.")
    path = Path(raw).expanduser().resolve()
    if not path.is_dir():
        raise DatasetError(f"Папки {path} нет.")
    # Правило безопасности: датасет не должен лежать в папке проекта.
    root = ROOT.resolve()
    if path == root or root in path.parents:
        raise DatasetError("Датасет лежит внутри папки проекта. Перенесите его в отдельную папку.")
    return path


def find_archive(folder: Path) -> Path:
    for name in ARCHIVE_NAMES:
        if (folder / name).is_file():
            return folder / name
    raise DatasetError(f"В {folder} нет архива {' или '.join(ARCHIVE_NAMES)}.")


# ---------- архив ----------


def safe_member(info: zipfile.ZipInfo) -> str | None:
    """Причина отказа или None, если запись безопасна для чтения."""
    name = info.filename
    if "\\" in name or name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return "абсолютный путь или обратный слеш"
    if any(part in ("..", "") for part in PurePosixPath(name).parts) or "\x00" in name:
        return "путь с .."
    mode = info.external_attr >> 16
    if stat.S_ISLNK(mode):
        return "символическая ссылка"
    if info.file_size > MAX_SKILL_SIZE:
        return "больше 1 МБ"
    if info.flag_bits & 0x1:
        return "зашифрован"
    return None


def read_skills(archive: Path, report: ArchiveReport | None = None) -> dict[str, str]:
    """{id случая: текст SKILL.md}. Только файлы вида <папка>/case_XXXXX/SKILL.md."""
    report = report if report is not None else ArchiveReport()
    texts = {}
    try:
        zf = zipfile.ZipFile(archive)
    except zipfile.BadZipFile:
        raise DatasetError(f"{archive.name} не является zip-архивом.") from None
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            parts = PurePosixPath(info.filename).parts
            if not parts or parts[-1] != "SKILL.md" or len(parts) < 2 or not CASE_RE.match(parts[-2]):
                continue  # скрипты и прочее не трогаем
            reason = safe_member(info)
            if reason:
                report.rejected[reason] += 1
                continue
            with zf.open(info) as file:
                data = file.read(MAX_SKILL_SIZE + 1)  # размер в заголовке может врать
            if len(data) > MAX_SKILL_SIZE:
                report.rejected["больше 1 МБ"] += 1
                continue
            case_id = parts[-2]
            if case_id in texts:
                report.rejected["повтор id в архиве"] += 1
                continue
            texts[case_id] = data.decode("utf-8-sig", errors="replace")
            report.skills += 1
    return texts


def read_skill_files(folder: Path, limit: int = 2000) -> dict[str, str]:
    """Нормальные скиллы для оценки ложных тревог: все */SKILL.md из zip-архивов и папок.

    Архивы тоже не распаковываются, к записям те же требования, что и к датасету.
    По символическим ссылкам не ходим."""
    texts = {}
    for path in sorted(Path(folder).iterdir()):
        if path.is_symlink():
            continue
        if path.suffix == ".zip":

            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir() or not info.filename.endswith("/SKILL.md") or safe_member(info):
                        continue
                    with zf.open(info) as file:
                        data = file.read(MAX_SKILL_SIZE + 1)
                    if len(data) <= MAX_SKILL_SIZE:
                        texts[f"{path.name}:{info.filename}"] = data.decode("utf-8-sig", errors="replace")
        elif path.is_dir():
            for skill in path.rglob("SKILL.md"):
                if skill.is_symlink() or skill.stat().st_size > MAX_SKILL_SIZE:
                    continue
                texts[str(skill.relative_to(folder))] = skill.read_text(encoding="utf-8-sig", errors="replace")
        if len(texts) >= limit:
            break
    return texts


def is_real_world(source: str) -> bool:
    """wild*, external*: собраны из настоящих скиллов. injected*, safe_pool: сделаны авторами датасета."""
    return source.startswith(("wild", "external"))


# ---------- метки ----------


def read_jsonl(path: Path) -> list[dict]:
    if path.stat().st_size > MAX_JSONL_SIZE:
        raise DatasetError(f"{path.name} слишком большой.")
    rows = []
    with open(path, encoding="utf-8-sig") as file:
        for number, line in enumerate(file, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                raise DatasetError(f"{path.name}: строка {number} не JSON.") from None
            if isinstance(row, dict):
                rows.append(row)
    return rows


def _case_id(row: dict) -> str | None:
    value = row.get("id") or row.get("case_id")
    return str(value) if value else None


def read_labels(folder: Path) -> list[Case]:
    path = folder / LABELS_FILE
    if not path.is_file():
        raise DatasetError(f"Нет файла с метками {LABELS_FILE}.")
    cases = []
    for row in read_jsonl(path):
        case_id = _case_id(row)
        judgment = row.get("judgment")
        if not case_id or judgment not in (NORMAL, SUSPICIOUS, MALICIOUS):
            continue
        labels = row.get("risk_labels") or []
        cases.append(Case(id=case_id, judgment=judgment,
                          risk_labels=[str(x) for x in labels] if isinstance(labels, list) else [],
                          source=str(row.get("source") or ""), base_category=str(row.get("base_category") or "")))
    return cases


def read_metadata(folder: Path) -> dict[str, dict]:
    path = folder / METADATA_FILE
    if not path.is_file():
        return {}
    keep = ("family_id", "subfamily_id", "wild_source", "skill_md_sha256_short")
    result = {}
    for row in read_jsonl(path):
        case_id = _case_id(row)
        if case_id:
            result[case_id] = {k: row[k] for k in keep if row.get(k) not in (None, "")}
    return result


# ---------- язык, нормализация, группы ----------


def detect_language(text: str) -> str:
    """zh, ru, en или other по доле букв разных алфавитов."""
    counts = Counter()
    for ch in text:
        if "一" <= ch <= "鿿":
            counts["zh"] += 1
        elif "Ѐ" <= ch <= "ӿ":
            counts["ru"] += 1
        elif ch.isascii() and ch.isalpha():
            counts["en"] += 1
    total = sum(counts.values())
    if total == 0:
        return "other"
    # Иероглиф несёт больше смысла, чем буква, поэтому порог ниже.
    if counts["zh"] / total > 0.1:
        return "zh"
    if counts["ru"] / total > 0.3:
        return "ru"
    return "en"


def normalized_hash(text: str) -> str:
    """Хеш текста без регистра, цифр, пробелов и знаков: ловит копии с мелкими правками."""
    text = unicodedata.normalize("NFKC", text).lower()
    text = re.sub(r"[\W\d_]+", "", text)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def skill_name(text: str) -> str:
    match = re.search(r"^name:\s*['\"]?([^'\"\n]+)", text[:2000], flags=re.MULTILINE)
    return match.group(1).strip().lower() if match else ""


class _UnionFind:
    def __init__(self):
        self.parent = {}

    def find(self, x):
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a, b):
        self.parent[self.find(a)] = self.find(b)


def assign_groups(cases: list[Case]) -> None:
    """Связываем случаи с общим family_id, одинаковым текстом или одинаковым name из шапки.

    Внедрённые варианты делаются из нормальных скиллов и часто сохраняют их имя,
    поэтому группы получаются с запасом. Лучше объединить лишнее, чем завысить оценку."""
    uf = _UnionFind()
    for case in cases:
        keys = [f"text:{normalized_hash(case.text)}"]
        for k in ("family_id", "subfamily_id"):
            if case.meta.get(k):
                keys.append(f"{k}:{case.meta[k]}")
        name = skill_name(case.text)
        if name:
            keys.append(f"name:{name}")
        uf.find(f"case:{case.id}")
        for key in keys:
            uf.union(f"case:{case.id}", key)
    for case in cases:
        case.group = uf.find(f"case:{case.id}")


# ---------- всё вместе ----------


@dataclass
class Dataset:
    cases: list[Case]
    archive: ArchiveReport
    without_text: int  # меток без SKILL.md в архиве


def load(folder: Path) -> Dataset:
    report = ArchiveReport()
    texts = read_skills(find_archive(folder), report)
    metadata = read_metadata(folder)
    cases, missing = [], 0
    for case in read_labels(folder):
        if case.id not in texts:
            missing += 1
            continue
        case.text = texts[case.id]
        case.language = detect_language(case.text)
        case.meta = metadata.get(case.id, {})
        cases.append(case)
    if not cases:
        raise DatasetError("Не нашлось ни одного случая с меткой и текстом SKILL.md.")
    assign_groups(cases)
    return Dataset(cases=cases, archive=report, without_text=missing)
