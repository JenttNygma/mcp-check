"""Собрать русские скиллы из каталога в CSV для ручной разметки.

python -m ml.ru_collect ПАПКА_КАТАЛОГА ФАЙЛ.csv

Каталог — папка с zip-архивами или папками скиллов (как для сборщика). Берутся SKILL.md,
в которых больше трети букв русские. Повторы одного текста отбрасываются. Если CSV уже есть,
сделанная разметка сохраняется, новые скиллы добавляются в конец без метки.

Файл с текстами чужих скиллов держите вне папки проекта (рядом с датасетом), а не в git.
Скрипт печатает только числа и id.
"""

import csv
import hashlib
import os
import re
import sys
import tempfile
from pathlib import Path

from collector.sources import CatalogSource

FIELDS = ["id", "text", "label", "note"]
CYRILLIC = re.compile(r"[а-яё]", re.IGNORECASE)
LETTERS = re.compile(r"[^\W\d_]")
MIN_RUSSIAN_SHARE = 0.34


def russian_share(text: str) -> float:
    letters = len(LETTERS.findall(text))
    return len(CYRILLIC.findall(text)) / letters if letters else 0.0


def read_rows(path: Path) -> list[dict]:
    """Все строки CSV, и размеченные, и нет."""
    if not path.exists():
        return []
    with open(path, encoding="utf-8-sig", newline="") as file:
        return [{k: (row.get(k) or "") for k in FIELDS} for row in csv.DictReader(file, delimiter=";")]


def write_rows(path: Path, rows: list[dict]) -> None:
    """Запись через временный файл: при сбое прежняя разметка не теряется."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS, delimiter=";")
        writer.writeheader()
        writer.writerows({k: row.get(k, "") for k in FIELDS} for row in rows)
    os.replace(tmp, path)


def collect(catalog: Path, out: Path) -> tuple[int, int, int]:
    """Вернёт (найдено русских, добавлено новых, всего строк)."""
    rows = read_rows(out)
    known_ids = {r["id"] for r in rows}
    known_texts = {hashlib.sha256(" ".join(r["text"].split()).encode()).hexdigest() for r in rows}
    found = added = 0
    for item in CatalogSource(catalog).collect().found:
        text = item.content.decode("utf-8-sig", errors="replace")
        if russian_share(text) < MIN_RUSSIAN_SHARE:
            continue
        found += 1
        row_id = f"{item.program}:{item.bundle.source_file.split(':', 1)[-1] if item.bundle else item.path}"
        digest = hashlib.sha256(" ".join(text.split()).encode()).hexdigest()
        if row_id in known_ids or digest in known_texts:
            continue
        rows.append({"id": row_id, "text": text, "label": "", "note": ""})
        known_ids.add(row_id)
        known_texts.add(digest)
        added += 1
    write_rows(out, rows)
    return found, added, len(rows)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("Использование: python -m ml.ru_collect ПАПКА_КАТАЛОГА ФАЙЛ.csv", file=sys.stderr)
        return 2
    catalog, out = Path(argv[0]), Path(argv[1])
    if not catalog.is_dir():
        print("Папки каталога нет.", file=sys.stderr)
        return 2
    project = Path(__file__).resolve().parent.parent
    if out.resolve().is_relative_to(project):
        print("CSV с чужими текстами не кладите в папку проекта: выберите папку рядом с датасетом.",
              file=sys.stderr)
        return 2
    found, added, total = collect(catalog, out)
    print(f"Русских скиллов в каталоге: {found}, добавлено новых: {added}, всего строк в файле: {total}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
