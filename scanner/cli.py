"""Запуск из терминала.

    python -m scanner.cli examples/mcp_local_setup.json
    python -m scanner.cli examples/mcp_local_setup.json --json

Код выхода: 0, если нет находок medium и выше; 1, если есть; 2, если файл не проверен.
"""

import argparse
import json
import os
import sys

from scanner.models import KIND_TITLES, LEVEL_ORDER, NO_PROBLEMS_TEXT
from scanner.parsers import MAX_FILE_SIZE, ParseError
from scanner.scan import scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def read_file(path: str) -> bytes:
    if not os.path.isfile(path):
        raise ParseError(f"Файл {path} не найден.")
    size = os.path.getsize(path)
    if size > MAX_FILE_SIZE:  # не читаем большой файл в память
        raise ParseError(f"Файл {path} больше 1 МБ ({size} байт). Такие файлы не проверяем.")
    with open(path, "rb") as f:
        return f.read()


def print_text_report(results) -> None:
    for r in results:
        print("=" * 70)
        print(f"{KIND_TITLES[r.kind]}: {r.name}")
        print(f"Файл: {r.source_file}")
        print(f"SHA-256: {r.sha256}")
        print(f"Проверено: {r.scanned_at:%Y-%m-%d %H:%M:%S} UTC, версия правил {r.rules_version}")
        print(f"Итог: {r.risk_text}")
        for f in r.findings:
            print()
            print(f"  [{f.severity.value.upper()}] {f.rule_id} {f.title}")
            print(f"    Где: {f.location}")
            print(f"    Фрагмент: {f.fragment}")
            print(f"    Почему опасно: {f.explanation}")
            print(f"    Что сделать: {f.recommendation}")
        if r.model is not None:
            m = r.model
            print()
            print(f"  Модель (отдельно от правил): оценка {m.score:.2f}, порог {m.threshold:.2f}, "
                  f"тревога: {'да' if m.alarm else 'нет'}")
            if m.line:
                print(f"    Самый подозрительный абзац (строка {m.line}): {m.fragment}")
            if m.words:
                print(f"    Сильнее всего повлияли: {', '.join(m.words)}")
        for note in r.notes:
            print()
            print(f"  Важно: {note}")
    print("=" * 70)
    if all(not r.findings for r in results):
        print(f"{NO_PROBLEMS_TEXT}. Это не гарантия безопасности: правила могли что-то пропустить.")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m scanner.cli",
        description="Проверка настроек MCP, списков инструментов и SKILL.md. Файл только читается.",
    )
    parser.add_argument("path", help="путь к файлу")
    parser.add_argument("--json", action="store_true", help="вывести результат в JSON")
    args = parser.parse_args(argv)

    try:
        content = read_file(args.path)
        results = scan(content, os.path.basename(args.path))
    except ParseError as error:
        if args.json:
            print(json.dumps({"error": str(error)}, ensure_ascii=False))
        else:
            print(f"Ошибка: {error}", file=sys.stderr)
            print("Файл не проверен. Считать его безопасным нельзя.", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        data = [r.model_dump(mode="json") for r in results]
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print_text_report(results)

    worst = max(LEVEL_ORDER[r.risk_level] for r in results)
    return EXIT_FINDINGS if worst >= LEVEL_ORDER["medium"] else EXIT_OK


if __name__ == "__main__":
    # Windows-консоль может быть не в UTF-8: не падаем на русских буквах
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    sys.exit(main())
