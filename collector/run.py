"""Автоматический сбор настроек MCP и скиллов.

python -m collector.run --dry-run        показать, какие файлы будут прочитаны
python -m collector.run                  один проход
python -m collector.run --every 10       проход каждые 10 минут, остановка через Ctrl+C
python -m collector.run --edr-folder DIR один проход по папке с выгрузкой EDR
python -m collector.run --catalog DIR    загрузить каталог скиллов (папки и zip-архивы)

Сборщик только читает. В терминал печатаются пути, имена, уровни и статусы,
но не содержимое файлов.
"""

import argparse
import sys
import time
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from collector.paths import PathsError
from collector.sources import (EMPTY, NO_FILE, OUTSIDE, READ, UNREADABLE, CatalogSource, ComputerSource,
                               EdrFolderSource, Problem, Source)
from registry import db, service
from registry.policy import PolicyError, load_controls, load_policy
from scanner.models import SOURCE_FILE_LIMIT
from scanner.masking import safe_fragment
from scanner.parsers import ParseError
from scanner.scan import scan, scan_bundle


@dataclass
class PassReport:
    run_id: int
    source: str
    hosts: list[str]
    files: int = 0
    new: int = 0
    changed: int = 0
    unchanged: int = 0
    missing: int = 0
    problems: list[Problem] = field(default_factory=list)
    objects: list[tuple] = field(default_factory=list)  # (действие, программа, имя, риск, статус)


def run_pass(conn, source: Source, policy, controls, today: date) -> PassReport:
    """Один проход: собрать, проверить, записать в реестр, отметить пропавшие объекты."""
    started = service.now_iso()
    collected = source.collect()
    report = PassReport(run_id=0, source=collected.source, hosts=sorted(collected.hosts),
                        problems=list(collected.problems))
    seen: dict[str, set[int]] = {host: set() for host in collected.hosts}

    for found in collected.found:
        report.files += 1
        try:
            results = [scan_bundle(found.bundle)] if found.bundle else scan(found.content, found.path)
        except ParseError as error:
            report.problems.append(Problem(found.host, found.program, found.path, str(error)))
            continue
        for result in results:
            outcome = service.submit(conn, result, policy, controls, today,
                                     origin=found.host, program=found.program)
            seen.setdefault(found.host, set()).add(outcome.entry_id)
            if outcome.action == "новый":
                report.new += 1
            elif outcome.action == "изменился":
                report.changed += 1
            else:
                report.unchanged += 1
            report.objects.append((outcome.action, found.program, result.name, result.risk_level, outcome.status))

    for host in collected.hosts:
        unreadable = [safe_fragment(p.path, limit=SOURCE_FILE_LIMIT).rstrip("…")
                      for p in report.problems if p.host == host]
        report.missing += service.mark_missing(conn, host, seen.get(host, set()), unreadable)

    report.run_id = db.insert(conn, "collector_runs", {
        "started_at": started, "finished_at": service.now_iso(), "source": collected.source,
        "hosts": ", ".join(report.hosts), "files": report.files, "new": report.new,
        "changed": report.changed, "unchanged": report.unchanged, "missing": report.missing,
        "errors": len(report.problems),
    })
    for problem in report.problems:
        db.insert(conn, "collector_errors", {
            "run_id": report.run_id, "host": problem.host, "program": problem.program,
            "path": safe_fragment(problem.path, limit=SOURCE_FILE_LIMIT),
            "message": safe_fragment(problem.message, limit=500),
        })
    conn.commit()
    return report


# ---------- вывод в терминал ----------


def print_plan(source: ComputerSource) -> None:
    items = source.plan()
    print(f"Компьютер: {source.host}")
    print("Пробный запуск: файлы не открываются, в реестр ничего не пишется.\n")
    groups = [(READ, "Будут прочитаны"), (OUTSIDE, "Будут пропущены (ссылка за пределы папки)"),
              (UNREADABLE, "Не удалось просмотреть"),
              (EMPTY, "Папки скиллов без скиллов"), (NO_FILE, "Нет на этом компьютере")]
    for status, title in groups:
        chosen = [i for i in items if i.status == status]
        print(f"{title}: {len(chosen)}")
        for item in chosen:
            mark = "" if item.verified else "  [путь не подтверждён документацией]"
            only = "  (только mcpServers и projects.*.mcpServers)" if item.format == "claude_json" else ""
            print(f"  {item.program:<15} {item.path}{only}{mark}")
        print()
    for warning in source.warnings:
        print("Предупреждение:", warning)


def print_report(report: PassReport) -> None:
    print(f"Проход №{report.run_id}, источник: {report.source}, компьютеры: {', '.join(report.hosts) or '-'}")
    print(f"Прочитано разделов и скиллов: {report.files}")
    print(f"Объекты: новых {report.new}, изменилось {report.changed}, без изменений {report.unchanged}, "
          f"больше не найдено {report.missing}")
    for action, program, name, level, status in report.objects:
        if action != "без изменений":
            print(f"  {action:<10} {program:<15} {name}  риск: {level}  статус: {status}")
    if report.problems:
        print(f"Ошибки ({len(report.problems)}): файлы пропущены, остальные проверены.")
        for p in report.problems:
            print(f"  {p.program:<15} {safe_fragment(p.path, limit=SOURCE_FILE_LIMIT)}: {safe_fragment(p.message, limit=300)}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m collector.run",
                                     description="Сбор настроек MCP и скиллов на этом компьютере.")
    parser.add_argument("--dry-run", action="store_true", help="показать, какие файлы будут прочитаны")
    parser.add_argument("--every", type=int, metavar="МИНУТ", help="повторять проход каждые N минут")
    parser.add_argument("--paths", type=Path, help="другой файл paths.yaml")
    parser.add_argument("--edr-folder", type=Path, help="читать выгрузку EDR из папки вместо этого компьютера")
    parser.add_argument("--catalog", type=Path, help="загрузить каталог скиллов: папки и zip-архивы")
    parser.add_argument("--label", help="имя каталога в реестре (по умолчанию имя папки)")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # кириллица в консоли Windows
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    if args.every is not None and args.every < 1:
        parser.error("--every: число минут должно быть не меньше 1")

    try:
        if args.catalog:
            source = CatalogSource(args.catalog, args.label)
        elif args.edr_folder:
            source = EdrFolderSource(args.edr_folder)
        else:
            source = ComputerSource(args.paths)
    except PathsError as error:
        print(error, file=sys.stderr)
        return 2

    if args.dry_run:
        if not isinstance(source, ComputerSource):
            print("--dry-run работает только для этого компьютера.", file=sys.stderr)
            return 2
        print_plan(source)
        return 0

    try:
        policy, controls = load_policy(), load_controls()
    except PolicyError as error:
        print(error, file=sys.stderr)
        return 2

    conn = db.connect()
    try:
        while True:
            report = run_pass(conn, source, policy, controls, date.today())
            print_report(report)
            if args.every is None:
                return 0
            print(f"Следующий проход через {args.every} мин. Остановить: Ctrl+C.\n")
            time.sleep(args.every * 60)
    except KeyboardInterrupt:
        print("\nОстановлено.")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    sys.exit(main())
