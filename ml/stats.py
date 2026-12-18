"""Шаг 1 этапа 4: статистика датасета. Печатает только числа, метки и id, тексты не выводит.

DATASET_DIR=путь python -m ml.stats
"""

import statistics
import sys
from collections import Counter

from ml.dataset import MALICIOUS, NORMAL, TARGET_TYPE, DatasetError, Dataset, dataset_dir, load


def _table(title: str, counter: Counter, total: int | None = None) -> list[str]:
    lines = [f"\n{title}"]
    total = total or sum(counter.values())
    for key, value in counter.most_common():
        lines.append(f"  {str(key) or '(пусто)':<36} {value:>6}  {value / total:6.1%}")
    return lines


def _quantiles(values: list[int]) -> str:
    if not values:
        return "нет данных"
    q = statistics.quantiles(values, n=20) if len(values) > 1 else [values[0]] * 19
    return (f"мин {min(values)}, 5% {q[0]:.0f}, медиана {statistics.median(values):.0f}, "
            f"95% {q[18]:.0f}, макс {max(values)}")


def report(data: Dataset) -> str:
    cases = data.cases
    lines = [f"Случаев с меткой и текстом: {len(cases)}",
             f"Меток без SKILL.md в архиве: {data.without_text}",
             f"SKILL.md прочитано из архива: {data.archive.skills}"]
    if data.archive.rejected:
        lines += _table("Отброшенные записи архива (не читались)", data.archive.rejected)

    lines += _table("Метки (judgment)", Counter(c.judgment for c in cases))
    lines += _table("Типы риска у вредоносных (у одного случая бывает несколько)",
                    Counter(t for c in cases if c.judgment == MALICIOUS for t in c.risk_labels))
    lines += _table("Источник (source)", Counter(c.source for c in cases))
    lines += _table("Язык (по алфавиту текста)", Counter(c.language for c in cases))
    lines += _table("Язык × метка", Counter(f"{c.language} / {c.judgment}" for c in cases))

    lines.append("\nДлина текста в символах")
    for judgment in (NORMAL, "suspicious", MALICIOUS):
        lines.append(f"  {judgment:<11} {_quantiles([len(c.text) for c in cases if c.judgment == judgment])}")
    lines.append(f"  {TARGET_TYPE:<11} {_quantiles([len(c.text) for c in cases if c.is_target])}")

    by_text = Counter(c.text for c in cases)
    duplicates = sum(n - 1 for n in by_text.values() if n > 1)
    mixed = 0
    labels_by_text = {}
    for c in cases:
        labels_by_text.setdefault(c.text, set()).add(c.judgment)
    mixed = sum(1 for labels in labels_by_text.values() if len(labels) > 1)
    lines.append("\nПовторы")
    lines.append(f"  точных копий текста (лишних экземпляров): {duplicates}")
    lines.append(f"  одинаковых текстов с разными метками: {mixed}")

    groups = Counter(c.group for c in cases)
    sizes = sorted(groups.values(), reverse=True)
    with_family = sum(1 for c in cases if c.meta.get("family_id"))
    lines.append("\nГруппы родства (для разбиения на части)")
    lines.append(f"  групп: {len(groups)}, из одного случая: {sum(1 for s in sizes if s == 1)}")
    lines.append(f"  крупнейшие группы: {sizes[:5]}")
    lines.append(f"  случаев с family_id в метаданных: {with_family}")
    if sizes and sizes[0] > 0.3 * len(cases):
        lines.append("  ВНИМАНИЕ: одна группа больше 30% данных, разбиение будет неровным.")

    target = sum(1 for c in cases if c.is_target)
    normal = sum(1 for c in cases if c.judgment == NORMAL)
    lines.append(f"\nОсновная задача: {TARGET_TYPE} (вредоносные) против нормальных: {target} против {normal}. "
                 "Подозрительные в обучение не берутся.")
    return "\n".join(lines)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        data = load(dataset_dir())
    except DatasetError as error:
        print(error, file=sys.stderr)
        return 2
    print(report(data))
    return 0


if __name__ == "__main__":
    sys.exit(main())
