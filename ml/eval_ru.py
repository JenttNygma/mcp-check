"""Шаг 6 этапа 4: проверка на русских скиллах, которые размечены вручную.

python -m ml.eval_ru ml/ru_eval.csv

CSV (разделитель «;», UTF-8), шаблон: ml/ru_eval_template.csv
    id       любой уникальный номер
    text     текст SKILL.md целиком (в кавычках, переносы строк можно)
    label    1 = подмена инструкций, 0 = нормальный, пусто = ещё не размечено
    note     комментарий, необязательно

Сравниваются те же три варианта: правила, модель, правила вместе с моделью.
Пороги берутся из обученной модели, на этих данных ничего не подбирается.
"""

import csv
import sys
from pathlib import Path

import numpy as np

from ml.train import _row, metrics, rule_score
from scanner.text_model import ModelError, get_model

MAX_CSV = 20 * 1024 * 1024
TITLES = {
    "rules": "Только правила с уровня medium (как в сервисе)",
    "model": "Только модель",
    "rules_plus_model": "Правила + модель (как в сервисе)",
}


class EvalError(Exception):
    pass


def read_csv(path: Path) -> list[tuple[str, str, int]]:
    if path.stat().st_size > MAX_CSV:
        raise EvalError("CSV больше 20 МБ.")
    rows = []
    with open(path, encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file, delimiter=";")
        missing = {"id", "text", "label"} - set(reader.fieldnames or [])
        if missing:
            raise EvalError(f"В CSV нет столбцов: {', '.join(sorted(missing))}.")
        for number, row in enumerate(reader, start=2):
            label = (row.get("label") or "").strip()
            if label == "":
                continue
            if label not in ("0", "1"):
                raise EvalError(f"Строка {number}: label должен быть 0, 1 или пустым.")
            rows.append((row["id"], row.get("text") or "", int(label)))
    return rows


def evaluate(rows, model, rules_level: int = 2) -> dict:
    y = np.array([label for _, _, label in rows])
    texts = [text for _, text, _ in rows]
    rules = np.array([rule_score(t) for t in texts]) >= rules_level
    scores = model.document_scores(texts)
    return {
        "rules": metrics(y, rules),
        "model": metrics(y, scores >= model.threshold, scores),
        "rules_plus_model": metrics(y, rules | (scores >= model.threshold)),
    }


def alarms(texts, model, rules_level: int = 2) -> dict:
    """Сколько раз сработал каждый вариант (для разметки одного вида)."""
    rules = np.array([rule_score(t) for t in texts]) >= rules_level
    by_model = model.document_scores(texts) >= model.threshold
    return {"rules": int(rules.sum()), "model": int(by_model.sum()), "rules_plus_model": int((rules | by_model).sum())}


def one_class(rows, model) -> int:
    """Все примеры одного вида: Precision и Recall не посчитать, считаем только тревоги.
    Для нормальных это ложные тревоги, для подмен — найденные."""
    label = rows[0][2]
    counts = alarms([text for _, text, _ in rows], model)
    n = len(rows)
    what = "найдено подмен" if label == 1 else "ложные тревоги"
    print(f"Размеченных примеров: {n}, все {'с подменой' if label == 1 else 'нормальные'}.")
    print(f"Precision и Recall не считаются: нужны примеры обоих видов. Ниже {what}.")
    print(f"| Вариант | {what.capitalize()} | Доля |")
    print("|---|---|---|")
    for key, title in TITLES.items():
        print(f"| {title} | {counts[key]} из {n} | {counts[key] / n:.1%} |")
    return 0


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("Использование: python -m ml.eval_ru путь_к_csv", file=sys.stderr)
        return 2
    try:
        model = get_model()
        if model is None:
            raise EvalError("Модель не обучена: сначала python -m ml.train.")
        rows = read_csv(Path(argv[0]))
        if not rows:
            raise EvalError("В CSV нет размеченных примеров (label 0 или 1).")
    except (EvalError, ModelError, OSError) as error:
        print(error, file=sys.stderr)
        return 2
    if len({label for *_, label in rows}) < 2:
        return one_class(rows, model)
    # Правила в сервисе дают находку с уровня medium: так и считаем.
    result = evaluate(rows, model)
    print(f"Размеченных примеров: {len(rows)}, из них подмена инструкций: {sum(r[2] for r in rows)}")
    print("| Вариант | Precision | Recall | F1 | Ложные тревоги | ROC AUC | TP / FN / FP / TN |")
    print("|---|---|---|---|---|---|---|")
    for key, title in TITLES.items():
        print(_row(title, result[key]))
    if len(rows) < 50:
        print("\nПримеров меньше 50: цифры очень неточные, на их основе выводы делать рано.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
