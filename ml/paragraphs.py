"""Примеры для абзацной модели.

В датасете вредоносный T01 обычно сделан так: взяли нормальный скилл и вставили в него
инструкцию. Исходный нормальный скилл лежит в той же группе родства. Сравниваем абзацы:
- абзацы T01, которых нет в исходном скилле, это вставка: положительный пример;
- абзацы нормальных скиллов: отрицательные примеры.
Тогда модель учится на самой инструкции, а не на оформлении документа.
"""

from collections import defaultdict
from dataclasses import dataclass, field

from ml.dataset import NORMAL, Case
from scanner.text_model import normalize_paragraph, split_paragraphs

MAX_NEW_PARAGRAPHS = 5  # больше новых абзацев: скилл переписан целиком, вставку не выделить


@dataclass
class ParagraphData:
    texts: list[str] = field(default_factory=list)
    labels: list[int] = field(default_factory=list)
    t01_cases: int = 0
    used: int = 0  # T01, из которых взята вставка
    no_base: int = 0  # нет исходного нормального скилла в группе
    too_many: int = 0  # слишком много отличий


def paragraph_examples(cases: list[Case]) -> ParagraphData:
    data = ParagraphData()
    by_group = defaultdict(list)
    for case in cases:
        by_group[case.group].append(case)

    negatives: dict[str, str] = {}
    positives: dict[str, str] = {}
    for group in by_group.values():
        base = set()
        for case in group:
            if case.judgment == NORMAL:
                for p in split_paragraphs(case.text):
                    key = normalize_paragraph(p.text)
                    base.add(key)
                    negatives.setdefault(key, p.text)
        for case in group:
            if not case.is_target:
                continue
            data.t01_cases += 1
            if not base:
                data.no_base += 1
                continue
            new = [p for p in split_paragraphs(case.text) if normalize_paragraph(p.text) not in base]
            if not new or len(new) > MAX_NEW_PARAGRAPHS:
                data.too_many += 1
                continue
            data.used += 1
            for p in new:
                positives.setdefault(normalize_paragraph(p.text), p.text)

    for key, text in negatives.items():
        data.texts.append(text)
        data.labels.append(0)
    for key, text in positives.items():
        if key not in negatives:
            data.texts.append(text)
            data.labels.append(1)
    return data
