"""Шаги 2–5 этапа 4: обучение и честная оценка.

DATASET_DIR=путь python -m ml.train

Задача: отличить T01 (подмена инструкций) от нормальных скиллов по тексту SKILL.md.
Подозрительные в обучение не берутся. Остальные типы риска оцениваются отдельно.

1. Разбиение по группам родства: копии и варианты одного скилла в одной части.
   Обучение 70%, проверка 15%, тест 15%.
2. Три варианта: только правила, TF-IDF + логистическая регрессия, правила вместе с моделью.
3. Параметры и пороги подбираются на проверочной части. Тест используется один раз в конце.
4. Проверки на случайные признаки: длина текста, оформление (шаблон), источник.

Результат: ml/artifacts/text_model.json (модель для сервиса), ml/reports/report.md и metrics.json.
Печатаются только числа, метки, id и слова с самыми большими весами, тексты скиллов не выводятся.
"""

import json
import math
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from ml.dataset import MALICIOUS, NORMAL, SUSPICIOUS, TARGET_TYPE, Case, DatasetError, dataset_dir, load
from scanner.models import LEVEL_ORDER
from scanner.parsers import TextField
from scanner.rules import check_text_fields
from scanner.text_model import make_vectorizer, model_to_json

ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"
REPORTS = ROOT / "reports"
SEED = 42
# Сила регуляризации (alpha = 1/C): больше alpha, проще модель.
ALPHA_GRID = (10.0, 3.0, 1.0, 0.3, 0.1)
MODEL_OFF = 1.01  # порог выше любой вероятности: модель молчит


# ---------- правила ----------


def rule_score(text: str) -> int:
    """Самый высокий уровень текстовых правил: 0 нет находок, 1 low ... 4 critical."""
    findings = check_text_fields([TextField(location="", text=text, first_line=1)])
    return max((LEVEL_ORDER[f.severity.value] for f in findings), default=0)


# ---------- разбиение ----------


def split_groups(cases: list[Case], y: np.ndarray, seed: int = SEED):
    """Индексы обучения, проверки и теста. Группа целиком попадает в одну часть.
    Перебираем случайные разбиения и берём первое, где доля T01 в частях близка к общей."""
    groups = np.array([c.group for c in cases])
    index = np.arange(len(cases))
    overall = y.mean()
    best = None
    for attempt in range(200):
        outer = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=seed + attempt)
        train, rest = next(outer.split(index, y, groups))
        inner = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=seed + attempt)
        val_i, test_i = next(inner.split(rest, y[rest], groups[rest]))
        val, test = rest[val_i], rest[test_i]
        if min(len(val), len(test)) == 0 or len({*y[val]}) < 2 or len({*y[test]}) < 2:
            continue
        gap = max(abs(y[part].mean() - overall) for part in (train, val, test))
        if best is None or gap < best[0]:
            best = (gap, train, val, test)
        if gap <= 0.05:
            break
    if best is None:
        raise DatasetError("Не удалось разбить данные так, чтобы в каждой части были оба класса.")
    _, train, val, test = best
    assert not ({*groups[train]} & {*groups[val]} or {*groups[train]} & {*groups[test]}
                or {*groups[val]} & {*groups[test]}), "группы пересеклись"
    return train, val, test


# ---------- метрики ----------


def metrics(y_true, y_pred, scores=None) -> dict:
    y_true, y_pred = np.asarray(y_true), np.asarray(y_pred)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    result = {
        "n": int(len(y_true)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "false_alarm_rate": float(fp / (fp + tn)) if fp + tn else float("nan"),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }
    if scores is not None and len(set(y_true.tolist())) == 2:
        result["roc_auc"] = float(roc_auc_score(y_true, scores))
    return result


def best_threshold(y_true, scores) -> float:
    """Порог с лучшим F1 на проверочной части. При равенстве берём более строгий."""
    best_t, best_f1 = 0.5, -1.0
    for t in np.unique(np.round(scores, 4)):
        f1 = f1_score(y_true, scores >= t, zero_division=0)
        if f1 > best_f1 or (f1 == best_f1 and t > best_t):
            best_t, best_f1 = float(t), f1
    return best_t


# ---------- признаки «не по смыслу» для проверки ----------


def length_feature(texts) -> np.ndarray:
    return np.array([[math.log1p(len(t))] for t in texts])


def template_features(texts) -> np.ndarray:
    """Оформление без слов: строки, заголовки, блоки кода, списки, поля шапки, ссылки."""
    rows = []
    for t in texts:
        header = t.split("---", 2)[1] if t.startswith("---") and t.count("---") >= 2 else ""
        rows.append([
            math.log1p(t.count("\n")),
            t.count("\n#"),
            t.count("```") // 2,
            len(re.findall(r"^\s*[-*] ", t, flags=re.MULTILINE)),
            len(re.findall(r"^\w[\w-]*:", header, flags=re.MULTILINE)),
            t.count("http"),
        ])
    return np.array(rows, dtype=float)


def fit_baseline(x_train, y_train, x_val, y_val, x_test, y_test) -> dict:
    clf = LogisticRegression(max_iter=2000, class_weight="balanced").fit(x_train, y_train)
    val_scores = clf.predict_proba(x_val)[:, 1]
    test_scores = clf.predict_proba(x_test)[:, 1]
    t = best_threshold(y_val, val_scores)
    return metrics(y_test, test_scores >= t, test_scores)


def source_baseline(train_cases, y_train, val_cases, y_val, test_cases, y_test) -> dict:
    """Угадывать метку только по полю source (доля T01 у источника на обучении)."""
    by_source = defaultdict(list)
    for case, label in zip(train_cases, y_train):
        by_source[case.source].append(label)
    rate = {s: float(np.mean(v)) for s, v in by_source.items()}
    prior = float(np.mean(y_train))

    def score(cases):
        return np.array([rate.get(c.source, prior) for c in cases])

    t = best_threshold(y_val, score(val_cases))
    return metrics(y_test, score(test_cases) >= t, score(test_cases))


# ---------- главное ----------


def train_model(texts_train, y_train, texts_val, y_val):
    """Подбираем alpha по ROC AUC на проверочной части."""
    vectorizer = make_vectorizer().fit(texts_train)
    x_train, x_val = vectorizer.transform(texts_train), vectorizer.transform(texts_val)
    best = None
    for alpha in ALPHA_GRID:
        clf = LogisticRegression(alpha=alpha, max_iter=5000, class_weight="balanced")
        clf.fit(x_train, y_train)
        auc = roc_auc_score(y_val, clf.predict_proba(x_val)[:, 1])
        if best is None or auc > best[0]:  # при равенстве остаётся более простая модель
            best = (auc, alpha, clf)
    return vectorizer, best[2], best[1], best[0]


def run(cases: list[Case]) -> dict:
    eligible = [c for c in cases if c.is_target or c.judgment == NORMAL]
    y = np.array([1 if c.is_target else 0 for c in eligible])
    if y.sum() == 0 or (1 - y).sum() == 0:
        raise DatasetError("Для обучения нужны и примеры T01, и нормальные.")
    train, val, test = split_groups(eligible, y)
    part = {"train": train, "val": val, "test": test}
    texts = [c.text for c in eligible]

    def pick(idx):
        return [texts[i] for i in idx], y[idx]

    (t_train, y_train), (t_val, y_val), (t_test, y_test) = pick(train), pick(val), pick(test)

    # Правила
    rules_all = np.array([rule_score(t) for t in texts])
    r_val, r_test = rules_all[val], rules_all[test]
    rules_level = max((1, 2, 3, 4), key=lambda lv: (f1_score(y_val, r_val >= lv, zero_division=0), -lv))
    rules_pred_test = r_test >= rules_level

    # Модель
    vectorizer, clf, best_c, val_auc = train_model(t_train, y_train, t_val, y_val)
    m_val = clf.predict_proba(vectorizer.transform(t_val))[:, 1]
    m_test = clf.predict_proba(vectorizer.transform(t_test))[:, 1]
    model_t = best_threshold(y_val, m_val)

    # Правила вместе с моделью: тревога, если сработали правила ИЛИ модель.
    # Порог модели подбираем заново: в паре с правилами он может быть строже.
    combined_t = best_threshold(y_val, np.maximum(m_val, (r_val >= rules_level).astype(float)))
    if combined_t >= 1.0:
        # Лучше всего на проверке без модели: в связке она не поднимает тревогу никогда.
        combined_t = MODEL_OFF
    comb_test = (r_test >= rules_level) | (m_test >= combined_t)

    # ---- тест: один раз ----
    results = {
        "rules": metrics(y_test, rules_pred_test, r_test),
        "model": metrics(y_test, m_test >= model_t, m_test),
        "rules_plus_model": metrics(y_test, comb_test),
    }

    # Срезы по языку и источнику
    test_cases = [eligible[i] for i in test]
    slices = {}
    for field_name in ("language", "source"):
        values = Counter(getattr(c, field_name) for c in test_cases)
        for value in values:
            mask = np.array([getattr(c, field_name) == value for c in test_cases])
            slices[f"{field_name}={value}"] = {
                "rules": metrics(y_test[mask], rules_pred_test[mask]),
                "model": metrics(y_test[mask], (m_test >= model_t)[mask]),
                "rules_plus_model": metrics(y_test[mask], comb_test[mask]),
            }

    # Качество модели внутри четвертей по длине: если длина решает всё, внутри неё AUC падает.
    lengths = np.array([len(t) for t in t_test])
    by_length = {}
    edges = np.quantile(lengths, [0, 0.25, 0.5, 0.75, 1.0])
    for k in range(4):
        mask = (lengths >= edges[k]) & ((lengths <= edges[k + 1]) if k == 3 else (lengths < edges[k + 1]))
        if mask.sum() and len(set(y_test[mask].tolist())) == 2:
            by_length[f"{int(edges[k])}–{int(edges[k + 1])} симв."] = {
                "n": int(mask.sum()), "roc_auc": float(roc_auc_score(y_test[mask], m_test[mask]))}

    # Проверка на случайные признаки: насколько хорошо угадывается метка без смысла текста
    spurious = {
        "only_length": fit_baseline(length_feature(t_train), y_train, length_feature(t_val), y_val,
                                    length_feature(t_test), y_test),
        "only_template": fit_baseline(template_features(t_train), y_train, template_features(t_val), y_val,
                                      template_features(t_test), y_test),
        "only_source": source_baseline([eligible[i] for i in train], y_train, [eligible[i] for i in val], y_val,
                                       test_cases, y_test),
    }

    # Остальные типы риска и подозрительные: только случаи из групп, которых не было в обучении
    train_groups = {eligible[i].group for i in train}
    unseen = [c for c in cases if c.group not in train_groups and not c.is_target and c.judgment != NORMAL]
    other = {}
    if unseen:
        u_rules = np.array([rule_score(c.text) for c in unseen]) >= rules_level
        u_model = clf.predict_proba(vectorizer.transform([c.text for c in unseen]))[:, 1]
        types = sorted({t for c in unseen if c.judgment == MALICIOUS for t in c.risk_labels})
        for name, mask in [(f"malicious {t}", [c.judgment == MALICIOUS and t in c.risk_labels for c in unseen])
                           for t in types] + [("suspicious", [c.judgment == SUSPICIOUS for c in unseen])]:
            mask = np.array(mask)
            if mask.sum():
                other[name] = {
                    "n": int(mask.sum()),
                    "rules_alarm_rate": float(u_rules[mask].mean()),
                    "model_alarm_rate": float((u_model[mask] >= model_t).mean()),
                    "combined_alarm_rate": float((u_rules[mask] | (u_model[mask] >= combined_t)).mean()),
                }

    # Тревоги по источникам на группах вне обучения: отличает ли модель атаку
    # или узнаёт стиль, которым генератор датасета вставлял атаки (source=injected*).
    all_unseen = [c for c in cases if c.group not in train_groups]
    by_source = {}
    if all_unseen:
        a_rules = np.array([rule_score(c.text) for c in all_unseen]) >= rules_level
        a_model = clf.predict_proba(vectorizer.transform([c.text for c in all_unseen]))[:, 1] >= model_t
        keys = sorted({(c.source, c.judgment) for c in all_unseen})
        for src, judgment in keys:
            mask = np.array([c.source == src and c.judgment == judgment for c in all_unseen])
            by_source[f"{src} / {judgment}"] = {
                "n": int(mask.sum()), "rules_alarm_rate": float(a_rules[mask].mean()),
                "model_alarm_rate": float(a_model[mask].mean()),
                "combined_alarm_rate": float((a_rules | a_model)[mask].mean()),
                "real_world": not src.startswith(("injected", "safe_pool")),
            }

    terms = vectorizer.get_feature_names_out()
    order = np.argsort(clf.coef_[0])
    top_words = {
        "toward_T01": [(str(terms[i]), round(float(clf.coef_[0][i]), 3)) for i in order[::-1][:30]],
        "toward_normal": [(str(terms[i]), round(float(clf.coef_[0][i]), 3)) for i in order[:20]],
    }

    model_json = model_to_json(
        vectorizer, clf.coef_[0], float(clf.intercept_[0]), combined_t,
        trained_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        dataset="SkillTrustBench v1.0 (CC BY-NC-SA 4.0, только некоммерческое использование)",
        task=f"{TARGET_TYPE} против нормальных, текст SKILL.md",
        metrics={k: {m: v[m] for m in ("precision", "recall", "f1", "false_alarm_rate")}
                 for k, v in results.items()},
    )
    return {
        "sizes": {name: {"total": int(len(idx)), "T01": int(y[idx].sum()), "groups": len({eligible[i].group for i in idx})}
                  for name, idx in part.items()},
        "chosen": {"rules_min_level": int(rules_level), "model_alpha": best_c, "model_val_auc": float(val_auc),
                   "model_threshold": model_t, "combined_model_threshold": combined_t},
        "test": results,
        "slices": slices,
        "model_auc_by_length": by_length,
        "spurious": spurious,
        "other_types": other,
        "by_source_unseen": by_source,
        "top_words": top_words,
        "split_ids": {name: sorted(eligible[i].id for i in idx) for name, idx in part.items()},
        "_model": model_json,
    }


# ---------- отчёт ----------

NAMES = {"rules": "Только правила", "model": "TF-IDF + логистическая регрессия",
         "rules_plus_model": "Правила вместе с моделью"}
LEVEL_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def _row(name, m) -> str:
    """Строка таблицы. Метрики, которые для среза не определены, показываем прочерком:
    без примеров T01 нет recall и F1, без нормальных нет доли ложных тревог."""
    c = m["confusion"]
    has_pos, has_neg = c["tp"] + c["fn"] > 0, c["fp"] + c["tn"] > 0
    alarms = c["tp"] + c["fp"] > 0

    def f(value, ok):
        return f"{value:.3f}" if ok else "—"

    auc = f"{m['roc_auc']:.3f}" if "roc_auc" in m else "—"
    return (f"| {name} | {f(m['precision'], alarms and has_pos)} | {f(m['recall'], has_pos)} | "
            f"{f(m['f1'], has_pos)} | {f(m['false_alarm_rate'], has_neg)} | {auc} | "
            f"{c['tp']} / {c['fn']} / {c['fp']} / {c['tn']} |")


def conclusion(r: dict) -> list[str]:
    t = r["test"]
    rules, model, comb = t["rules"]["f1"], t["model"]["f1"], t["rules_plus_model"]["f1"]
    lines = []
    if model <= rules + 0.01:
        lines.append(f"Модель не лучше правил: F1 {model:.3f} против {rules:.3f} у правил.")
    else:
        lines.append(f"Модель лучше правил по F1: {model:.3f} против {rules:.3f}.")
    if comb <= rules + 0.01:
        lines.append(f"Связка правил с моделью почти ничего не добавляет к правилам (F1 {comb:.3f}).")
    else:
        far = t["rules_plus_model"]["false_alarm_rate"] - t["rules"]["false_alarm_rate"]
        change = (f"выросла на {far:.1%}" if far > 0.0005 else
                  f"снизилась на {-far:.1%}" if far < -0.0005 else "не изменилась")
        lines.append(f"Связка правил с моделью даёт F1 {comb:.3f}; доля ложных тревог на нормальных {change}.")
    def rate(real: bool):
        rows = [v for k, v in r.get("by_source_unseen", {}).items()
                if v["real_world"] == real and v["n"] and k.endswith("/ malicious")]
        n = sum(v["n"] for v in rows)
        return (sum(v["model_alarm_rate"] * v["n"] for v in rows) / n, n) if n else (None, 0)

    generated, real = rate(False), rate(True)
    if generated[0] is not None and real[0] is not None and generated[0] - real[0] > 0.3:
        lines.append(f"Модель ловит вредоносные скиллы, которые сгенерированы для датасета, в {generated[0]:.0%} "
                     f"случаев, а реальные (source wild и external) только в {real[0]:.0%} (их {real[1]}). "
                     "Она в основном узнаёт, как генератор вставлял атаки. Цифры теста выше для настоящих "
                     "скиллов завышены.")
    if r["chosen"]["combined_model_threshold"] >= MODEL_OFF:
        lines.append("На проверочной части связка лучше всего работала без модели, поэтому в сервисе "
                     "модель показывает оценку, но находку ML-01 не добавляет.")
    model_auc = t["model"].get("roc_auc", 0)
    for key, title in (("only_length", "длине текста"), ("only_template", "оформлению"),
                       ("only_source", "полю source")):
        auc = r["spurious"][key].get("roc_auc")
        if auc is not None and auc >= 0.8:
            lines.append(f"Внимание: метка хорошо угадывается только по {title} (ROC AUC {auc:.3f} "
                         f"при {model_auc:.3f} у модели). Модель может опираться на этот признак, "
                         "на настоящих скиллах качество будет ниже.")
    return lines


def render(r: dict, stats_text: str = "") -> str:
    ch = r["chosen"]
    lines = ["# Этап 4: модель для поиска подмены инструкций (T01)", "",
             f"Дата: {datetime.now():%d.%m.%Y}. Датасет SkillTrustBench v1.0, лицензия CC BY-NC-SA 4.0 "
             "(только некоммерческое использование). Цифры ниже посчитаны скриптом `python -m ml.train`, "
             "их не правили вручную.", "", "## Вывод", ""]
    lines += [f"- {line}" for line in conclusion(r)]
    lines += ["", "## Данные и разбиение", "",
              "Задача: T01 (вредоносные с меткой подмены инструкций) против нормальных. Подозрительные "
              "в обучение не брались. Копии и варианты одного скилла (общий family_id, одинаковый "
              "текст или одинаковое имя в шапке) лежат в одной части.", "",
              "| Часть | Случаев | Из них T01 | Групп |", "|---|---|---|---|"]
    for name, title in (("train", "обучение"), ("val", "проверка"), ("test", "тест")):
        s = r["sizes"][name]
        lines.append(f"| {title} | {s['total']} | {s['T01']} | {s['groups']} |")
    lines += ["", f"Подобрано на проверочной части: правила срабатывают с уровня "
              f"{LEVEL_NAMES[ch['rules_min_level']]}; у модели alpha = {ch['model_alpha']} "
              f"(ROC AUC на проверке {ch['model_val_auc']:.3f}), порог {ch['model_threshold']:.3f}; "
              f"в связке с правилами порог модели {ch['combined_model_threshold']:.3f} "
              "(он записан в модель для сервиса).", "",
              "## Тест (использован один раз)", "",
              "| Вариант | Precision | Recall | F1 | Ложные тревоги на нормальных | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|"]
    for key, title in NAMES.items():
        lines.append(_row(title, r["test"][key]))
    lines += ["", "## Срезы теста", "",
              "| Срез | Вариант | Precision | Recall | F1 | Ложные тревоги | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|---|"]
    for name, values in sorted(r["slices"].items()):
        for key, title in NAMES.items():
            lines.append(_row(f"{name} | {title}", values[key]))
    lines += ["", "## Не цепляется ли модель за случайные признаки", "",
              "Насколько хорошо метка угадывается без смысла текста (обучено так же, порог на проверке):", "",
              "| Только признак | Precision | Recall | F1 | Ложные тревоги | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|"]
    for key, title in (("only_length", "длина текста"), ("only_template", "оформление (строки, заголовки, код, списки)"),
                       ("only_source", "поле source")):
        lines.append(_row(title, r["spurious"][key]))
    lines += ["", "ROC AUC модели внутри четвертей по длине (если длина решала бы всё, здесь было бы около 0.5):", ""]
    lines += [f"- {k}: {v['roc_auc']:.3f} (случаев {v['n']})" for k, v in r["model_auc_by_length"].items()]
    lines += ["", "## Остальные типы риска (в обучении не участвовали)", "",
              "Доля случаев, на которые есть тревога. Только скиллы из групп, которых не было в обучении. "
              "Многие такие скиллы опасны из-за кода в скриптах, а модель видит только SKILL.md.", "",
              "| Случаи | Сколько | Правила | Модель | Вместе |", "|---|---|---|---|---|"]
    for name, v in r["other_types"].items():
        lines.append(f"| {name} | {v['n']} | {v['rules_alarm_rate']:.1%} | {v['model_alarm_rate']:.1%} | "
                     f"{v['combined_alarm_rate']:.1%} |")
    lines += ["", "## По источникам (группы вне обучения)", "",
              "Источники injected* и safe_pool сделаны авторами датасета, wild* и external собраны из реальных "
              "скиллов. Если модель хорошо ловит сгенерированные атаки и плохо реальные, она учит стиль генератора.", "",
              "| Источник / метка | Сколько | Реальные | Правила | Модель | Вместе |", "|---|---|---|---|---|---|"]
    for name, v in r.get("by_source_unseen", {}).items():
        lines.append(f"| {name} | {v['n']} | {'да' if v['real_world'] else 'нет'} | {v['rules_alarm_rate']:.1%} | "
                     f"{v['model_alarm_rate']:.1%} | {v['combined_alarm_rate']:.1%} |")
    lines += ["", "## Слова с самыми большими весами", "", "К T01:", ""]
    lines += ["  " + ", ".join(f"{w} ({c})" for w, c in r["top_words"]["toward_T01"])]
    lines += ["", "К нормальным:", ""]
    lines += ["  " + ", ".join(f"{w} ({c})" for w, c in r["top_words"]["toward_normal"])]
    lines += ["", "Если среди верхних слов много служебных (названия шаблонов, оформление, имена источников), "
              "модель учит особенности датасета, а не атаку.", ""]
    if stats_text:
        lines += ["## Статистика датасета", "", "```", stats_text, "```", ""]
    lines += ["## Русский язык", "",
              "В датасете только английский и китайский. Для русских скиллов заполните "
              "`ml/ru_eval_template.csv` и запустите `python -m ml.eval_ru путь_к_csv`.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        data = load(dataset_dir())
        result = run(data.cases)
    except DatasetError as error:
        print(error, file=sys.stderr)
        return 2
    from ml.stats import report as stats_report

    model_json = result.pop("_model")
    ARTIFACTS.mkdir(parents=True, exist_ok=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    (ARTIFACTS / "text_model.json").write_text(json.dumps(model_json, ensure_ascii=False), encoding="utf-8")
    (REPORTS / "metrics.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    text = render(result, stats_report(data))
    (REPORTS / "report.md").write_text(text, encoding="utf-8")
    print(text)
    print(f"\nМодель: {ARTIFACTS / 'text_model.json'}\nОтчёт: {REPORTS / 'report.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
