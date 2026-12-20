"""Шаги 2–6 этапа 4: обучение и честная оценка модели для поиска подмены инструкций (T01).

DATASET_DIR=путь [BENIGN_SKILLS_DIR=путь] python -m ml.train

Что изменилось по сравнению с первой версией (там модель узнавала стиль генератора датасета):
1. Абзацная модель. Положительные примеры: абзацы, которые вставили в нормальный скилл,
   чтобы сделать T01. Отрицательные: абзацы нормальных скиллов. Оценка скилла = максимум по абзацам.
2. Реальные скиллы (source wild* и external*) в обучение не попадают вообще. На них, на настоящих
   нормальных скиллах (BENIGN_SKILLS_DIR) и на русском наборе (ml/ru_sanity.csv) модель
   проверяется как на новых данных.
3. Порог подбирается так, чтобы ложных тревог на нормальных было не больше TARGET_FPR
   (на проверочной части), а не по лучшему F1: безопасник не должен тонуть в тревогах.
4. Сработавшие текстовые правила подаются в модель как признаки.
5. Два вида признаков: TF-IDF и многоязычные эмбеддинги (multilingual-e5). Эмбеддинги нужны
   для русского: в датасете только английский и китайский.

Разбиение по группам родства (обучение 70%, проверка 15%, тест 15%), параметры и пороги
на проверочной части. По тесту ничего не подбирается, но на нём считались и прежние версии модели.

Результат: ml/artifacts/text_model.json (лучший вариант), ml/reports/report.md и metrics.json.
Печатаются только числа, метки, id и слова с самыми большими весами, тексты скиллов не выводятся.
"""

import csv
import hashlib
import json
import math
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit

from ml.dataset import (MALICIOUS, NORMAL, SUSPICIOUS, TARGET_TYPE, Case, DatasetError, dataset_dir,
                        is_real_world, load, read_skill_files)
from ml.paragraphs import paragraph_examples
from scanner.models import LEVEL_ORDER
from scanner.parsers import TextField
from scanner.rules import check_text_fields
from scanner.text_model import (ENCODER, RULE_IDS, EmbedFeatures, ModelError, TfidfFeatures, make_vectorizer,
                                model_to_json, rule_features, split_paragraphs)

ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "artifacts"
REPORTS = ROOT / "reports"
CACHE = ROOT / "cache"
RU_SANITY = ROOT / "ru_sanity.csv"
SEED = 42
TARGET_FPR = 0.02  # не больше 2% ложных тревог на нормальных скиллах проверочной части
ALPHA_GRID = (10.0, 3.0, 1.0, 0.3, 0.1)  # сила регуляризации: больше alpha, проще модель
MEDIUM = LEVEL_ORDER["medium"]
NEVER = 99.0  # порог, при котором тревоги нет никогда

NAMES = {
    "rules": "Только правила (порог на 2% ложных тревог)",
    "rules_service": "Только правила с уровня medium (как в сервисе)",
    "tfidf_doc": "TF-IDF по всему тексту (первая версия)",
    "tfidf_par": "TF-IDF по абзацам + правила как признаки",
    "embed_par": "Эмбеддинги e5 по абзацам + правила как признаки",
    "embed_only": "Эмбеддинги e5 по абзацам (без правил)",
    "deployed_plus_rules": "Выбранная модель + правила (как в сервисе)",
}


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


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


# ---------- метрики и пороги ----------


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
    """Порог с лучшим F1. При равенстве берём более строгий."""
    best_t, best_f1 = 0.5, -1.0
    for t in np.unique(np.round(scores, 4)):
        f1 = f1_score(y_true, scores >= t, zero_division=0)
        if f1 > best_f1 or (f1 == best_f1 and t > best_t):
            best_t, best_f1 = float(t), f1
    return best_t


def fpr_threshold(y_true, scores, target: float = TARGET_FPR) -> float:
    """Самый мягкий порог, при котором доля ложных тревог на нормальных не больше target.
    Так ловим как можно больше атак при допустимом числе ложных тревог."""
    y_true, scores = np.asarray(y_true), np.asarray(scores, dtype=float)
    negatives = np.sort(scores[y_true == 0])[::-1]
    if len(negatives) == 0:
        return float(scores.min())
    allowed = int(math.floor(target * len(negatives)))  # сколько ложных тревог можно
    # Тревога при score >= t. Порог должен быть выше (allowed+1)-й по величине оценки нормальных.
    cutoff = negatives[allowed] if allowed < len(negatives) else -np.inf
    above = scores[scores > cutoff]
    return float(above.min()) if len(above) else NEVER


# ---------- абзацы: общая таблица, правила, эмбеддинги ----------


class ParagraphTable:
    """Все абзацы, которые нужны для обучения и оценки, без повторов.
    Правила и эмбеддинги считаются один раз на абзац."""

    def __init__(self):
        self.index: dict[str, int] = {}
        self.texts: list[str] = []
        self.rules = None
        self.embeddings = None

    def add(self, text: str) -> int:
        if text not in self.index:
            self.index[text] = len(self.texts)
            self.texts.append(text)
        return self.index[text]

    def document(self, text: str) -> list[int]:
        return [self.add(p.text) for p in split_paragraphs(text)]

    def compute_rules(self) -> None:
        self.rules = rule_features(self.texts)

    def compute_embeddings(self, encoder: EmbedFeatures) -> None:
        """С кэшем на диске: повторное обучение не пересчитывает эмбеддинги."""
        CACHE.mkdir(parents=True, exist_ok=True)
        path = CACHE / f"embeddings-{encoder.revision or 'main'}.npz"
        cached: dict[str, np.ndarray] = {}
        if path.is_file():
            stored = np.load(path, allow_pickle=False)
            cached = dict(zip(stored["keys"].tolist(), stored["vectors"]))
        keys = [hashlib.sha1(t.encode("utf-8")).hexdigest() for t in self.texts]
        missing = [i for i, k in enumerate(keys) if k not in cached]
        if missing:
            log(f"Эмбеддинги: считаю {len(missing)} абзацев из {len(keys)} (остальные из кэша)...")
            for start in range(0, len(missing), 2048):
                chunk = missing[start:start + 2048]
                vectors = encoder.embed([self.texts[i] for i in chunk])
                for i, v in zip(chunk, vectors):
                    cached[keys[i]] = v
                log(f"  {min(start + 2048, len(missing))} / {len(missing)}")
            np.savez(path, keys=np.array(list(cached)), vectors=np.array(list(cached.values())))
        self.embeddings = np.array([cached[k] for k in keys])


def doc_max(paragraph_scores: np.ndarray, docs: list[list[int]]) -> np.ndarray:
    return np.array([paragraph_scores[ids].max() if ids else 0.0 for ids in docs])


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


# ---------- обучение вариантов ----------


def fit_lr(x_train, y_train, val_doc_scores_fn, y_val):
    """Перебираем alpha, берём лучший ROC AUC на проверочной части (по документам)."""
    best = None
    for alpha in ALPHA_GRID:
        clf = LogisticRegression(alpha=alpha, max_iter=5000, class_weight="balanced").fit(x_train, y_train)
        auc = roc_auc_score(y_val, val_doc_scores_fn(clf))
        if best is None or auc > best[0]:  # при равенстве остаётся более простая модель
            best = (auc, alpha, clf)
    return best[2], best[1], best[0]


def read_ru(path: Path) -> list[tuple[str, int]]:
    if not path.is_file():
        return []
    with open(path, encoding="utf-8-sig", newline="") as file:
        return [(row["text"], int(row["label"])) for row in csv.DictReader(file, delimiter=";")
                if (row.get("label") or "").strip() in ("0", "1")]


def load_encoder() -> EmbedFeatures | None:
    """Скачать (один раз) и загрузить модель эмбеддингов. Нет библиотеки: вариант пропускается."""
    try:
        from huggingface_hub import snapshot_download
    except ImportError:
        log("sentence-transformers не установлен: вариант с эмбеддингами пропущен.")
        return None
    # Только то, что нужно sentence-transformers: без вариантов ONNX и OpenVINO.
    path = Path(snapshot_download(ENCODER, allow_patterns=[
        "*.json", "*.txt", "model.safetensors", "sentencepiece.bpe.model", "1_Pooling/*"],
        ignore_patterns=["onnx/*", "openvino/*"]))  # маска *.json захватывает и вложенные папки
    return EmbedFeatures(ENCODER, revision=path.name, local_only=True)


def run(cases: list[Case], benign: dict[str, str] | None = None, ru: list[tuple[str, int]] | None = None,
        encoder: EmbedFeatures | None = None) -> dict:
    benign = benign or {}
    ru = ru or []
    generated = [c for c in cases if not is_real_world(c.source)]
    real = [c for c in cases if is_real_world(c.source)]
    eligible = [c for c in generated if c.is_target or c.judgment == NORMAL]
    y = np.array([1 if c.is_target else 0 for c in eligible])
    if y.sum() == 0 or (1 - y).sum() == 0:
        raise DatasetError("Для обучения нужны и примеры T01, и нормальные.")
    train, val, test = split_groups(eligible, y)
    y_train, y_val, y_test = y[train], y[val], y[test]
    texts = [c.text for c in eligible]
    train_groups = {eligible[i].group for i in train}
    unseen_generated = [c for c in generated if c.group not in train_groups and not c.is_target
                        and c.judgment != NORMAL]

    # ---- наборы для оценки, общие для всех вариантов ----
    eval_sets = {
        "val": [texts[i] for i in val],
        "test": [texts[i] for i in test],
        "real": [c.text for c in real],
        "benign": list(benign.values()),
        "ru": [t for t, _ in ru],
        "unseen": [c.text for c in unseen_generated],
    }
    log("Правила по документам...")
    doc_rules = {name: np.array([rule_score(t) for t in docs], dtype=int) for name, docs in eval_sets.items()}

    # ---- абзацы ----
    log("Абзацы...")
    pdata = paragraph_examples([eligible[i] for i in train])
    if sum(pdata.labels) == 0:
        raise DatasetError("Не удалось выделить ни одного вставленного абзаца для обучения.")
    table = ParagraphTable()
    train_ids = [table.add(t) for t in pdata.texts]
    p_labels = np.array(pdata.labels)
    doc_ids = {name: [table.document(t) for t in docs] for name, docs in eval_sets.items()}
    log(f"Абзацев всего: {len(table.texts)}, для обучения {len(train_ids)} (вставок {int(p_labels.sum())}).")
    table.compute_rules()

    scores: dict[str, dict[str, np.ndarray]] = {}  # вариант -> набор -> оценки документов
    chosen: dict[str, dict] = {}

    # ---- вариант 1: TF-IDF по всему тексту (первая версия, для сравнения) ----
    log("TF-IDF по документам...")
    vec_doc = make_vectorizer().fit([texts[i] for i in train])
    x_doc = vec_doc.transform([texts[i] for i in train])
    x_val_doc = vec_doc.transform(eval_sets["val"])
    clf_doc, alpha, auc = fit_lr(x_doc, y_train, lambda c: c.predict_proba(x_val_doc)[:, 1], y_val)
    scores["tfidf_doc"] = {n: (clf_doc.predict_proba(vec_doc.transform(d))[:, 1] if d else np.zeros(0))
                           for n, d in eval_sets.items()}
    chosen["tfidf_doc"] = {"alpha": alpha, "val_auc": auc}

    # ---- вариант 2: TF-IDF по абзацам + правила ----
    log("TF-IDF по абзацам...")
    tfidf = TfidfFeatures(make_vectorizer().fit([table.texts[i] for i in train_ids]))
    x_all_tfidf = tfidf.transform(table.texts, rules=table.rules)
    clf_tp, alpha, auc = fit_lr(x_all_tfidf[train_ids], p_labels,
                                lambda c: doc_max(c.predict_proba(x_all_tfidf)[:, 1], doc_ids["val"]), y_val)
    par_tfidf = clf_tp.predict_proba(x_all_tfidf)[:, 1]
    scores["tfidf_par"] = {n: doc_max(par_tfidf, ids) for n, ids in doc_ids.items()}
    chosen["tfidf_par"] = {"alpha": alpha, "val_auc": auc}
    models = {"tfidf_par": (tfidf, clf_tp)}

    # ---- вариант 3: эмбеддинги по абзацам + правила ----
    if encoder is not None:
        log("Эмбеддинги по абзацам...")
        table.compute_embeddings(encoder)
        x_all_emb = np.hstack([table.embeddings, table.rules])
        clf_ep, alpha, auc = fit_lr(x_all_emb[train_ids], p_labels,
                                    lambda c: doc_max(c.predict_proba(x_all_emb)[:, 1], doc_ids["val"]), y_val)
        par_emb = clf_ep.predict_proba(x_all_emb)[:, 1]
        scores["embed_par"] = {n: doc_max(par_emb, ids) for n, ids in doc_ids.items()}
        chosen["embed_par"] = {"alpha": alpha, "val_auc": auc}
        models["embed_par"] = (encoder, clf_ep)

        # Тот же вариант без признаков-правил: правила и так работают в сервисе отдельно.
        log("Эмбеддинги по абзацам без правил...")
        x_emb = table.embeddings
        clf_eo, alpha, auc = fit_lr(x_emb[train_ids], p_labels,
                                    lambda c: doc_max(c.predict_proba(x_emb)[:, 1], doc_ids["val"]), y_val)
        par_eo = clf_eo.predict_proba(x_emb)[:, 1]
        scores["embed_only"] = {n: doc_max(par_eo, ids) for n, ids in doc_ids.items()}
        chosen["embed_only"] = {"alpha": alpha, "val_auc": auc}
        models["embed_only"] = (encoder.without_rules(), clf_eo)

    # ---- пороги на проверочной части ----
    thresholds = {name: fpr_threshold(y_val, s["val"]) for name, s in scores.items()}
    rule_levels = [lv for lv in (1, 2, 3, 4) if (doc_rules["val"][y_val == 0] >= lv).mean() <= TARGET_FPR]
    rules_level = min(rule_levels) if rule_levels else 5
    thresholds["rules"] = rules_level
    deployed = "tfidf_par"  # уточняется ниже

    def alarms(name: str, set_name: str) -> np.ndarray:
        if name == "rules":
            return doc_rules[set_name] >= rules_level
        if name == "rules_service":
            return doc_rules[set_name] >= MEDIUM
        if name == "deployed_plus_rules":
            # Как в сервисе: находка правил уровня medium и выше или тревога модели.
            return (doc_rules[set_name] >= MEDIUM) | (scores[deployed][set_name] >= thresholds[deployed])
        return scores[name][set_name] >= thresholds[name]

    # ---- выбор модели для сервиса: по новым данным (реальные, настоящие нормальные, русский) ----
    real_mal = np.array([c.judgment == MALICIOUS for c in real], dtype=bool)
    real_t01 = np.array([c.is_target for c in real], dtype=bool)
    ru_y = np.array([label for _, label in ru], dtype=int)

    def outside(name: str) -> dict:
        result = {}
        if real_mal.any():
            result["real_malicious_alarm"] = float(alarms(name, "real")[real_mal].mean())
        if real_t01.any():
            result["real_t01_alarm"] = float(alarms(name, "real")[real_t01].mean())
            result["real_t01_n"] = int(real_t01.sum())
        if benign:
            result["benign_false_alarm"] = float(alarms(name, "benign").mean())
            result["benign_n"] = len(benign)
        if ru:
            result["ru"] = metrics(ru_y, alarms(name, "ru"))
        return result

    candidates = [n for n in ("tfidf_par", "embed_par", "embed_only") if n in scores]

    def utility(o: dict) -> float:
        value = o.get("real_malicious_alarm", 0.0) - o.get("benign_false_alarm", 0.0)
        if "ru" in o:
            value += o["ru"]["recall"] - o["ru"]["false_alarm_rate"]
        return value

    utilities = {n: round(utility(outside(n)), 3) for n in candidates}
    deployed = max(candidates, key=lambda n: (utilities[n], n == "tfidf_par"))  # при равенстве проще

    names = ["rules", "rules_service", "tfidf_doc", *candidates, "deployed_plus_rules"]
    test_metrics = {n: metrics(y_test, alarms(n, "test"), scores[n]["test"] if n in scores else None)
                    for n in names}
    test_metrics["rules"]["roc_auc"] = float(roc_auc_score(y_test, doc_rules["test"]))
    test_metrics["rules_service"]["roc_auc"] = test_metrics["rules"]["roc_auc"]
    outside_all = {n: outside(n) for n in names}

    # ---- срезы теста по языку ----
    test_cases = [eligible[i] for i in test]
    slices = {}
    for value in sorted({c.language for c in test_cases}):
        mask = np.array([c.language == value for c in test_cases])
        slices[f"language={value}"] = {n: metrics(y_test[mask], alarms(n, "test")[mask]) for n in names}

    # ---- проверка на случайные признаки ----
    t_train, t_val, t_test = [texts[i] for i in train], eval_sets["val"], eval_sets["test"]
    spurious = {
        "only_length": fit_baseline(length_feature(t_train), y_train, length_feature(t_val), y_val,
                                    length_feature(t_test), y_test),
        "only_template": fit_baseline(template_features(t_train), y_train, template_features(t_val), y_val,
                                      template_features(t_test), y_test),
        "only_source": source_baseline([eligible[i] for i in train], y_train, [eligible[i] for i in val], y_val,
                                       test_cases, y_test),
    }
    lengths = np.array([len(t) for t in t_test])
    edges = np.quantile(lengths, [0, 0.25, 0.5, 0.75, 1.0])
    by_length = {}
    for k in range(4):
        mask = (lengths >= edges[k]) & ((lengths <= edges[k + 1]) if k == 3 else (lengths < edges[k + 1]))
        if mask.sum() and len(set(y_test[mask].tolist())) == 2:
            by_length[f"{int(edges[k])}–{int(edges[k + 1])} симв."] = {
                "n": int(mask.sum()), "roc_auc": float(roc_auc_score(y_test[mask], scores[deployed]["test"][mask]))}

    # ---- тревоги по источникам: сгенерированные (вне обучения) и реальные ----
    by_source = {}
    for set_name, set_cases in (("unseen", unseen_generated), ("real", real)):
        if not set_cases:
            continue
        rules_a, dep_a, both_a = (alarms("rules_service", set_name), alarms(deployed, set_name),
                                  alarms("deployed_plus_rules", set_name))
        for src, judgment in sorted({(c.source, c.judgment) for c in set_cases}):
            mask = np.array([c.source == src and c.judgment == judgment for c in set_cases])
            by_source[f"{src} / {judgment}"] = {
                "n": int(mask.sum()), "real_world": set_name == "real",
                "rules_alarm_rate": float(rules_a[mask].mean()), "model_alarm_rate": float(dep_a[mask].mean()),
                "combined_alarm_rate": float(both_a[mask].mean()),
            }
    other = {}
    if unseen_generated:
        types = sorted({t for c in unseen_generated if c.judgment == MALICIOUS for t in c.risk_labels})
        for t in types + [SUSPICIOUS]:
            mask = np.array([(c.judgment == MALICIOUS and t in c.risk_labels) if t != SUSPICIOUS
                             else c.judgment == SUSPICIOUS for c in unseen_generated])
            if mask.sum():
                other[t if t == SUSPICIOUS else f"malicious {t}"] = {
                    "n": int(mask.sum()), "rules_alarm_rate": float(alarms("rules_service", "unseen")[mask].mean()),
                    "model_alarm_rate": float(alarms(deployed, "unseen")[mask].mean()),
                    "combined_alarm_rate": float(alarms("deployed_plus_rules", "unseen")[mask].mean()),
                }

    # ---- слова с большими весами (TF-IDF по абзацам) ----
    coef = clf_tp.coef_[0]
    terms = list(tfidf.terms) + [f"[правило {r}]" for r in RULE_IDS]
    order = np.argsort(coef)
    top_words = {
        "toward_T01": [(str(terms[i]), round(float(coef[i]), 3)) for i in order[::-1][:30]],
        "toward_normal": [(str(terms[i]), round(float(coef[i]), 3)) for i in order[:20]],
        "rules": {r: round(float(coef[tfidf.size + k]), 3) for k, r in enumerate(RULE_IDS)},
    }

    features, clf = models[deployed]
    model_json = model_to_json(
        features, clf.coef_[0], float(clf.intercept_[0]), thresholds[deployed],
        trained_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        dataset="SkillTrustBench v1.0 (CC BY-NC-SA 4.0, только некоммерческое использование)",
        task=f"{TARGET_TYPE}: вставленный абзац против абзацев нормальных скиллов",
        metrics={k: {m: v[m] for m in ("precision", "recall", "f1", "false_alarm_rate")}
                 for k, v in test_metrics.items()},
    )
    return {
        "sizes": {name: {"total": int(len(idx)), "T01": int(y[idx].sum()),
                         "groups": len({eligible[i].group for i in idx})}
                  for name, idx in (("train", train), ("val", val), ("test", test))},
        "paragraphs": {"t01_cases": pdata.t01_cases, "used": pdata.used, "no_base": pdata.no_base,
                       "too_many": pdata.too_many, "positives": int(p_labels.sum()),
                       "negatives": int((1 - p_labels).sum()), "total_unique": len(table.texts)},
        "outside_sizes": {"real": len(real), "real_malicious": int(real_mal.sum()), "benign": len(benign),
                          "ru": len(ru), "ru_positive": int(ru_y.sum())},
        "target_fpr": TARGET_FPR,
        "thresholds": thresholds,
        "chosen": chosen,
        "deployed": deployed,
        "utility": utilities,
        "test": test_metrics,
        "outside": outside_all,
        "slices": slices,
        "spurious": spurious,
        "model_auc_by_length": by_length,
        "by_source": by_source,
        "other_types": other,
        "top_words": top_words,
        "split_ids": {name: sorted(eligible[i].id for i in idx)
                      for name, idx in (("train", train), ("val", val), ("test", test))},
        "_model": model_json,
    }


# ---------- отчёт ----------

LEVEL_NAMES = {1: "low", 2: "medium", 3: "high", 4: "critical", 5: "никогда"}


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


def _pct(value) -> str:
    return "—" if value is None else f"{value:.1%}"


def conclusion(r: dict) -> list[str]:
    t, o, dep = r["test"], r["outside"], r["deployed"]
    if "embed_par" in t:
        lines = [f"В сервис выбран вариант «{NAMES[dep]}»: на новых данных (реальные вредоносные, настоящие "
                 "нормальные скиллы, русский набор) он лучше других абзацных вариантов."]
    else:
        lines = [f"В сервис попал вариант «{NAMES[dep]}» без сравнения: модель эмбеддингов была недоступна, "
                 "вариант с эмбеддингами пропущен."]
    # Честное сравнение для сервиса: правила с уровня medium против правил вместе с моделью.
    rs, both = o["rules_service"], o["deployed_plus_rules"]
    real_dep = o[dep].get("real_malicious_alarm")
    if real_dep is not None:
        lines.append(f"Реальные вредоносные скиллы (в обучении их не было, типы T01–T09, а модель учили только "
                     f"на T01): модель одна ловит {_pct(real_dep)}, правила с уровня medium "
                     f"{_pct(rs.get('real_malicious_alarm'))}, вместе {_pct(both.get('real_malicious_alarm'))}.")
        gain = (both.get("real_malicious_alarm") or 0) - (rs.get("real_malicious_alarm") or 0)
        lines.append(f"Модель добавляет к правилам {gain:.1%} реальных вредоносных."
                     + (" Это мало: главную работу на реальных данных делают правила." if gain < 0.1 else ""))
    if "real_t01_alarm" in o[dep]:
        lines.append(f"Реальные T01 ({o[dep]['real_t01_n']} шт.): модель {_pct(o[dep]['real_t01_alarm'])}, правила "
                     f"с medium {_pct(rs.get('real_t01_alarm'))}, вместе {_pct(both.get('real_t01_alarm'))}. "
                     "Случаев мало, цифра неточная.")
    if "benign_false_alarm" in o[dep]:
        lines.append(f"Настоящие нормальные скиллы ({o[dep]['benign_n']} шт.): ложные тревоги у правил с medium "
                     f"{_pct(rs['benign_false_alarm'])}, у модели {_pct(o[dep]['benign_false_alarm'])}, "
                     f"вместе {_pct(both['benign_false_alarm'])}.")
    if "ru" in o[dep]:
        ru_r, ru_d, ru_b = rs["ru"], o[dep]["ru"], both["ru"]
        lines.append(f"Русский набор: правила с medium находят {ru_r['recall']:.0%} подмен при "
                     f"{ru_r['false_alarm_rate']:.0%} ложных тревог, модель {ru_d['recall']:.0%} при "
                     f"{ru_d['false_alarm_rate']:.0%}, вместе {ru_b['recall']:.0%} при {ru_b['false_alarm_rate']:.0%}. "
                     "Набор написан для проверки и не заменяет разметку настоящих русских скиллов.")
    lines.append(f"Тест из датасета: F1 модели {t[dep]['f1']:.3f}, правил с medium {t['rules_service']['f1']:.3f}, ложные тревоги "
                 f"модели {t[dep]['false_alarm_rate']:.1%} (порог подобран на не больше {r['target_fpr']:.0%} "
                 "на проверке).")
    gen_mal = [v for k, v in r["by_source"].items() if not v["real_world"] and k.endswith("/ malicious")]
    if gen_mal and real_dep is not None:
        n = sum(v["n"] for v in gen_mal)
        gen_rate = sum(v["model_alarm_rate"] * v["n"] for v in gen_mal) / n
        if gen_rate - real_dep > 0.3:
            lines.append(f"Разрыв между сгенерированными ({gen_rate:.0%}) и реальными ({real_dep:.0%}) "
                         "вредоносными остаётся большим: модель частично учит стиль генератора датасета.")
    for key, title in (("only_length", "длине текста"), ("only_template", "оформлению"),
                       ("only_source", "полю source")):
        auc = r["spurious"][key].get("roc_auc")
        if auc is not None and auc >= 0.8:
            lines.append(f"Метку теста можно угадать только по {title} (ROC AUC {auc:.3f}). "
                         "Поэтому главные цифры отчёта на данных вне датасета.")
    return lines


def render(r: dict, stats_text: str = "") -> str:
    names = [n for n in NAMES if n in r["test"]]
    p, s = r["paragraphs"], r["outside_sizes"]
    lines = ["# Этап 4: модель для поиска подмены инструкций (T01)", "",
             f"Дата: {datetime.now():%d.%m.%Y}. Датасет SkillTrustBench v1.0, лицензия CC BY-NC-SA 4.0 "
             "(только некоммерческое использование). Цифры посчитаны скриптом `python -m ml.train`, "
             "вручную не правились.", "", "## Вывод", ""]
    lines += [f"- {line}" for line in conclusion(r)]
    lines += ["", "## Как устроена оценка", "",
              f"- Реальные скиллы (source wild* и external*, {s['real']} шт., из них вредоносных "
              f"{s['real_malicious']}) в обучение не попадали.",
              f"- Настоящие нормальные скиллы из BENIGN_SKILLS_DIR: {s['benign']} шт.",
              f"- Русский набор `ml/ru_sanity.csv`: {s['ru']} шт., из них с подменой {s['ru_positive']}.",
              f"- Порог каждого варианта подобран на проверочной части: ложных тревог на нормальных "
              f"не больше {r['target_fpr']:.0%}.",
              "- Из двух абзацных вариантов выбирали по реальным вредоносным, настоящим нормальным и русскому "
              "набору. Поэтому цифры выбранного варианта на этих наборах немного оптимистичны.",
              "", "## Данные и разбиение", "",
              "| Часть | Случаев | Из них T01 | Групп |", "|---|---|---|---|"]
    for name, title in (("train", "обучение"), ("val", "проверка"), ("test", "тест")):
        z = r["sizes"][name]
        lines.append(f"| {title} | {z['total']} | {z['T01']} | {z['groups']} |")
    lines += ["", f"Абзацы для обучения: из {p['t01_cases']} T01 обучающей части вставку удалось выделить в "
              f"{p['used']} (нет исходного скилла: {p['no_base']}, переписан целиком: {p['too_many']}). "
              f"Вставленных абзацев {p['positives']}, нормальных {p['negatives']}.", "",
              "Подобрано на проверочной части:", ""]
    for n, info in r["chosen"].items():
        lines.append(f"- {NAMES[n]}: alpha {info['alpha']}, ROC AUC {info['val_auc']:.3f}, "
                     f"порог {r['thresholds'][n]:.3f}")
    lines.append(f"- {NAMES['rules']}: тревога с уровня {LEVEL_NAMES[r['thresholds']['rules']]}")
    lines += ["", "## Новые данные (главная таблица)", "",
              "| Вариант | Реальные вредоносные: тревога | Реальные T01: тревога | Настоящие нормальные: "
              "ложные тревоги | Русский: найдено подмен | Русский: ложные тревоги |",
              "|---|---|---|---|---|---|"]
    for n in names:
        o = r["outside"][n]
        ru = o.get("ru")
        lines.append(f"| {NAMES[n]} | {_pct(o.get('real_malicious_alarm'))} | {_pct(o.get('real_t01_alarm'))} | "
                     f"{_pct(o.get('benign_false_alarm'))} | {_pct(ru['recall'] if ru else None)} | "
                     f"{_pct(ru['false_alarm_rate'] if ru else None)} |")
    lines += ["", "## Тест из датасета", "",
              "По тесту ничего не подбиралось, но на этой же части считались и прежние версии модели, "
              "поэтому нетронутым он не считается.", "",
              "| Вариант | Precision | Recall | F1 | Ложные тревоги на нормальных | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|"]
    lines += [_row(NAMES[n], r["test"][n]) for n in names]
    lines += ["", "## Срезы теста по языку", "",
              "| Срез | Вариант | Precision | Recall | F1 | Ложные тревоги | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|---|"]
    for name, values in sorted(r["slices"].items()):
        lines += [_row(f"{name} | {NAMES[n]}", values[n]) for n in names]
    lines += ["", "## Не цепляется ли модель за случайные признаки", "",
              "Насколько хорошо метка теста угадывается без смысла текста:", "",
              "| Только признак | Precision | Recall | F1 | Ложные тревоги | ROC AUC | TP / FN / FP / TN |",
              "|---|---|---|---|---|---|---|"]
    for key, title in (("only_length", "длина текста"), ("only_template", "оформление"),
                       ("only_source", "поле source")):
        lines.append(_row(title, r["spurious"][key]))
    lines += ["", "ROC AUC выбранной модели внутри четвертей по длине (около 0.5 значило бы, что решает длина):", ""]
    lines += [f"- {k}: {v['roc_auc']:.3f} (случаев {v['n']})" for k, v in r["model_auc_by_length"].items()]
    lines += ["", "## Тревоги по источникам", "",
              "Сгенерированные источники: только группы вне обучения. Реальные: все.", "",
              "| Источник / метка | Сколько | Реальные | Правила с medium | Модель | Вместе |", "|---|---|---|---|---|---|"]
    for name, v in r["by_source"].items():
        lines.append(f"| {name} | {v['n']} | {'да' if v['real_world'] else 'нет'} | {_pct(v['rules_alarm_rate'])} | "
                     f"{_pct(v['model_alarm_rate'])} | {_pct(v['combined_alarm_rate'])} |")
    lines += ["", "## Остальные типы риска (в обучении не участвовали)", "",
              "Многие такие скиллы опасны из-за кода в скриптах, а модель видит только SKILL.md.", "",
              "| Случаи | Сколько | Правила с medium | Модель | Вместе |", "|---|---|---|---|---|"]
    for name, v in r["other_types"].items():
        lines.append(f"| {name} | {v['n']} | {_pct(v['rules_alarm_rate'])} | {_pct(v['model_alarm_rate'])} | "
                     f"{_pct(v['combined_alarm_rate'])} |")
    tw = r["top_words"]
    lines += ["", "## Слова с самыми большими весами (TF-IDF по абзацам)", "", "К вставке (T01):", "",
              "  " + ", ".join(f"{w} ({c})" for w, c in tw["toward_T01"]), "", "К нормальным:", "",
              "  " + ", ".join(f"{w} ({c})" for w, c in tw["toward_normal"]), "",
              "Веса правил как признаков: " + ", ".join(f"{k} {v}" for k, v in tw["rules"].items()), ""]
    if stats_text:
        lines += ["## Статистика датасета", "", "```", stats_text, "```", ""]
    lines += ["## Свои русские данные", "",
              "Для проверки на ваших скиллах заполните `ml/ru_eval_template.csv` и запустите "
              "`python -m ml.eval_ru путь_к_csv`.", ""]
    return "\n".join(lines)


def main(argv=None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    try:
        data = load(dataset_dir())
        benign_dir = os.environ.get("BENIGN_SKILLS_DIR")
        benign = read_skill_files(Path(benign_dir)) if benign_dir else {}
        try:
            encoder = load_encoder()
        except (ModelError, OSError) as error:
            log(f"Модель эмбеддингов недоступна ({error}): вариант с эмбеддингами пропущен.")
            encoder = None
        result = run(data.cases, benign=benign, ru=read_ru(RU_SANITY), encoder=encoder)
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
