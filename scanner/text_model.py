"""Модель для поиска скрытых команд в тексте SKILL.md (этап 4).

TF-IDF по словам и парам слов + логистическая регрессия. Обучение в ml/train.py.

Модель хранится в JSON (словарь, веса, порог), а не в pickle/joblib:
загрузка pickle может выполнить произвольный код, а JSON только данные.

Модель работает отдельно от правил:
- её оценка и слова, которые на неё повлияли, показываются отдельно;
- если модель подняла тревогу, а правила молчат (нет находок medium и выше),
  добавляется находка ML-01 уровня medium;
- снизить риск, найденный правилами, модель не может.
"""

import hashlib
import json
import math
import os
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL = ROOT / "ml" / "artifacts" / "text_model.json"
MODEL_FORMAT = "mcp-check-text-model/1"
MAX_MODEL_SIZE = 50 * 1024 * 1024

# Отдельные иероглифы и слова из 2+ букв (латиница, кириллица). Цифры не берём.
TOKEN_PATTERN = r"[一-鿿]|[^\W\d_一-鿿]{2,}"
VECTORIZER_PARAMS = {
    "lowercase": True,
    "token_pattern": TOKEN_PATTERN,
    "ngram_range": (1, 2),
    "sublinear_tf": True,
    "min_df": 2,
    "max_df": 0.9,
    "max_features": 50000,
}


class ModelError(Exception):
    """Файл модели повреждён или не того формата."""


def make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(**VECTORIZER_PARAMS)


@dataclass
class Explanation:
    score: float  # вероятность «подмена инструкций» по мнению модели, 0..1
    threshold: float
    alarm: bool
    words: list[str]  # слова и пары слов, сильнее всего поднявшие оценку


class TextModel:
    def __init__(self, data: dict):
        if data.get("format") != MODEL_FORMAT:
            raise ModelError("Файл модели не того формата.")
        try:
            params = dict(data["params"])
            params["ngram_range"] = tuple(params["ngram_range"])
            self.vectorizer = TfidfVectorizer(**params)
            self.vectorizer.vocabulary_ = {str(k): int(v) for k, v in data["vocabulary"].items()}
            self.vectorizer.idf_ = np.asarray(data["idf"], dtype=float)
            self.coef = np.asarray(data["coef"], dtype=float)
            self.intercept = float(data["intercept"])
            self.threshold = float(data["threshold"])
        except (KeyError, TypeError, ValueError) as error:
            raise ModelError(f"Файл модели повреждён: {error}") from None
        if len(self.coef) != len(self.vectorizer.vocabulary_):
            raise ModelError("Файл модели повреждён: размеры словаря и весов не совпадают.")
        self.terms = np.empty(len(self.coef), dtype=object)
        for term, index in self.vectorizer.vocabulary_.items():
            self.terms[index] = term
        self.version = data.get("version") or hashlib.sha256(
            json.dumps(data["coef"][:100]).encode()).hexdigest()[:8]
        self.info = {k: data.get(k) for k in ("trained_at", "dataset", "task", "metrics")}

    @classmethod
    def load(cls, path: Path) -> "TextModel":
        path = Path(path)
        if path.stat().st_size > MAX_MODEL_SIZE:
            raise ModelError("Файл модели слишком большой.")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ModelError("Файл модели не является корректным JSON.") from None
        return cls(data)

    def scores(self, texts: list[str]) -> np.ndarray:
        x = self.vectorizer.transform(texts)
        z = x @ self.coef + self.intercept
        return 1.0 / (1.0 + np.exp(-np.clip(z, -50, 50)))

    def explain(self, text: str, top: int = 8) -> Explanation:
        x = self.vectorizer.transform([text])
        row = x.tocsr()
        contributions = row.data * self.coef[row.indices]
        z = float(contributions.sum() + self.intercept)
        score = 1.0 / (1.0 + math.exp(-max(min(z, 50), -50)))
        order = np.argsort(-contributions)
        words = [str(self.terms[row.indices[i]]) for i in order[:top] if contributions[i] > 0]
        return Explanation(score=score, threshold=self.threshold, alarm=score >= self.threshold, words=words)


def model_path() -> Path:
    """Путь можно задать переменной MCP_CHECK_MODEL (так делают тесты)."""
    return Path(os.environ.get("MCP_CHECK_MODEL", DEFAULT_MODEL))


_cache: dict = {}


def get_model() -> TextModel | None:
    """Модель, если она обучена. Перечитывается, если файл изменился. Нет файла: None."""
    path = model_path()
    try:
        stamp = (str(path), path.stat().st_mtime_ns, path.stat().st_size)
    except OSError:
        return None
    if _cache.get("stamp") != stamp:
        _cache["model"] = TextModel.load(path)
        _cache["stamp"] = stamp
    return _cache["model"]


def model_to_json(vectorizer: TfidfVectorizer, coef, intercept: float, threshold: float, **info) -> dict:
    """Собрать JSON для сохранения (вызывается из ml/train.py)."""
    params = {k: (list(v) if isinstance(v, tuple) else v) for k, v in VECTORIZER_PARAMS.items()}
    data = {
        "format": MODEL_FORMAT,
        "params": params,
        "vocabulary": {str(k): int(v) for k, v in vectorizer.vocabulary_.items()},
        "idf": [round(float(v), 6) for v in vectorizer.idf_],
        "coef": [round(float(v), 6) for v in coef],
        "intercept": float(intercept),
        "threshold": float(threshold),
        **info,
    }
    data["version"] = hashlib.sha256(json.dumps(data["coef"]).encode()).hexdigest()[:8]
    return data
