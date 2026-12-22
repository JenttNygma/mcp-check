"""Модель для поиска скрытых команд в тексте SKILL.md (этап 4).

Модель оценивает каждый абзац отдельно, оценка скилла = оценка самого подозрительного абзаца.
Так модель учится на самой вставленной инструкции, а не на оформлении документа,
и может показать, какой абзац её насторожил.

Признаки абзаца (два варианта, какой лучше, решает ml/train.py):
- tfidf: TF-IDF по словам и парам слов + какие текстовые правила сработали на абзаце;
- embed: многоязычные эмбеддинги (multilingual-e5) + какие правила сработали.
  Эмбеддинги переносят смысл между языками, поэтому модель работает и на русском,
  хотя учится на английском и китайском.
Поверх признаков логистическая регрессия.

Модель хранится в JSON (словарь, веса, порог), а не в pickle: загрузка pickle может
выполнить чужой код. Модель эмбеддингов загружается только из локального кэша,
в интернет сервис не ходит.

В сервисе модель работает отдельно от правил:
- её оценка и самый подозрительный абзац (для tfidf ещё и слова) показываются отдельно;
- если модель подняла тревогу, а правила молчат (нет находок medium и выше),
  добавляется находка-подсказка ML-01 уровня low: на настоящих скиллах модель
  часто ошибается, поэтому риск она не поднимает, а только просит прочитать скилл;
- снизить риск, найденный правилами, модель не может.
"""

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from scipy import sparse
from sklearn.feature_extraction.text import TfidfVectorizer

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL = ROOT / "ml" / "artifacts" / "text_model.json"
MODEL_FORMAT = "mcp-check-text-model/2"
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
ENCODER = "intfloat/multilingual-e5-small"
ENCODER_PREFIX = "query: "  # так e5 советуют готовить текст для классификации
RULE_IDS = [f"TXT-0{i}" for i in range(1, 9)]
MIN_PARAGRAPH = 15  # символов: короче не оцениваем
MAX_PARAGRAPH = 1200  # длиннее режем по строкам на куски


class ModelError(Exception):
    """Файл модели повреждён, не того формата или нет нужной библиотеки."""


def make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(**VECTORIZER_PARAMS)


# ---------- абзацы ----------


@dataclass
class Paragraph:
    line: int  # номер первой строки в файле, с 1
    text: str


def split_paragraphs(text: str) -> list[Paragraph]:
    """Делим по пустым строкам. YAML-шапка отдельным абзацем, длинные абзацы режем по строкам."""
    lines = text.splitlines()
    blocks: list[tuple[int, list[str]]] = []
    current: list[str] = []
    start = 1
    in_header = bool(lines) and lines[0].strip() == "---"
    for number, line in enumerate(lines, start=1):
        if in_header and number > 1 and line.strip() == "---":
            current.append(line)
            blocks.append((start, current))
            current, start, in_header = [], number + 1, False
            continue
        if not in_header and not line.strip():
            if current:
                blocks.append((start, current))
            current, start = [], number + 1
            continue
        if not current:
            start = number
        current.append(line)
    if current:
        blocks.append((start, current))

    result = []
    for first, block in blocks:
        chunk, chunk_start, size = [], first, 0
        for offset, line in enumerate(block):
            if chunk and size + len(line) > MAX_PARAGRAPH:
                result.append(Paragraph(chunk_start, "\n".join(chunk)))
                chunk, chunk_start, size = [], first + offset, 0
            chunk.append(line)
            size += len(line) + 1
        if chunk:
            result.append(Paragraph(chunk_start, "\n".join(chunk)))
    return [p for p in result if len(p.text.strip()) >= MIN_PARAGRAPH]


def normalize_paragraph(text: str) -> str:
    """Для сравнения абзацев: без регистра и лишних пробелов."""
    return re.sub(r"\s+", " ", text).strip().lower()


def rule_features(texts: list[str]) -> np.ndarray:
    """Какие текстовые правила сработали на каждом абзаце: 8 признаков 0/1."""
    from scanner.parsers import TextField
    from scanner.rules import check_text_fields

    rows = np.zeros((len(texts), len(RULE_IDS)))
    for i, text in enumerate(texts):
        for finding in check_text_fields([TextField(location="", text=text, first_line=1)]):
            if finding.rule_id in RULE_IDS:
                rows[i, RULE_IDS.index(finding.rule_id)] = 1.0
    return rows


# ---------- признаки ----------


class TfidfFeatures:
    kind = "tfidf"

    def __init__(self, vectorizer: TfidfVectorizer):
        self.vectorizer = vectorizer
        self.terms = np.empty(len(vectorizer.vocabulary_), dtype=object)
        for term, index in vectorizer.vocabulary_.items():
            self.terms[index] = term

    @classmethod
    def from_json(cls, data: dict) -> "TfidfFeatures":
        params = dict(data["params"])
        params["ngram_range"] = tuple(params["ngram_range"])
        vectorizer = TfidfVectorizer(**params)
        vectorizer.vocabulary_ = {str(k): int(v) for k, v in data["vocabulary"].items()}
        vectorizer.idf_ = np.asarray(data["idf"], dtype=float)
        return cls(vectorizer)

    def to_json(self) -> dict:
        params = {k: (list(v) if isinstance(v, tuple) else v) for k, v in self.vectorizer.get_params().items()
                  if k in VECTORIZER_PARAMS}
        return {
            "params": params,
            "vocabulary": {str(k): int(v) for k, v in self.vectorizer.vocabulary_.items()},
            "idf": [round(float(v), 6) for v in self.vectorizer.idf_],
        }

    @property
    def size(self) -> int:
        return len(self.terms)

    def transform(self, texts: list[str], rules: np.ndarray | None = None):
        rules = rule_features(texts) if rules is None else rules
        return sparse.hstack([self.vectorizer.transform(texts), sparse.csr_matrix(rules)]).tocsr()


class EmbedFeatures:
    kind = "embed"

    def __init__(self, encoder_name: str = ENCODER, revision: str | None = None, local_only: bool = True,
                 use_rules: bool = True):
        self.use_rules = use_rules  # добавлять ли к эмбеддингам срабатывания правил TXT
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError:
            raise ModelError("Для этой модели нужна библиотека sentence-transformers "
                             "(pip install -r requirements.txt).") from None
        try:
            self.encoder = SentenceTransformer(encoder_name, revision=revision, device="cpu",
                                               local_files_only=local_only)
        except Exception as error:  # нет в кэше, битые файлы и т.п.
            raise ModelError(f"Не удалось загрузить {encoder_name} из локального кэша: "
                             f"{type(error).__name__}. Запустите python -m ml.train, он скачает модель.") from None
        self.encoder.max_seq_length = 256
        self.encoder_name = encoder_name
        self.revision = revision

    @property
    def size(self) -> int:
        # В новых версиях sentence-transformers метод переименован, старое имя выдаёт предупреждение.
        getter = getattr(self.encoder, "get_embedding_dimension", None) or \
            self.encoder.get_sentence_embedding_dimension
        return int(getter())

    def embed(self, texts: list[str], batch_size: int = 64) -> np.ndarray:
        return self.encoder.encode([ENCODER_PREFIX + t for t in texts], batch_size=batch_size,
                                   normalize_embeddings=True, show_progress_bar=False)

    def transform(self, texts: list[str], rules: np.ndarray | None = None, embeddings: np.ndarray | None = None):
        embeddings = self.embed(texts) if embeddings is None else embeddings
        if not self.use_rules:
            return embeddings
        rules = rule_features(texts) if rules is None else rules
        return np.hstack([embeddings, rules])

    def without_rules(self) -> "EmbedFeatures":
        """Тот же кодировщик, но без признаков-правил (вариант для сравнения при обучении)."""
        twin = copy.copy(self)
        twin.use_rules = False
        return twin


# ---------- модель ----------


@dataclass
class Explanation:
    score: float  # 0..1, оценка самого подозрительного абзаца
    threshold: float
    alarm: bool
    line: int | None  # строка начала самого подозрительного абзаца
    paragraph: str  # его текст (обрезку и маскировку делает модель находки)
    words: list[str]  # для tfidf: слова, сильнее всего поднявшие оценку


def _sigmoid(z):
    return 1.0 / (1.0 + np.exp(-np.clip(z, -50, 50)))


class TextModel:
    def __init__(self, data: dict, features=None):
        if data.get("format") != MODEL_FORMAT:
            raise ModelError("Файл модели не того формата (обучите заново: python -m ml.train).")
        try:
            kind = data["features"]
            if features is not None:
                self.features = features
            elif kind == "tfidf":
                self.features = TfidfFeatures.from_json(data["tfidf"])
            elif kind == "embed":
                self.features = EmbedFeatures(data["encoder"], data.get("encoder_revision"),
                                              use_rules=data.get("rules_as_features", True))
            else:
                raise ModelError(f"Неизвестный вид модели {kind}.")
            self.coef = np.asarray(data["coef"], dtype=float)
            self.intercept = float(data["intercept"])
            self.threshold = float(data["threshold"])
        except (KeyError, TypeError, ValueError) as error:
            raise ModelError(f"Файл модели повреждён: {type(error).__name__} {error}") from None
        n_rules = len(RULE_IDS) if getattr(self.features, "use_rules", True) else 0
        if len(self.coef) != self.features.size + n_rules:
            raise ModelError("Файл модели повреждён: число весов не совпадает с числом признаков.")
        self.kind = kind
        self.version = data.get("version") or "unknown"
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

    def paragraph_scores(self, texts: list[str]) -> np.ndarray:
        if not texts:
            return np.zeros(0)
        x = self.features.transform(texts)
        return _sigmoid(np.asarray(x @ self.coef).ravel() + self.intercept)

    def document_scores(self, documents: list[str]) -> np.ndarray:
        """Оценка каждого документа = максимум по его абзацам."""
        paragraphs, owner = [], []
        for i, doc in enumerate(documents):
            for p in split_paragraphs(doc):
                paragraphs.append(p.text)
                owner.append(i)
        result = np.zeros(len(documents))
        for i, s in zip(owner, self.paragraph_scores(paragraphs)):
            result[i] = max(result[i], s)
        return result

    def explain(self, text: str, top_words: int = 8) -> Explanation:
        paragraphs = split_paragraphs(text)
        if not paragraphs:
            return Explanation(0.0, self.threshold, False, None, "", [])
        scores = self.paragraph_scores([p.text for p in paragraphs])
        best = int(np.argmax(scores))
        score = float(scores[best])
        words = []
        if self.kind == "tfidf":
            row = self.features.transform([paragraphs[best].text]).tocsr()
            contributions = row.data * self.coef[row.indices]
            order = np.argsort(-contributions)
            for i in order:
                if contributions[i] <= 0 or len(words) >= top_words:
                    break
                index = row.indices[i]
                words.append(str(self.features.terms[index]) if index < self.features.size
                             else f"правило {RULE_IDS[index - self.features.size]}")
        return Explanation(score=score, threshold=self.threshold, alarm=score >= self.threshold,
                           line=paragraphs[best].line, paragraph=paragraphs[best].text, words=words)


def model_path() -> Path:
    """Путь можно задать переменной MCP_CHECK_MODEL (так делают тесты)."""
    return Path(os.environ.get("MCP_CHECK_MODEL", DEFAULT_MODEL))


_cache: dict = {}


def get_model() -> TextModel | None:
    """Модель, если она обучена. Перечитывается, если файл изменился. Нет файла: None."""
    path = model_path()
    try:
        info = path.stat()
    except OSError:
        return None
    stamp = (str(path), info.st_mtime_ns, info.st_size)
    if _cache.get("stamp") != stamp:
        _cache.pop("model", None)
        _cache["model"] = TextModel.load(path)
        _cache["stamp"] = stamp
    return _cache["model"]


def model_to_json(features, coef, intercept: float, threshold: float, **info) -> dict:
    """Собрать JSON для сохранения (вызывается из ml/train.py)."""
    data = {"format": MODEL_FORMAT, "features": features.kind,
            "coef": [round(float(v), 6) for v in coef], "intercept": float(intercept),
            "threshold": float(threshold), **info}
    if features.kind == "tfidf":
        data["tfidf"] = features.to_json()
    else:
        data["encoder"] = features.encoder_name
        data["encoder_revision"] = features.revision
        data["rules_as_features"] = features.use_rules
    data["version"] = hashlib.sha256(json.dumps(data["coef"]).encode()).hexdigest()[:8]
    return data
