"""Общие настройки тестов."""

import pytest


@pytest.fixture(autouse=True)
def no_trained_model(tmp_path, monkeypatch):
    """По умолчанию тесты работают без обученной модели, даже если она лежит в ml/artifacts.
    Тесты модели подставляют свою через MCP_CHECK_MODEL."""
    monkeypatch.setenv("MCP_CHECK_MODEL", str(tmp_path / "no-model.json"))
