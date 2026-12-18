"""Запуск из терминала: текст, --json, коды выхода."""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args):
    return subprocess.run(
        [sys.executable, "-m", "scanner.cli", *args],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
    )


def test_bad_example_text():
    result = run("examples/mcp_local_setup.json")
    assert result.returncode == 1
    assert "CFG-06" in result.stdout
    assert "ghp_FAKE" not in result.stdout  # секрет замаскирован


def test_bad_example_json():
    result = run("examples/mcp_local_setup.json", "--json")
    assert result.returncode == 1
    data = json.loads(result.stdout)
    assert {r["name"] for r in data} >= {"github", "installer"}
    assert all("risk_level" in r and "sha256" in r for r in data)


def test_good_example():
    result = run("examples/mcp_team.json")
    assert result.returncode == 0
    assert "Проблем не найдено" in result.stdout


def test_broken_json():
    result = run("examples/broken.json")
    assert result.returncode == 2
    assert "не является корректным JSON" in result.stderr
    assert "безопасным нельзя" in result.stderr


def test_broken_json_with_json_flag():
    result = run("examples/broken.json", "--json")
    assert result.returncode == 2
    assert "error" in json.loads(result.stdout)


def test_missing_file():
    result = run("examples/no_such_file.json")
    assert result.returncode == 2
    assert "не найден" in result.stderr
