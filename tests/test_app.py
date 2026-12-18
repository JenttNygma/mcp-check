"""Страницы Streamlit открываются без ошибок на пустой и на заполненной базе."""

from datetime import date, timedelta
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from registry import db, service
from registry.policy import load_controls, load_policy
from scanner.scan import scan

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["Проверка", "Реестр", "Риски"]


@pytest.fixture
def db_file(tmp_path, monkeypatch):
    path = tmp_path / "registry.db"
    monkeypatch.setenv("MCP_CHECK_DB", str(path))
    return path


def open_page(page: str) -> AppTest:
    at = AppTest.from_file(APP, default_timeout=30)
    at.run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, at.exception
    return at


@pytest.mark.parametrize("page", PAGES)
def test_pages_on_empty_db(db_file, page):
    open_page(page)


@pytest.mark.parametrize("page", PAGES)
def test_pages_on_filled_db(db_file, page):
    conn = db.connect(db_file)
    policy, controls = load_policy(), load_controls()
    examples = Path(__file__).resolve().parent.parent / "examples"
    for name in ["mcp_local_setup.json", "skill_meeting_notes.md", "mcp_team.json"]:
        for result in scan((examples / name).read_bytes(), name):
            service.submit(conn, result, policy, controls, date.today())
    service.decide(conn, 1, allow=True, owner="Отдел", decided_by="Иванов",
                   valid_until=date.today() + timedelta(days=30), comment="проверено",
                   policy=policy, today=date.today())
    waiting = service.stats(conn)["waiting"]
    risks = len(service.list_risks(conn))
    conn.close()

    at = open_page(page)
    if page == "Реестр":
        assert waiting > 0
        assert at.metric[1].value == str(waiting)  # «Ждёт безопасника»
    if page == "Риски":
        assert risks > 0
        assert len(at.dataframe[0].value) == risks


def test_check_this_computer_button(db_file, tmp_path, monkeypatch):
    """Кнопка на странице «Реестр» делает один проход. Компьютер выдуманный (временная папка)."""
    from tests.test_collector import FakeMachine

    machine = FakeMachine(tmp_path / "pc")
    monkeypatch.setenv("MCP_CHECK_PATHS", str(machine.paths_yaml))
    at = open_page("Реестр")
    button = next(b for b in at.button if b.label == "Проверить этот компьютер")
    button.click().run()
    assert not at.exception, at.exception
    assert any("Проход №1" in s.value for s in at.success)
    conn = db.connect(db_file)
    assert len(service.list_entries(conn)) == 5
    conn.close()


def test_model_verdict_is_shown_separately(db_file, tmp_path, monkeypatch):
    from tests.test_ml import SKILL_QUIET, tiny_model

    monkeypatch.setenv("MCP_CHECK_MODEL", str(tiny_model(tmp_path / "m.json")))
    conn = db.connect(db_file)
    for result in scan(SKILL_QUIET.encode(), "SKILL.md"):
        service.submit(conn, result, load_policy(), load_controls(), date.today())
    conn.close()
    at = open_page("Реестр")
    labels = {m.label: m.value for m in at.metric}
    assert labels["Тревога модели"] == "да"
    assert any("секретслово" in t.value for t in at.text)
