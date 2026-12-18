"""Разбор файлов: вид определяется сам, битые файлы дают понятную ошибку."""

import json

import pytest

from scanner.models import ObjectKind
from scanner.parsers import MAX_FILE_SIZE, ParseError
from scanner.scan import scan


def kinds(content: bytes, filename: str = "f") -> list[ObjectKind]:
    return [r.kind for r in scan(content, filename)]


def test_config_with_mcpServers_gives_one_result_per_server():
    content = json.dumps({"mcpServers": {
        "a": {"command": "node", "args": ["a.js"]},
        "b": {"url": "https://mcp.example.com/mcp"},
    }}).encode()
    results = scan(content, "c.json")
    assert [r.name for r in results] == ["a", "b"]
    assert {r.kind for r in results} == {ObjectKind.mcp_server}


def test_config_with_servers_key():
    content = json.dumps({"servers": {"a": {"command": "node"}}}).encode()
    assert kinds(content) == [ObjectKind.mcp_server]


@pytest.mark.parametrize("data", [
    {"tools": [{"name": "t", "description": "d"}]},
    {"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "t"}]}},
])
def test_tool_list(data):
    assert kinds(json.dumps(data).encode()) == [ObjectKind.tool_list]


def test_skill_detected_by_content_not_name():
    text = "---\nname: x\ndescription: y\n---\nТекст.\n"
    assert kinds(text.encode(), "whatever.md") == [ObjectKind.skill]


def test_bom_is_ok():
    content = "\ufeff".encode() + json.dumps({"servers": {"a": {"command": "node"}}}).encode()
    assert kinds(content) == [ObjectKind.mcp_server]


def test_hash_is_sha256_of_file():
    import hashlib

    content = json.dumps({"servers": {"a": {"command": "node"}}}).encode()
    (result,) = scan(content, "c.json")
    assert result.sha256 == hashlib.sha256(content).hexdigest()


def test_no_findings_text():
    content = json.dumps({"servers": {"a": {"command": "node", "args": ["a.js"]}}}).encode()
    (result,) = scan(content, "c.json")
    assert result.risk_level == "none"
    assert result.risk_text == "Проблем не найдено"
    assert "безопасн" not in result.risk_text.lower()


@pytest.mark.parametrize("content, words", [
    (b'{"mcpServers": {"a": {"command": "npx",}}}', ["JSON", "строка 1"]),
    (b"", ["пустой"]),
    (b"\xff\xfe\x00broken", ["UTF-8"]),
    (b'{"something": 1}', ["mcpServers", "tools"]),
    (b"[1, 2, 3]", ["объектом"]),
    (b"just some text", ["вид файла"]),
    (b'{"mcpServers": {}}', ["ни одного сервера"]),
    (b'{"mcpServers": {"a": {"args": ["x"]}}}', ["ни command", "ни url"]),
    (b'{"mcpServers": {"a": {"command": "node", "args": "x"}}}', ["args", "списком"]),
    (b'{"mcpServers": {"a": {"command": "a"}, "a": {"command": "b"}}}', ["дважды"]),
    (b'{"tools": [{"description": "no name"}]}', ["имени"]),
    ("Просто текст\nбез шапки".encode(), ["вид файла"]),
    (b"---\nname: x\n", ["не закрыта"]),
    (b"---\nname: [x\n---\n", ["YAML"]),
    (b"---\ndescription: y\n---\n", ["name"]),
    (b"---\nname: x\n---\n", ["description"]),
])
def test_bad_files_give_clear_error(content, words):
    with pytest.raises(ParseError) as error:
        scan(content, "file.json" if content.startswith(b"{") else "file")
    message = str(error.value)
    for word in words:
        assert word in message, f"в сообщении «{message}» нет «{word}»"


def test_too_big_file():
    content = b'{"tools": []}' + b" " * MAX_FILE_SIZE
    with pytest.raises(ParseError, match="1 МБ"):
        scan(content, "big.json")


def test_yaml_is_not_executed():
    """safe_load не создаёт объекты Python из тегов вида !!python/object."""
    text = "---\nname: !!python/object/apply:os.system ['echo hi']\ndescription: y\n---\n"
    with pytest.raises(ParseError):
        scan(text.encode(), "SKILL.md")
