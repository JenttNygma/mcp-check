"""Помощники для тестов: собирают файл из словаря или текста и возвращают id сработавших правил."""

import json

from scanner.scan import scan


def config_rules(server: dict) -> set[str]:
    """Проверить один сервер и вернуть множество id правил."""
    content = json.dumps({"mcpServers": {"test": server}}).encode()
    (result,) = scan(content, "test.json")
    return {f.rule_id for f in result.findings}


def skill_rules(body: str) -> set[str]:
    text = "---\nname: test-skill\ndescription: Тестовый скилл.\n---\n" + body + "\n"
    (result,) = scan(text.encode("utf-8"), "SKILL.md")
    return {f.rule_id for f in result.findings}


def tool_rules(description: str) -> set[str]:
    content = json.dumps({"tools": [{"name": "t", "description": description,
                                      "inputSchema": {"type": "object"}}]}).encode()
    (result,) = scan(content, "tools.json")
    return {f.rule_id for f in result.findings}


def text_rules(text: str) -> set[str]:
    """Одинаковый результат и в скилле, и в описании инструмента."""
    in_skill = skill_rules(text)
    in_tool = tool_rules(text)
    assert in_skill == in_tool, f"скилл {in_skill} != инструмент {in_tool}"
    return in_skill
