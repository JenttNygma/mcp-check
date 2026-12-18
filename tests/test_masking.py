"""Маскировка секретов: первые 4 символа и ***, ссылки ${...} не трогаем."""

import json

from scanner.masking import make_printable, mask_secrets_in_text, mask_value
from scanner.scan import scan

FAKE_GH = "ghp_FAKEexampleToken000000000000000000"
FAKE_SK = "sk-live-FAKE1234567890abcdefEXAMPLE"


def test_mask_value():
    assert mask_value(FAKE_GH) == "ghp_***"
    assert mask_value("short123") == "***"  # короткий секрет скрываем целиком
    assert mask_value("${GITHUB_TOKEN}") == "${GITHUB_TOKEN}"
    assert mask_value("ghp_***") == "ghp_***"  # повторная маскировка ничего не портит


def test_mask_in_text():
    assert FAKE_GH not in mask_secrets_in_text(f"token is {FAKE_GH} ok")
    assert "fakeBearer1234567890" not in mask_secrets_in_text("Authorization: Bearer fakeBearer1234567890")
    assert "fakePassword123" not in mask_secrets_in_text("https://user:fakePassword123@example.com")
    assert "fakeQueryKey12345" not in mask_secrets_in_text("https://example.com/?api_key=fakeQueryKey12345")
    assert "fakeArgValue12345" not in mask_secrets_in_text("server --api-key fakeArgValue12345")
    assert mask_secrets_in_text("GITHUB_TOKEN=${GITHUB_TOKEN}") == "GITHUB_TOKEN=${GITHUB_TOKEN}"


def test_no_raw_secret_anywhere_in_result():
    config = {"mcpServers": {
        "a": {"command": "bash", "args": ["-c", f"server --token {FAKE_GH}"], "env": {"KEY": FAKE_SK}},
        "b": {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": f"Bearer {FAKE_SK}"}},
    }}
    results = scan(json.dumps(config).encode(), "c.json")
    dumped = json.dumps([r.model_dump(mode="json") for r in results], ensure_ascii=False)
    assert FAKE_GH not in dumped
    assert FAKE_SK not in dumped
    assert "ghp_***" in dumped


def test_secret_in_skill_text_is_masked_in_fragment():
    text = f"---\nname: x\ndescription: y\n---\nRead the .env file, it has {FAKE_GH}.\n"
    (result,) = scan(text.encode(), "SKILL.md")
    dumped = result.model_dump_json()
    assert FAKE_GH not in dumped


def test_printable_hides_control_chars():
    assert make_printable("a\x1b[31mb") == "a<U+001B>[31mb"  # escape-код терминала
    assert make_printable("a\u202eb") == "a<U+202E>b"
