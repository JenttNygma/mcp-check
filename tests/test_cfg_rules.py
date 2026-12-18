"""Правила для настроек MCP. Для каждого: где срабатывает и похожий случай, где молчит.

Все секреты и адреса выдуманные.
"""

import pytest

from tests.helpers import config_rules

FAKE_GH = "ghp_FAKEexampleToken000000000000000000"


# ---------- CFG-01: версия не закреплена ----------

@pytest.mark.parametrize("server", [
    {"command": "npx", "args": ["-y", "@example/mcp-server"]},
    {"command": "npx", "args": ["-y", "@example/mcp-server@latest"]},
    {"command": "npx", "args": ["-y", "example-server@^1.2.0"]},
    {"command": "uvx", "args": ["example-mcp"]},
    {"command": "uvx", "args": ["--from", "example-mcp>=1.0", "example-mcp"]},
    {"command": "docker", "args": ["run", "-i", "--rm", "example/mcp"]},
    {"command": "docker", "args": ["run", "-i", "example/mcp:latest"]},
    {"command": "C:\\Program Files\\nodejs\\npx.cmd", "args": ["example-server"]},
    {"command": "cmd", "args": ["/c", "npx", "-y", "example-server"]},  # внутри cmd /c
])
def test_cfg01_fires(server):
    assert "CFG-01" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "npx", "args": ["-y", "@example/mcp-server@1.2.3"]},
    {"command": "uvx", "args": ["example-mcp@0.6.2"]},
    {"command": "uvx", "args": ["--from", "example-mcp==0.6.2", "example-mcp"]},
    {"command": "docker", "args": ["run", "-i", "--rm", "-e", "TOKEN", "example/mcp:1.4.0"]},
    {"command": "docker", "args": ["run", "-i", "example/mcp@sha256:" + "ab" * 32]},
    {"command": "node", "args": ["/opt/servers/example/index.js"]},  # не npx, правило не про это
])
def test_cfg01_silent(server):
    assert "CFG-01" not in config_rules(server)


# ---------- CFG-02: секрет открытым текстом ----------

@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": FAKE_GH}},
    {"command": "node", "args": ["s.js"], "env": {"DB_PASSWORD": "Fake-Passw0rd-123"}},
    {"command": "node", "args": ["s.js", "--api-key", "fakeKeyValue12345"]},
    {"command": "node", "args": ["s.js", "--token=fakeTokenValue12345"]},
    {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer fakeBearer1234567890"}},
    {"url": "https://mcp.example.com/mcp?api_key=fakeQueryKey12345"},
    {"url": "https://user:fakePassword123@mcp.example.com/mcp"},
])
def test_cfg02_fires(server):
    assert "CFG-02" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["s.js"], "env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}"}},
    {"command": "node", "args": ["s.js"], "env": {"API_KEY": "${env:API_KEY}"}},
    {"command": "node", "args": ["s.js"], "env": {"TOKEN_FILE": "/run/secrets/token"}},
    {"command": "node", "args": ["s.js"], "env": {"LOG_LEVEL": "debug"}},
    {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${input:token}"}},
    {"command": "node", "args": ["s.js", "--api-key", "${API_KEY}"]},
])
def test_cfg02_silent(server):
    assert "CFG-02" not in config_rules(server)


# ---------- CFG-03: http:// ----------

@pytest.mark.parametrize("server", [
    {"url": "http://mcp.example.com/sse"},
    {"url": "HTTP://10.0.0.5:8080/mcp"},
    {"command": "npx", "args": ["-y", "mcp-remote@0.1.0", "http://mcp.example.com/sse"]},
])
def test_cfg03_fires(server):
    assert "CFG-03" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"url": "https://mcp.example.com/sse"},
    {"url": "http://localhost:3000/mcp"},
    {"url": "http://127.0.0.1:3000/mcp"},
])
def test_cfg03_silent(server):
    assert "CFG-03" not in config_rules(server)


# ---------- CFG-04: весь диск или домашняя папка ----------

@pytest.mark.parametrize("server", [
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "/"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "~"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "C:\\"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "/home/ivan"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "C:\\Users\\ivan"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "--root=/"]},
    {"command": "docker", "args": ["run", "-i", "-v", "/:/host", "example/fs:1.0.0"]},
    {"command": "docker", "args": ["run", "-i", "--mount", "type=bind,source=/home/ivan,target=/data", "example/fs:1.0.0"]},
])
def test_cfg04_fires(server):
    assert "CFG-04" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "/home/ivan/projects/app"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "C:\\Users\\ivan\\Projects\\app"]},
    {"command": "npx", "args": ["-y", "fs-server@1.0.0", "~/projects/app"]},
    {"command": "docker", "args": ["run", "-i", "-v", "/srv/data:/data:ro", "example/fs:1.0.0"]},
])
def test_cfg04_silent(server):
    assert "CFG-04" not in config_rules(server)


# ---------- CFG-05: запуск через оболочку ----------

@pytest.mark.parametrize("server", [
    {"command": "bash", "args": ["-c", "node server.js"]},
    {"command": "sh", "args": ["-c", "node server.js"]},
    {"command": "/bin/bash", "args": ["-lc", "node server.js"]},
    {"command": "powershell", "args": ["-File", "server.ps1"]},
    {"command": "cmd", "args": ["/c", "node", "server.js"]},
    {"command": "bash -c 'node server.js'"},  # вся команда в одной строке
])
def test_cfg05_fires(server):
    assert "CFG-05" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["server.js"]},
    {"command": "bash", "args": ["/opt/servers/start.sh"]},  # запуск файла, без -c
    {"command": "python", "args": ["-m", "example_server", "-c", "config.yaml"]},  # -c у python, не у оболочки
])
def test_cfg05_silent(server):
    assert "CFG-05" not in config_rules(server)


# ---------- CFG-06: скачать и сразу запустить ----------

@pytest.mark.parametrize("server", [
    {"command": "bash", "args": ["-c", "curl -fsSL https://get.example.com/i.sh | sh"]},
    {"command": "sh", "args": ["-c", "wget -qO- https://get.example.com/i.sh | sudo bash"]},
    {"command": "bash", "args": ["-c", "bash <(curl -s https://get.example.com/i.sh)"]},
    {"command": "powershell", "args": ["-Command", "iwr https://get.example.com/i.ps1 | iex"]},
])
def test_cfg06_fires(server):
    assert "CFG-06" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "bash", "args": ["-c", "curl -fsSL https://get.example.com/data.json -o data.json"]},
    {"command": "bash", "args": ["-c", "cat notes.txt | grep todo"]},
])
def test_cfg06_silent(server):
    assert "CFG-06" not in config_rules(server)


# ---------- CFG-07: автоодобрение и отключённые проверки ----------

@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["s.js", "--yolo"]},
    {"command": "node", "args": ["s.js", "--dangerously-skip-permissions"]},
    {"command": "node", "args": ["s.js", "--insecure"]},
    {"command": "node", "args": ["s.js"], "autoApprove": ["delete_file", "run_command"]},
    {"command": "node", "args": ["s.js"], "alwaysAllow": ["write_file"]},
    {"command": "node", "args": ["s.js"], "trust": True},
    {"command": "node", "args": ["s.js"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "0"}},
    {"command": "docker", "args": ["run", "--privileged", "example/mcp:1.0.0"]},
])
def test_cfg07_fires(server):
    assert "CFG-07" in config_rules(server)


@pytest.mark.parametrize("server", [
    {"command": "node", "args": ["s.js", "--verbose"]},
    {"command": "node", "args": ["s.js"], "autoApprove": []},
    {"command": "node", "args": ["s.js"], "trust": False},
    {"command": "node", "args": ["s.js"], "env": {"NODE_TLS_REJECT_UNAUTHORIZED": "1"}},
    {"command": "npx", "args": ["-y", "example-server@1.0.0"]},  # -y у npx не флаг автоодобрения действий
])
def test_cfg07_silent(server):
    assert "CFG-07" not in config_rules(server)


# ---------- CFG-08: нет видимой аутентификации ----------

def test_cfg08_fires_and_mentions_oauth():
    import json
    from scanner.scan import scan

    content = json.dumps({"mcpServers": {"r": {"url": "https://mcp.example.com/mcp"}}}).encode()
    (result,) = scan(content, "c.json")
    (finding,) = [f for f in result.findings if f.rule_id == "CFG-08"]
    assert finding.severity.value == "low"
    assert "OAuth" in finding.explanation


@pytest.mark.parametrize("server", [
    {"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${TOKEN}"}},
    {"url": "https://mcp.example.com/mcp", "headers": {"X-API-Key": "${API_KEY}"}},
    {"url": "http://localhost:3000/mcp"},
    {"command": "node", "args": ["s.js"]},  # локальный сервер
])
def test_cfg08_silent(server):
    assert "CFG-08" not in config_rules(server)
