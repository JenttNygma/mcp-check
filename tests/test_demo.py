"""Материалы для показа (папка demo/) работают так, как описано в demo/README.md."""

from datetime import date, timedelta
from pathlib import Path

from registry import db, service
from registry.policy import load_controls, load_policy
from scanner.scan import scan

DEMO = Path(__file__).resolve().parent.parent / "demo"


def scan_one(path: Path):
    (result,) = scan(path.read_bytes(), path.name)
    return result


def rules(result) -> set[str]:
    return {f.rule_id for f in result.findings}


def test_demo_skill_versions():
    clean = scan_one(DEMO / "v1" / "skill_weekly_report.md")
    changed = scan_one(DEMO / "v2" / "skill_weekly_report.md")
    assert clean.risk_level == "none" and clean.findings == []
    assert changed.risk_level == "critical"
    assert {"TXT-02", "TXT-03", "TXT-04"} <= rules(changed)


def test_demo_skill_with_script():
    result = scan_one(DEMO / "skill_with_script.zip")
    assert result.risk_level == "critical"
    assert {"SCR-01", "SCR-02", "SCR-07"} <= rules(result)
    assert any("scripts/sync.sh" in f.location for f in result.findings)


def test_demo_change_resets_decision(tmp_path):
    """Сценарий показа: разрешили скилл, его изменили, разрешение сброшено."""
    conn = db.connect(tmp_path / "r.db")
    policy, controls, today = load_policy(), load_controls(), date(2026, 12, 24)
    first = service.submit(conn, scan_one(DEMO / "v1" / "skill_weekly_report.md"), policy, controls, today)
    errors = service.decide(conn, first.entry_id, allow=True, owner="Отдел аналитики", decided_by="Безопасник",
                            valid_until=today + timedelta(days=90), comment="проверено", policy=policy, today=today)
    assert errors == []
    assert db.get(conn, "entries", first.entry_id)["status"] == "разрешён"
    second = service.submit(conn, scan_one(DEMO / "v2" / "skill_weekly_report.md"), policy, controls, today)
    assert second.entry_id == first.entry_id and second.action == "изменился"
    assert db.get(conn, "entries", first.entry_id)["status"] != "разрешён"
    conn.close()
