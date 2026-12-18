"""policy.yaml и controls.yaml: читаются, проверяются, покрывают все правила."""

import pytest

from registry.policy import PolicyError, load_controls, load_policy
from scanner.rules import RULES


def test_policy_loads():
    policy = load_policy()
    assert policy.auto_decisions.suspend_levels == ["critical"]
    assert policy.default_term_days <= policy.max_term_days


def test_every_rule_has_one_or_two_controls_and_empty_reference():
    controls = load_controls()
    assert set(controls) == set(RULES) | {"ML-01"}  # ML-01: находка модели (этап 4)
    for rule_id, item in controls.items():
        assert item.threat.strip(), rule_id
        assert 1 <= len(item.controls) <= 2, rule_id
        for control in item.controls:
            assert control.reference == "", f"{rule_id}: ссылку на пункт заполняет человек"


@pytest.mark.parametrize("text, word", [
    ("auto_decisions: [", "policy"),
    ("auto_decisions:\n  repeat_human_allow: true\n  suspend_levels: [ultra]\n", "ultra"),
])
def test_broken_policy_gives_clear_error(tmp_path, text, word):
    path = tmp_path / "policy.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(PolicyError, match=word):
        load_policy(path)


def test_wrong_recommendation_word(tmp_path):
    text = (tmp_path / "x").parent / "p.yaml"
    from pathlib import Path

    original = Path(__file__).resolve().parent.parent / "policy.yaml"
    text.write_text(original.read_text(encoding="utf-8").replace("high: запретить", "high: можно"),
                    encoding="utf-8")
    with pytest.raises(PolicyError, match="можно"):
        load_policy(text)
