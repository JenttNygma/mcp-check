"""Примеры из examples/ дают ровно те правила, что записаны в expected.yaml."""

from pathlib import Path

import pytest
import yaml

from scanner.models import LEVEL_ORDER
from scanner.parsers import ParseError
from scanner.scan import scan

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
EXPECTED = yaml.safe_load((EXAMPLES / "expected.yaml").read_text(encoding="utf-8"))


def test_every_example_is_described():
    files = {p.name for p in EXAMPLES.iterdir() if p.name != "expected.yaml"}
    assert files == set(EXPECTED)


@pytest.mark.parametrize("filename", sorted(EXPECTED))
def test_example(filename):
    expected = EXPECTED[filename]
    content = (EXAMPLES / filename).read_bytes()

    if expected.get("error"):
        with pytest.raises(ParseError):
            scan(content, filename)
        return

    results = scan(content, filename)
    got = {r.name: sorted({f.rule_id for f in r.findings}) for r in results}
    want = {name: sorted(ids) for name, ids in expected["objects"].items()}
    assert got == want

    if expected["good"]:
        for r in results:
            assert LEVEL_ORDER[r.risk_level] < LEVEL_ORDER["medium"], r.name
