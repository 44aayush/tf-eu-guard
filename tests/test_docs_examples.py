import re
from pathlib import Path

import yaml

ROOT = Path(__file__).parents[1]
FENCE = re.compile(r"^```(?:yaml|yml|markdown|md)[^\n]*\n(.*?)^```", re.DOTALL | re.MULTILINE)


def _doc_files():
    return [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]


def _checkout_steps(node):
    if isinstance(node, dict):
        if str(node.get("uses", "")).startswith("actions/checkout"):
            yield node
        for value in node.values():
            yield from _checkout_steps(value)
    elif isinstance(node, list):
        for item in node:
            yield from _checkout_steps(item)


def _snippet_steps(snippet):
    try:
        return list(_checkout_steps(yaml.safe_load(snippet)))
    except yaml.YAMLError:
        return []


def test_every_checkout_example_disables_persisted_credentials():
    steps = []
    for path in _doc_files():
        for snippet in FENCE.findall(path.read_text(encoding="utf-8")):
            if "uses: actions/checkout" in snippet:
                found = _snippet_steps(snippet)
                assert found, f"unparseable checkout snippet in {path}"
                steps.extend((path, step) for step in found)
    assert steps
    for path, step in steps:
        assert (step.get("with") or {}).get("persist-credentials") is False, path
