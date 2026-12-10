from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_ci_counts_use_object_layout():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "jq 'length'" not in ci
    assert "jq '.findings | length'" in ci
