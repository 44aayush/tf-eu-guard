import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CI = ROOT / ".github" / "workflows" / "ci.yml"


def test_ci_counts_use_object_layout():
    ci = CI.read_text(encoding="utf-8")
    assert "jq 'length'" not in ci
    assert "jq '.findings | length'" in ci


def test_ci_does_not_grep_scan_json_documents():
    ci = CI.read_text(encoding="utf-8")
    assert not re.search(r"grep\s+-q\b[^\n]*\b\S*scan\.json", ci)
    assert "any(.findings[]; .check_id == $id)" in ci
