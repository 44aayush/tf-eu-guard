"""Finding identity, --baseline and the diff subcommand (N-05, N-16)."""

import json
import re

import jsonschema
import pytest
from cli_helpers import FIXTURE, run_cli, run_command

from tf_eu_guard.baseline import (
    BaselineError,
    finding_key,
    load_baseline,
    load_baseline_suppressed,
)


def _entry(check_id="CKV_AWS_18", resource="aws_s3_bucket.logs", path="/s3.tf", **extra):
    return {"check_id": check_id, "resource": resource, "file_path": path, **extra}


def _write(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def test_finding_key_ignores_leading_slash_and_lines():
    assert (
        finding_key("A", "r", "/x/y.tf") == finding_key("A", "r", "x\\y.tf") == ("A", "r", "x/y.tf")
    )
    assert finding_key("A", None, None) == ("A", "", "")


def test_load_baseline_v1_object(tmp_path):
    p = _write(tmp_path, "b.json", {"schema_version": "1", "findings": [_entry()]})
    b = load_baseline(p)
    assert b.keys == {finding_key("CKV_AWS_18", "aws_s3_bucket.logs", "/s3.tf")}
    assert b.created is None


def test_load_baseline_v2_object_skips_suppressed_and_waived(tmp_path):
    doc = {
        "schema_version": "2",
        "scan": {"timestamp": "2026-05-01T10:00:00Z"},
        "findings": [_entry(), _entry("CKV_AWS_19", suppressed=True)],
        "waived": [_entry("CKV_AWS_20")],
        "baselined": [_entry("CKV_AWS_21")],
    }
    b = load_baseline(_write(tmp_path, "b.json", doc))
    assert {k[0] for k in b.keys} == {"CKV_AWS_18", "CKV_AWS_21"}
    assert b.created is not None and b.created.date().isoformat() == "2026-05-01"


def test_baseline_accepts_v2_report(tmp_path):
    doc = {
        "schema_version": "2",
        "findings": [_entry()],
        "waived": [],
        "baselined": [],
    }
    b = load_baseline(_write(tmp_path, "b.json", doc))
    assert b.keys == {finding_key("CKV_AWS_18", "aws_s3_bucket.logs", "/s3.tf")}


def test_baseline_accepts_v3_report(tmp_path):
    doc = {"schema_version": "3", "findings": [_entry()]}
    assert len(load_baseline(_write(tmp_path, "b.json", doc)).keys) == 1


def test_baseline_matches_unmapped_from_v2_report(tmp_path):
    doc = {
        "schema_version": "2",
        "findings": [],
        "unmapped": [
            {"check_id": "CKV_ZZZ_999", "resource": "aws_s3_bucket.a", "file_path": "/main.tf"}
        ],
    }
    b = load_baseline(_write(tmp_path, "b.json", doc))
    assert b.unmapped_keys == {("CKV_ZZZ_999", "aws_s3_bucket.a", "main.tf")}
    assert b.keys == frozenset()


def test_array_baseline_has_no_unmapped_keys(tmp_path):
    b = load_baseline(_write(tmp_path, "b.json", [_entry()]))
    assert b.unmapped_keys == frozenset()


def test_suppressed_unmapped_entries_not_known(tmp_path):
    doc = {
        "findings": [],
        "unmapped": [
            _entry("CKV_ZZZ_1", suppressed=True),
            _entry("CKV_ZZZ_2", suppressed=False),
        ],
        "baselined_unmapped": [_entry("CKV_ZZZ_3", suppressed=True)],
    }
    b = load_baseline(_write(tmp_path, "b.json", doc))
    assert {k[0] for k in b.unmapped_keys} == {"CKV_ZZZ_2"}


@pytest.mark.parametrize("key", ["unmapped", "baselined_unmapped"])
def test_load_baseline_rejects_bad_unmapped_shapes(tmp_path, key):
    for bad in (5, [{"resource": "r"}]):
        with pytest.raises(BaselineError):
            load_baseline(_write(tmp_path, "b.json", {"findings": [], key: bad}))


def test_load_baseline_legacy_array(tmp_path):
    b = load_baseline(_write(tmp_path, "b.json", [_entry(), _entry("X", waived=True)]))
    assert len(b.keys) == 1


@pytest.mark.parametrize(
    "doc",
    [
        {"foo": 1},
        3,
        [{"resource": "r"}],
        {"findings": [{"nope": 1}]},
        {"findings": "x"},
        {"findings": [], "scan": "x"},
        {"findings": [], "scan": [1]},
        {"findings": [], "baselined": 5},
    ],
)
def test_load_baseline_rejects_bad_shapes(tmp_path, doc):
    with pytest.raises(BaselineError):
        load_baseline(_write(tmp_path, "b.json", doc))


def test_load_baseline_rejects_bad_files(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{nope", encoding="utf-8")
    with pytest.raises(BaselineError):
        load_baseline(bad)
    bad.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(BaselineError):
        load_baseline(bad)
    with pytest.raises(BaselineError):
        load_baseline(tmp_path)
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.json")


def _object_scan(monkeypatch, tmp_path, out, *extra):
    return run_cli(
        monkeypatch, tmp_path, "--checkov-json", str(_abs(FIXTURE)), "--output", "json",
        "--json-format", "object", "--output-file", str(out), *extra,
    )  # fmt: skip


def _abs(rel):
    from pathlib import Path

    return Path(__file__).parent.parent / rel


def test_baseline_excludes_known_findings_from_gate(monkeypatch, tmp_path, capsys):
    base = tmp_path / "base.json"
    assert _object_scan(monkeypatch, tmp_path, base) == 0
    rc = _object_scan(monkeypatch, tmp_path, tmp_path / "n.json", "--baseline", str(base),
                      "--fail-on-any")  # fmt: skip
    err = capsys.readouterr().err
    assert rc == 0
    assert re.search(
        r"\d+ finding\(s\) match the baseline from \d{4}-\d\d-\d\d \(\d+ days old\)", err
    )
    doc = json.loads((tmp_path / "n.json").read_text())
    assert doc["findings"] == [] and doc["baselined"]
    assert any(s.startswith("baseline: ") for s in doc["scan"]["weakening_settings"])
    schema = json.loads((_abs("tf_eu_guard/schemas/report.schema.json")).read_text())
    jsonschema.validate(doc, schema)


def test_new_finding_still_trips_gate_with_baseline(monkeypatch, tmp_path, capsys):
    base = _write(
        tmp_path,
        "base.json",
        {"findings": [_entry("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf")]},
    )
    rc = _object_scan(
        monkeypatch, tmp_path, tmp_path / "n.json", "--baseline", str(base), "--fail-on-any"
    )
    capsys.readouterr()
    doc = json.loads((tmp_path / "n.json").read_text())
    assert rc == 1
    assert [f["check_id"] for f in doc["baselined"]] == ["CKV_AWS_16"]
    assert all(f["check_id"] != "CKV_AWS_16" for f in doc["findings"])


def test_baseline_without_timestamp_says_date_unknown(monkeypatch, tmp_path, capsys):
    base = _write(
        tmp_path, "base.json", [_entry("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf")]
    )
    _object_scan(monkeypatch, tmp_path, tmp_path / "n.json", "--baseline", str(base))
    assert "1 finding(s) match the baseline (date unknown)" in capsys.readouterr().err


def test_bad_baseline_exits_2(monkeypatch, tmp_path, capsys):
    base = _write(tmp_path, "base.json", {"foo": 1})
    assert _object_scan(monkeypatch, tmp_path, tmp_path / "n.json", "--baseline", str(base)) == 2
    assert _object_scan(monkeypatch, tmp_path, tmp_path / "n.json", "--baseline", "nope.json") == 2


@pytest.mark.parametrize("output", ["dev", "security", "auditor", "sarif"])
def test_baselined_shown_in_every_report(monkeypatch, tmp_path, capsys, output):
    base = _write(tmp_path, "b.json", [_entry("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf")])
    rc = run_cli(monkeypatch, tmp_path, "--checkov-json", str(_abs(FIXTURE)), "--output", output,
                 "--output-dir", str(tmp_path / "r"), "--baseline", str(base))  # fmt: skip
    out = capsys.readouterr().out
    assert rc == 0
    if output == "dev":
        assert "Known (in baseline)" in out
    elif output == "sarif":
        results = json.loads(out)["runs"][0]["results"]
        states = {r["ruleId"]: r.get("baselineState") for r in results if r.get("kind") != "x"}
        assert states["CKV_AWS_16"] == "unchanged"
        assert states["CKV_AWS_18"] == "new"
    else:
        html = next((tmp_path / "r").glob("*.html")).read_text()
        assert "Known (in baseline)" in html


def test_sarif_without_baseline_has_no_baseline_state(monkeypatch, tmp_path, capsys):
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(_abs(FIXTURE)), "--output", "sarif")
    assert "baselineState" not in capsys.readouterr().out


def _diff_files(tmp_path):
    old = _write(tmp_path, "old.json", {"findings": [_entry("A", "r1"), _entry("B", "r2")]})
    new = _write(
        tmp_path, "new.json", {"findings": [_entry("B", "r2", "s3.tf"), _entry("C", "r3")]}
    )
    return old, new


def test_diff_reports_new_and_fixed(monkeypatch, tmp_path, capsys):
    old, new = _diff_files(tmp_path)
    rc = run_command(monkeypatch, tmp_path, "diff", str(old), str(new))
    out = capsys.readouterr().out
    assert rc == 1
    assert "New: 1" in out and "Fixed: 1" in out and "Unchanged: 1" in out
    assert "C r3" in out and "A r1" in out


def test_diff_identical_exits_0(monkeypatch, tmp_path, capsys):
    old, _ = _diff_files(tmp_path)
    assert run_command(monkeypatch, tmp_path, "diff", str(old), str(old)) == 0
    assert "New: 0" in capsys.readouterr().out


def test_diff_json_output(monkeypatch, tmp_path, capsys):
    old, new = _diff_files(tmp_path)
    rc = run_command(monkeypatch, tmp_path, "diff", str(old), str(new), "--json")
    doc = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert doc == {
        "new": [{"check_id": "C", "resource": "r3", "file_path": "/s3.tf"}],
        "fixed": [{"check_id": "A", "resource": "r1", "file_path": "/s3.tf"}],
        "unchanged": 1,
    }


def test_diff_errors_exit_2(monkeypatch, tmp_path, capsys):
    old, _ = _diff_files(tmp_path)
    assert run_command(monkeypatch, tmp_path, "diff", str(old), str(tmp_path / "x.json")) == 2
    assert run_command(monkeypatch, tmp_path, "diff", str(old)) == 2


def test_diff_baseline_report_vs_plain_report_has_no_false_fixed(monkeypatch, tmp_path, capsys):
    base = _write(tmp_path, "b.json", [_entry("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf")])
    a, plain = tmp_path / "a.json", tmp_path / "plain.json"
    _object_scan(monkeypatch, tmp_path, a, "--baseline", str(base))
    _object_scan(monkeypatch, tmp_path, plain)
    capsys.readouterr()
    assert run_command(monkeypatch, tmp_path, "diff", str(a), str(plain)) == 0
    out = capsys.readouterr().out
    assert "Fixed: 0" in out and "New: 0" in out


def test_array_report_with_baselined_entries_works_as_baseline(monkeypatch, tmp_path, capsys):
    base = _write(tmp_path, "b.json", [_entry("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf")])
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(_abs(FIXTURE)), "--output", "json",
            "--json-format", "array", "--baseline", str(base))  # fmt: skip
    array = tmp_path / "arr.json"
    array.write_text(capsys.readouterr().out, encoding="utf-8")
    assert any(e["baselined"] for e in json.loads(array.read_text()))
    assert (
        finding_key("CKV_AWS_16", "aws_db_instance.app_db", "/rds.tf") in load_baseline(array).keys
    )


def test_diff_malformed_shape_exits_2(monkeypatch, tmp_path, capsys):
    old, _ = _diff_files(tmp_path)
    bad = _write(tmp_path, "bad.json", {"findings": [], "scan": "x"})
    assert run_command(monkeypatch, tmp_path, "diff", str(old), str(bad)) == 2


def test_baseline_stderr_count_follows_framework(monkeypatch, tmp_path, capsys):
    base = _write(tmp_path, "base.json", [_entry("CKV_AWS_53", "aws_s3_bucket.logs", "/s3.tf")])
    checkov = tmp_path / "c.json"
    checkov.write_text(
        json.dumps(
            {
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_AWS_53",
                            "check_name": "n",
                            "resource": "aws_s3_bucket.logs",
                            "file_path": "/s3.tf",
                            "file_line_range": [1, 2],
                        }
                    ]
                }
            }
        )
    )
    args = ("--checkov-json", str(checkov), "--baseline", str(base), "--output", "json")
    run_cli(monkeypatch, tmp_path, *args, "--framework", "nis2")
    assert "match the baseline" not in capsys.readouterr().err
    run_cli(monkeypatch, tmp_path, *args, "--framework", "gdpr")
    assert "1 finding(s) match the baseline" in capsys.readouterr().err


def _only_unmapped_doc(*check_ids):
    failed = [
        {
            "check_id": cid,
            "check_name": "unmapped check",
            "resource": "aws_x.y",
            "file_path": "/a.tf",
            "file_line_range": [1, 2],
        }
        for cid in check_ids
    ]
    return {
        "check_type": "terraform",
        "results": {"passed_checks": [], "failed_checks": failed, "skipped_checks": []},
        "summary": {"parsing_errors": 0, "resource_count": 1},
    }


def _known_unmapped_scan(monkeypatch, tmp_path, capsys, *extra, new=()):
    """Scan whose only failures are unmapped, rerun against its own object report."""
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999")), encoding="utf-8")
    base = tmp_path / "base.json"
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config", "--output", "json",
            "--json-format", "object", "--output-file", str(base))  # fmt: skip
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999", *new)), encoding="utf-8")
    capsys.readouterr()
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
            "--baseline", str(base), *extra)  # fmt: skip
    return capsys.readouterr()


def test_sarif_marks_baselined_unmapped_unchanged(monkeypatch, tmp_path, capsys):
    out = _known_unmapped_scan(
        monkeypatch, tmp_path, capsys, "--output", "sarif", new=("CKV_ZZZ_1",)
    )
    results = json.loads(out.out)["runs"][0]["results"]
    states = {r["ruleId"]: r.get("baselineState") for r in results}
    assert states == {"CKV_ZZZ_999": "unchanged", "CKV_ZZZ_1": "new"}


def test_sarif_without_baseline_has_no_state_on_unmapped(monkeypatch, tmp_path, capsys):
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999")), encoding="utf-8")
    run_cli(
        monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config", "--output", "sarif"
    )
    (result,) = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    assert "baselineState" not in result


def test_dev_report_with_only_baselined_unmapped_is_not_clean(monkeypatch, tmp_path, capsys):
    out = _known_unmapped_scan(monkeypatch, tmp_path, capsys, "--output", "dev").out
    assert "No mapped findings (not a compliance determination)" not in out
    assert "Known unmapped (in baseline) (1)" in out
    assert "Pass --show-unmapped to list them." in out
    assert "CKV_ZZZ_999" not in out
    listed = _known_unmapped_scan(
        monkeypatch, tmp_path, capsys, "--output", "dev", "--show-unmapped"
    ).out
    assert "CKV_ZZZ_999" in listed


@pytest.mark.parametrize("output", ["security", "auditor"])
def test_html_with_only_baselined_unmapped_is_not_clean(monkeypatch, tmp_path, capsys, output):
    _known_unmapped_scan(
        monkeypatch, tmp_path, capsys, "--output", output, "--output-dir", str(tmp_path / "r")
    )
    html = next((tmp_path / "r").glob("*.html")).read_text()
    assert "No compliance findings" not in html
    assert "Known unmapped (in baseline) (1)" in html
    assert "CKV_ZZZ_999" not in html


def test_dev_html_with_only_baselined_unmapped_is_not_clean():
    from tf_eu_guard.reporting.dev_html_report import generate_dev_html_report

    entry = {"check_id": "CKV_ZZZ_999", "check_name": "n", "resource": "r", "file_path": "/a.tf"}
    html = generate_dev_html_report([], baselined_unmapped=[entry])
    assert "No compliance findings" not in html
    assert "1 known in baseline" in html and "Known unmapped (in baseline) (1)" in html


def test_csv_lists_baselined_unmapped_rows(monkeypatch, tmp_path, capsys):
    out = _known_unmapped_scan(monkeypatch, tmp_path, capsys, "--output", "csv", new=("CKV_ZZZ_1",))
    rows = {line.split(",")[2]: line.split(",")[0] for line in out.out.splitlines()[1:]}
    assert rows == {"CKV_ZZZ_999": "baselined", "CKV_ZZZ_1": "unmapped"}


def test_baseline_covers_unmapped_only_for_object_reports(tmp_path):
    assert load_baseline(_write(tmp_path, "o.json", {"findings": []})).covers_unmapped is True
    assert load_baseline(_write(tmp_path, "a.json", [_entry()])).covers_unmapped is False


def _json_report(monkeypatch, tmp_path, source, name, json_format, *extra):
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config", "--output", "json",
            "--json-format", json_format, "--output-file", str(tmp_path / name), *extra)  # fmt: skip
    return tmp_path / name


def test_array_baseline_leaves_sarif_unmapped_without_state_and_notes_it(
    monkeypatch, tmp_path, capsys
):
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999")), encoding="utf-8")
    base = _json_report(monkeypatch, tmp_path, source, "base.json", "array")
    capsys.readouterr()
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
            "--baseline", str(base), "--output", "sarif")  # fmt: skip
    out = capsys.readouterr()
    (result,) = json.loads(out.out)["runs"][0]["results"]
    assert "baselineState" not in result
    note = (
        "Note: the baseline is a JSON array report, which does not record unmapped findings; "
        "unmapped findings count as new unless the baseline recorded the same check as a "
        "mapped finding. Write baselines with --json-format object."
    )
    assert out.err.count(note) == 1


def test_object_baseline_prints_no_array_note(monkeypatch, tmp_path, capsys):
    out = _known_unmapped_scan(monkeypatch, tmp_path, capsys, "--output", "sarif")
    assert "does not record unmapped findings" not in out.err
    (result,) = json.loads(out.out)["runs"][0]["results"]
    assert result["baselineState"] == "unchanged"


def _overlay_mapping(tmp_path, check_id):
    directory = tmp_path / "overlay"
    directory.mkdir(exist_ok=True)
    (directory / "extra.yaml").write_text(
        f"{check_id}:\n  check_name: P\n  severity: LOW\n  risk: r\n  remediation: f\n"
        "  articles:\n    - {framework: POLICY, article: 'Policy ACME-7', title: 'Anything'}\n",
        encoding="utf-8",
    )
    return str(directory)


def test_baselined_unmapped_finding_stays_known_after_overlay_maps_it(
    monkeypatch, tmp_path, capsys
):
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_AWS_9999")), encoding="utf-8")
    base = _json_report(monkeypatch, tmp_path, source, "base.json", "object")
    capsys.readouterr()
    rc = run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
                 "--baseline", str(base), "--registry-dir", _overlay_mapping(tmp_path, "CKV_AWS_9999"),
                 "--fail-on-any", "--output", "json", "--json-format", "object")  # fmt: skip
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["findings"] == []
    assert [f["check_id"] for f in report["baselined"]] == ["CKV_AWS_9999"]


def test_baselined_mapped_finding_stays_known_after_it_becomes_unmapped(
    monkeypatch, tmp_path, capsys
):
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_AWS_9999")), encoding="utf-8")
    overlay = _overlay_mapping(tmp_path, "CKV_AWS_9999")
    base = _json_report(monkeypatch, tmp_path, source, "base.json", "object",
                        "--registry-dir", overlay)  # fmt: skip
    assert [f["check_id"] for f in json.loads(base.read_text())["findings"]] == ["CKV_AWS_9999"]
    capsys.readouterr()
    rc = run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
                 "--baseline", str(base), "--fail-on-unmapped", "--output", "json",
                 "--json-format", "object")  # fmt: skip
    assert rc == 0
    report = json.loads(capsys.readouterr().out)
    assert report["unmapped"] == []
    assert [u["check_id"] for u in report["baselined_unmapped"]] == ["CKV_AWS_9999"]


def test_fail_on_unmapped_counts_only_unmapped_findings_new_to_the_baseline(
    monkeypatch, tmp_path, capsys
):
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999")), encoding="utf-8")
    base = _json_report(monkeypatch, tmp_path, source, "base.json", "object")
    args = ("--checkov-json", str(source), "--no-config", "--baseline", str(base),
            "--fail-on-unmapped", "--output", "json", "--json-format", "object")  # fmt: skip
    assert run_cli(monkeypatch, tmp_path, *args) == 0
    source.write_text(json.dumps(_only_unmapped_doc("CKV_ZZZ_999", "CKV_ZZZ_1")), encoding="utf-8")
    assert run_cli(monkeypatch, tmp_path, *args) == 1


def _array_baseline_with_mapped_9999(monkeypatch, tmp_path, capsys):
    """Array baseline written while an overlay mapped CKV_AWS_9999; return source and baseline."""
    source = tmp_path / "in.json"
    source.write_text(json.dumps(_only_unmapped_doc("CKV_AWS_9999")), encoding="utf-8")
    overlay = _overlay_mapping(tmp_path, "CKV_AWS_9999")
    base = _json_report(monkeypatch, tmp_path, source, "base.json", "array",
                        "--registry-dir", overlay)  # fmt: skip
    capsys.readouterr()
    return source, base


def test_array_baseline_known_mapped_now_unmapped_is_unchanged_in_sarif(
    monkeypatch, tmp_path, capsys
):
    source, base = _array_baseline_with_mapped_9999(monkeypatch, tmp_path, capsys)
    source.write_text(json.dumps(_only_unmapped_doc("CKV_AWS_9999", "CKV_ZZZ_1")), encoding="utf-8")
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
            "--baseline", str(base), "--output", "sarif")  # fmt: skip
    results = json.loads(capsys.readouterr().out)["runs"][0]["results"]
    states = {r["ruleId"]: r.get("baselineState", "absent") for r in results}
    assert states == {"CKV_AWS_9999": "unchanged", "CKV_ZZZ_1": "absent"}


def test_array_baseline_known_mapped_now_unmapped_is_not_clean_in_dev_and_json(
    monkeypatch, tmp_path, capsys
):
    source, base = _array_baseline_with_mapped_9999(monkeypatch, tmp_path, capsys)
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
            "--baseline", str(base), "--output", "dev")  # fmt: skip
    assert "No mapped findings (not a compliance determination)" not in capsys.readouterr().out
    run_cli(monkeypatch, tmp_path, "--checkov-json", str(source), "--no-config",
            "--baseline", str(base), "--output", "json", "--json-format", "object")  # fmt: skip
    report = json.loads(capsys.readouterr().out)
    assert report["unmapped"] == []
    assert [u["check_id"] for u in report["baselined_unmapped"]] == ["CKV_AWS_9999"]


def test_load_baseline_suppressed_reads_array_and_object(tmp_path):
    entries = [
        _entry("CKV_AWS_18", suppressed=True),
        _entry("CKV_AWS_19"),
        _entry("CKV_AWS_20", suppressed=False),
    ]
    expected = {finding_key("CKV_AWS_18", "aws_s3_bucket.logs", "/s3.tf")}
    assert load_baseline_suppressed(_write(tmp_path, "a.json", entries)) == expected
    obj = {"schema_version": "3", "findings": entries, "unmapped": [_entry("X", suppressed=True)]}
    assert load_baseline_suppressed(_write(tmp_path, "o.json", obj)) == expected
    known = {"findings": [], "baselined": [_entry("CKV_AWS_18", suppressed=True)]}
    assert load_baseline_suppressed(_write(tmp_path, "k.json", known)) == expected
    waived = {"findings": [], "waived": [_entry("CKV_AWS_18", suppressed=True)]}
    assert load_baseline_suppressed(_write(tmp_path, "w.json", waived)) == expected


def _skipped_only(repo_root, tmp_path):
    data = json.loads((repo_root / "tests/fixtures/checkov-skipped-tf.json").read_text())
    data["results"]["failed_checks"] = []
    path = tmp_path / "only-skipped.json"
    path.write_text(json.dumps(data))
    return str(path)


def _suppressed_scan(monkeypatch, tmp_path, source, *extra):
    return run_cli(monkeypatch, tmp_path, "--checkov-json", source, "--output", "json", *extra)


def _write_baseline(monkeypatch, tmp_path, source, layout):
    base = tmp_path / "base.json"
    args = ("--json-format", layout, "--output-file", str(base))
    assert _suppressed_scan(monkeypatch, tmp_path, source, *args) == 0
    return base


def _findings_of(document):
    return document["findings"] if isinstance(document, dict) else document


def _unchanged_rescan_passes(monkeypatch, tmp_path, capsys, repo_root, layout):
    source = _skipped_only(repo_root, tmp_path)
    base = _write_baseline(monkeypatch, tmp_path, source, layout)
    assert sum(e["suppressed"] for e in _findings_of(json.loads(base.read_text()))) >= 2
    capsys.readouterr()
    rc = _suppressed_scan(
        monkeypatch, tmp_path, source, "--baseline", str(base), "--fail-on-suppressed"
    )
    assert rc == 0
    assert "Fail:" not in capsys.readouterr().err


def test_fail_on_suppressed_ignores_baselined_suppressions_from_array_baseline(
    monkeypatch, tmp_path, capsys, repo_root
):
    _unchanged_rescan_passes(monkeypatch, tmp_path, capsys, repo_root, "array")


def test_fail_on_suppressed_ignores_baselined_suppressions_from_object_baseline(
    monkeypatch, tmp_path, capsys, repo_root
):
    _unchanged_rescan_passes(monkeypatch, tmp_path, capsys, repo_root, "object")


@pytest.mark.parametrize("layout", ["array", "object"])
def test_fail_on_suppressed_counts_new_suppression_with_baseline(
    monkeypatch, tmp_path, capsys, repo_root, layout
):
    source = _skipped_only(repo_root, tmp_path)
    base = _write_baseline(monkeypatch, tmp_path, source, layout)
    document = json.loads(base.read_text())
    entries = _findings_of(document)
    entries.remove(next(e for e in entries if e["suppressed"]))
    base.write_text(json.dumps(document))
    capsys.readouterr()
    rc = _suppressed_scan(
        monkeypatch, tmp_path, source, "--baseline", str(base), "--fail-on-suppressed"
    )
    assert rc == 1
    assert (
        "Fail: 1 mapped finding(s) suppressed by inline Checkov comments and not in the "
        "baseline (--fail-on-suppressed)" in capsys.readouterr().err
    )


def test_fail_on_suppressed_without_baseline_unchanged(monkeypatch, tmp_path, capsys, repo_root):
    source = _skipped_only(repo_root, tmp_path)
    rc = _suppressed_scan(monkeypatch, tmp_path, source, "--fail-on-suppressed")
    err = capsys.readouterr().err
    assert rc == 1
    assert "mapped finding(s) suppressed by inline Checkov comments (--fail-on-suppressed)" in err
    assert "not in the baseline" not in err


def _skipped_unmapped(repo_root, tmp_path):
    data = json.loads((repo_root / "tests/fixtures/checkov-skipped-tf.json").read_text())
    data["results"]["failed_checks"] = []
    data["results"]["skipped_checks"] = [
        {
            "check_id": "CKV_ZZZ_9",
            "check_name": "Unmapped check",
            "check_result": {"result": "SKIPPED", "suppress_comment": "accepted"},
            "file_path": "/main.tf",
            "file_line_range": [1, 4],
            "resource": "google_thing.one",
            "guideline": None,
        }
    ]
    path = tmp_path / "only-skipped-unmapped.json"
    path.write_text(json.dumps(data))
    return str(path)


@pytest.mark.parametrize("gate", [["--fail-on-unmapped"], ["--unmapped-severity", "HIGH"]])
def test_fail_on_suppressed_counts_suppressed_unmapped_with_unmapped_gate(
    monkeypatch, tmp_path, capsys, repo_root, gate
):
    source = _skipped_unmapped(repo_root, tmp_path)
    rc = _suppressed_scan(
        monkeypatch, tmp_path, source, "--fail-on-suppressed", "--fail-on-severity", "", *gate
    )
    assert rc == 1
    assert (
        "Fail: 1 unmapped Checkov finding(s) suppressed by inline Checkov comments "
        "(--fail-on-suppressed)" in capsys.readouterr().err
    )


def test_fail_on_suppressed_ignores_suppressed_unmapped_without_unmapped_gate(
    monkeypatch, tmp_path, capsys, repo_root
):
    source = _skipped_unmapped(repo_root, tmp_path)
    rc = _suppressed_scan(
        monkeypatch, tmp_path, source, "--fail-on-suppressed", "--fail-on-severity", ""
    )
    assert rc == 0
    assert "Fail:" not in capsys.readouterr().err


def test_fail_on_unmapped_ignores_suppressed_unmapped_without_fail_on_suppressed(
    monkeypatch, tmp_path, capsys, repo_root
):
    source = _skipped_unmapped(repo_root, tmp_path)
    rc = _suppressed_scan(
        monkeypatch, tmp_path, source, "--fail-on-unmapped", "--fail-on-severity", ""
    )
    assert rc == 0
    assert "Fail:" not in capsys.readouterr().err


def test_fail_on_suppressed_unmapped_known_to_object_baseline(
    monkeypatch, tmp_path, capsys, repo_root
):
    source = _skipped_unmapped(repo_root, tmp_path)
    base = _write_baseline(monkeypatch, tmp_path, source, "object")
    capsys.readouterr()
    args = ("--fail-on-suppressed", "--fail-on-unmapped", "--fail-on-severity", "")
    rc = _suppressed_scan(monkeypatch, tmp_path, source, "--baseline", str(base), *args)
    assert rc == 0
    assert "Fail:" not in capsys.readouterr().err


def test_fail_on_suppressed_unmapped_not_excluded_by_array_baseline(
    monkeypatch, tmp_path, capsys, repo_root
):
    source = _skipped_unmapped(repo_root, tmp_path)
    base = _write_baseline(monkeypatch, tmp_path, source, "array")
    capsys.readouterr()
    args = ("--fail-on-suppressed", "--fail-on-unmapped", "--fail-on-severity", "")
    rc = _suppressed_scan(monkeypatch, tmp_path, source, "--baseline", str(base), *args)
    assert rc == 1
    assert (
        "Fail: 1 unmapped Checkov finding(s) suppressed by inline Checkov comments and not in "
        "the baseline (--fail-on-suppressed)" in capsys.readouterr().err
    )


@pytest.mark.parametrize(
    "baseline_list,current_skip",
    [
        ("findings", ("CKV_AWS_13", "aws_iam_account_password_policy.p", "/iam.tf")),
        ("unmapped", ("CKV_AWS_18", "aws_s3_bucket.logs", "/storage.tf")),
    ],
    ids=["mapping-removed", "mapping-added"],
)
def test_baseline_suppression_survives_mapping_change(
    monkeypatch, tmp_path, capsys, baseline_list, current_skip
):
    check_id, resource, path = current_skip
    checkov = {
        "check_type": "terraform",
        "results": {
            "passed_checks": [],
            "failed_checks": [],
            "skipped_checks": [
                {
                    "check_id": check_id,
                    "check_name": check_id,
                    "check_result": {"result": "SKIPPED", "suppress_comment": "known"},
                    "file_path": path,
                    "file_line_range": [1, 6],
                    "resource": resource,
                }
            ],
            "parsing_errors": [],
        },
        "summary": {
            "passed": 0,
            "failed": 0,
            "skipped": 1,
            "parsing_errors": 0,
            "resource_count": 1,
        },
    }
    _write(tmp_path, "cur.json", checkov)
    base = {"schema_version": "2", "findings": [], "unmapped": []}
    base[baseline_list] = [_entry(check_id, resource, path, suppressed=True)]
    _write(tmp_path, "base.json", base)
    code = run_cli(
        monkeypatch,
        tmp_path,
        "--checkov-json",
        "cur.json",
        "--baseline",
        "base.json",
        "--fail-on-suppressed",
        "--fail-on-unmapped",
        "--output",
        "json",
        "--output-file",
        "out.json",
    )
    assert code == 0, capsys.readouterr().err
