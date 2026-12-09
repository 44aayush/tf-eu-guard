"""Tests for tools/check_comments.py — the comment ratchet.

Hermetic: every scan runs against a temporary repository tree passed with --root, so
the real repository and its baseline are never read.
"""

import json
import sys
from pathlib import Path

import pytest

TOOLS_DIR = Path(__file__).resolve().parents[1] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import check_comments  # noqa: E402

SHA = "a" * 40


def _write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _prose(name: str, text: str) -> list[str]:
    return [c.text for c in check_comments.find_comments(Path(name), text)]


def _baseline(root: Path, files: dict[str, int]) -> Path:
    path = root / "tools" / "comment-baseline.json"
    check_comments.write_baseline(path, files)
    return path


def _run(root: Path, *args: str) -> int:
    return check_comments.main(["--root", str(root), *args])


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _write(tmp_path, "tools/a.py", "x = 1  # one\n# two\ny = 2\n")
    _write(tmp_path, "tests/test_b.py", "z = 3\n")
    return tmp_path


class TestPythonScanner:
    def test_prose_comment_is_counted_with_its_line(self):
        found = check_comments.find_comments(Path("m.py"), "a = 1\n# explain\nb = 2  # more\n")
        assert found == [
            check_comments.Comment(2, "# explain"),
            check_comments.Comment(3, "# more"),
        ]

    def test_hash_in_strings_and_docstrings_is_not_a_comment(self):
        text = '"""Doc # not a comment."""\nx = "# nope"\ny = """\n# still no\n"""\n'
        assert _prose("m.py", text) == []

    def test_each_line_of_a_block_counts_once(self):
        assert len(_prose("m.py", "# a\n# b\n# c\n# d\n# e\nx = 1\n")) == 5

    def test_untokenizable_file_is_an_error(self, tmp_path, capsys):
        _write(tmp_path, "tools/bad.py", "x = (1,\n")
        assert _run(tmp_path, "--init") == 2
        assert "bad.py" in capsys.readouterr().err


class TestDirectives:
    @pytest.mark.parametrize(
        "text",
        [
            "import os  # noqa: F401\n",
            "import os  # noqa\n",
            "x = f()  # type: ignore[attr-defined]\n",
            "if x:  # pragma: no cover\n    pass\n",
            "# fmt: off\n",
            "x = 1  # fmt: skip\n",
            "# isort: skip_file\n",
            "# pylint: disable=unused-import\n",
            "# mypy: ignore-errors\n",
            "# pyright: basic\n",
            "# checkov:skip=CKV_AWS_1: reason\n",
            "x = run()  # nosec B602\n",
            "# trivy:ignore:AVD-1\n",
            "# shellcheck disable=SC2086\n",
            "# zizmor: ignore[template-injection]\n",
            "# hadolint ignore=DL3008\n",
            "# SPDX-License-Identifier: Apache-2.0\n",
            "# Copyright (c) 2026 Someone\n",
            "# Copyright 2026 Someone\n",
            "x = 1  # ADR-0003\n",
            "x = 1  # ADR-0003, ADR-0007\n",
        ],
    )
    def test_directive_is_not_counted(self, text):
        assert _prose("m.py", text) == []

    def test_shebang_only_on_line_one(self):
        assert _prose("m.py", "#!/usr/bin/env python3\nx = 1\n") == []
        assert _prose("m.py", "x = 1\n#!/usr/bin/env python3\n") == ["#!/usr/bin/env python3"]

    def test_coding_line_only_in_first_two_lines(self):
        assert _prose("m.py", "# -*- coding: utf-8 -*-\nx = 1\n") == []
        assert _prose("m.py", "x = 1\ny = 2\n# coding: utf-8\n") == ["# coding: utf-8"]

    def test_adr_pointer_with_extra_prose_is_counted(self):
        assert _prose("m.py", "x = 1  # ADR-0003 because speed\n") == ["# ADR-0003 because speed"]

    def test_dockerfile_directive(self):
        assert _prose("Dockerfile", "# syntax=docker/dockerfile:1\nFROM x\n# why\n") == ["# why"]

    def test_is_directive_needs_the_keyword_at_the_start(self):
        assert not check_comments.is_directive("# mentions noqa in prose", 5)
        assert check_comments.is_directive("# noqa: E501", 5)


class TestHashScanner:
    def test_shell_length_expansion_and_url_anchor_are_not_comments(self):
        text = 'n=DOLLAR{#arr[@]}\ncount=$#\ncurl https://x.test/page#anchor\necho "a # b"\n'
        assert _prose("run.sh", text.replace("DOLLAR", "$")) == []

    def test_shell_comment_variants(self):
        text = "# top\nls  # trailing\necho 'x' # after quote\n"
        assert _prose("run.sh", text) == ["# top", "# trailing", "# after quote"]

    def test_extensionless_names(self):
        assert _prose("CODEOWNERS", "# owners\n* @team\n") == ["# owners"]
        assert _prose(".gitignore", "# build\ndist/\n") == ["# build"]


class TestYaml:
    def test_comment_inside_run_block_is_counted(self):
        text = "steps:\n  - run: |\n      echo hi\n      # shell prose\n      echo bye\n"
        assert _prose("ci.yml", text) == ["# shell prose"]

    def test_comment_inside_remediation_block_is_data(self):
        text = (
            "CKV_X:\n"
            "  remediation: |\n"
            "    # terraform snippet\n"
            "    resource {}\n"
            "  risk: high  # prose\n"
        )
        assert _prose("registry.yaml", text) == ["# prose"]

    def test_block_ends_when_indentation_returns(self):
        text = "a:\n  run: |\n    echo\n# after block\nb: 1\n"
        assert _prose("w.yml", text) == ["# after block"]

    def test_uses_sha_version_comment_is_allowed(self):
        text = f"- uses: actions/checkout@{SHA} # v4.1.7\n- uses: actions/cache@{SHA} # v4\n"
        assert _prose("ci.yml", text) == []

    def test_uses_sha_with_prose_comment_is_counted(self):
        text = f"- uses: actions/checkout@{SHA} # some prose\n"
        assert _prose("ci.yml", text) == ["# some prose"]

    def test_version_comment_on_a_non_pinned_line_is_counted(self):
        assert _prose("ci.yml", "name: x # v1.2\n") == ["# v1.2"]

    def test_permissions_comments_are_allowed(self):
        text = (
            "# Default token is read-only.\n"
            "permissions:\n"
            "  contents: write # needed to attach the SBOM\n"
            "  id-token: read # prose\n"
        )
        assert _prose("ci.yml", text) == ["# prose"]

    def test_comment_above_nested_permissions_is_allowed(self):
        text = "jobs:\n  a:\n    # read only\n    permissions:\n      contents: read\n"
        assert _prose("ci.yml", text) == []

    def test_whole_comment_block_above_permissions_is_allowed(self):
        text = (
            "jobs:\n  a:\n    # first line\n    # second line\n    # third line\n"
            "    permissions:\n      contents: read\n"
        )
        assert _prose("ci.yml", text) == []

    def test_comment_block_separated_by_code_from_permissions_is_counted(self):
        text = "# detached\nname: x\n# also detached\n\npermissions:\n"
        assert _prose("ci.yml", text) == ["# detached", "# also detached"]

    def test_workflow_conventions_do_not_apply_outside_yaml(self):
        assert _prose("run.sh", "# v1.2\npermissions:\n") == ["# v1.2"]


class TestDiscovery:
    def test_excluded_directories_and_unknown_types_are_ignored(self, tmp_path):
        for rel in (
            "tests/fixtures/f.py",
            "tests/emulator/fixtures/f.py",
            "examples/e.py",
            "tools/__pycache__/c.py",
            "tools/.venv/v.py",
            "tools/node_modules/n.py",
            "tools/README.md",
            "tools/data.json",
        ):
            _write(tmp_path, rel, "# prose\n")
        _write(tmp_path, "tools/ok.py", "# prose\n")
        assert list(check_comments.scan(tmp_path)) == ["tools/ok.py"]

    def test_roots_and_top_level_files(self, tmp_path):
        _write(tmp_path, "Dockerfile", "FROM x\n")
        _write(tmp_path, "action.yml", "name: a\n")
        _write(tmp_path, "install_and_test.sh", "#!/bin/sh\n")
        _write(tmp_path, ".github/workflows/ci.yml", "on: push\n")
        _write(tmp_path, ".githooks/pre-commit", "#!/usr/bin/env bash\n# hook\n")
        _write(tmp_path, ".githooks/notes", "plain text\n")
        _write(tmp_path, "docs/outside.py", "# not scanned\n")
        found = check_comments.scan(tmp_path)
        assert sorted(found) == [
            ".githooks/pre-commit",
            ".github/workflows/ci.yml",
            "Dockerfile",
            "action.yml",
            "install_and_test.sh",
        ]
        assert [c.text for c in found[".githooks/pre-commit"]] == ["# hook"]

    def test_explicit_paths_restrict_the_scan(self, repo):
        found = check_comments.scan(repo, [Path("tools/a.py")])
        assert list(found) == ["tools/a.py"]


class TestCheck:
    def test_passes_at_baseline(self, repo, capsys):
        _baseline(repo, {"tools/a.py": 2})
        assert _run(repo) == 0
        assert (
            "check_comments: OK - 2 prose comment lines across 1 files (baseline total 2)"
            in capsys.readouterr().out
        )

    def test_fails_on_increase_and_lists_the_comments(self, repo, capsys):
        _baseline(repo, {"tools/a.py": 1})
        assert _run(repo) == 1
        err = capsys.readouterr().err
        assert "tools/a.py: baseline 1, now 2" in err
        assert "tools/a.py:1: # one" in err
        assert "tools/a.py:2: # two" in err

    def test_fails_on_a_new_file_with_prose(self, repo, capsys):
        _baseline(repo, {"tools/a.py": 2})
        _write(repo, "tools/new.py", "# fresh\n")
        assert _run(repo) == 1
        assert "tools/new.py: baseline 0, now 1" in capsys.readouterr().err

    def test_new_file_without_prose_passes(self, repo):
        _baseline(repo, {"tools/a.py": 2})
        _write(repo, "tools/new.py", "x = 1  # noqa\n")
        assert _run(repo) == 0

    def test_passes_with_a_note_when_below_baseline(self, repo, capsys):
        _baseline(repo, {"tools/a.py": 5, "tools/gone.py": 2})
        assert _run(repo) == 0
        out = capsys.readouterr().out
        assert "tools/a.py: baseline 5, now 2" in out
        assert "tools/gone.py" in out
        assert "check_comments.py --update" in out

    def test_missing_baseline_is_an_error(self, repo, capsys):
        assert _run(repo) == 2
        assert "--init" in capsys.readouterr().err

    def test_invalid_baseline_is_an_error(self, repo):
        _write(repo, "tools/comment-baseline.json", "{not json")
        assert _run(repo) == 2

    def test_explicit_baseline_path(self, repo, tmp_path_factory):
        other = tmp_path_factory.mktemp("elsewhere") / "base.json"
        check_comments.write_baseline(other, {"tools/a.py": 2})
        assert _run(repo, "--baseline", str(other)) == 0

    def test_path_restricted_check_ignores_stale_entries(self, repo, capsys):
        _baseline(repo, {"tools/a.py": 2, "tests/test_b.py": 4})
        assert _run(repo, "tools/a.py") == 0
        assert "no longer exists" not in capsys.readouterr().out


class TestUpdate:
    def test_lowers_counts_and_drops_zeros_and_missing_files(self, repo):
        _write(repo, "tools/c.py", "x = 1\n")
        baseline = _baseline(repo, {"tools/a.py": 7, "tools/c.py": 3, "tools/gone.py": 1})
        assert _run(repo, "--update") == 0
        data = json.loads(baseline.read_text(encoding="utf-8"))
        assert data["files"] == {"tools/a.py": 2}

    def test_refuses_an_increase_without_the_flag(self, repo, capsys):
        baseline = _baseline(repo, {"tools/a.py": 1})
        before = baseline.read_text(encoding="utf-8")
        assert _run(repo, "--update") == 1
        assert "tools/a.py: baseline 1, now 2" in capsys.readouterr().err
        assert baseline.read_text(encoding="utf-8") == before

    def test_refuses_a_new_file_without_the_flag(self, repo):
        baseline = _baseline(repo, {"tools/a.py": 2})
        _write(repo, "tools/new.py", "# fresh\n")
        assert _run(repo, "--update") == 1
        assert json.loads(baseline.read_text(encoding="utf-8"))["files"] == {"tools/a.py": 2}

    def test_allow_increase_accepts_it(self, repo):
        baseline = _baseline(repo, {"tools/a.py": 1})
        _write(repo, "tools/new.py", "# fresh\n")
        assert _run(repo, "--update", "--allow-increase") == 0
        data = json.loads(baseline.read_text(encoding="utf-8"))
        assert data["files"] == {"tools/a.py": 2, "tools/new.py": 1}

    def test_allow_increase_requires_update(self, repo):
        with pytest.raises(SystemExit) as raised:
            _run(repo, "--allow-increase")
        assert raised.value.code == 2


class TestInit:
    def test_creates_a_deterministic_baseline(self, repo):
        assert _run(repo, "--init") == 0
        text = (repo / "tools" / "comment-baseline.json").read_text(encoding="utf-8")
        assert text.endswith("}\n")
        data = json.loads(text)
        assert data["version"] == 1
        assert "may only shrink" in data["description"]
        assert data["files"] == {"tools/a.py": 2}
        assert text == json.dumps(data, indent=2, sort_keys=True) + "\n"

    def test_refuses_to_overwrite_without_force(self, repo, capsys):
        baseline = _baseline(repo, {"tools/a.py": 9})
        before = baseline.read_text(encoding="utf-8")
        assert _run(repo, "--init") == 1
        assert "--force" in capsys.readouterr().err
        assert baseline.read_text(encoding="utf-8") == before

    def test_force_overwrites(self, repo):
        baseline = _baseline(repo, {"tools/a.py": 9})
        assert _run(repo, "--init", "--force") == 0
        assert json.loads(baseline.read_text(encoding="utf-8"))["files"] == {"tools/a.py": 2}

    def test_force_requires_init(self, repo):
        with pytest.raises(SystemExit) as raised:
            _run(repo, "--force")
        assert raised.value.code == 2


class TestRealRepository:
    def test_repository_is_at_or_below_its_baseline(self):
        root = TOOLS_DIR.parent
        if not (root / "tools" / "comment-baseline.json").exists():
            pytest.skip("tools/comment-baseline.json has not been generated yet")
        assert _run(root) == 0


class TestList:
    def test_prints_only_path_line_text(self, repo, capsys):
        assert _run(repo, "--list") == 0
        assert capsys.readouterr().out.splitlines() == [
            "tools/a.py:1: # one",
            "tools/a.py:2: # two",
        ]

    def test_list_with_paths_and_no_baseline_needed(self, repo, capsys):
        _write(repo, "tools/other.py", "# other\n")
        assert _run(repo, "--list", "tools/other.py") == 0
        assert capsys.readouterr().out == "tools/other.py:1: # other\n"
