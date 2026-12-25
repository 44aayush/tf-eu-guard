"""The tracked git hooks run the comment ratchet on what is committed and pushed."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.cli_helpers import clean_git_env

ROOT = Path(__file__).resolve().parents[1]
ZERO_SHA = "0" * 40
BAD = "# why\nx = 1\n"
CLEAN = "x = 1\n"

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell stubs")


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        env=clean_git_env(),
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _write(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "t")
    _git(repo, "config", "user.email", "t@example.invalid")
    shutil.copytree(ROOT / ".githooks", repo / ".githooks")
    (repo / "tools").mkdir()
    shutil.copy(ROOT / "tools" / "check_comments.py", repo / "tools")
    _write(repo / "tools" / "comment-baseline.json", '{"version": 1, "files": {}}\n')
    return repo


def _commit(repo: Path, source: str) -> str:
    _write(repo / "tools" / "x.py", source)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "c")
    return _git(repo, "rev-parse", "HEAD")


def _pre_push(repo: Path, sha: str, env: dict[str, str] | None = None):
    return subprocess.run(
        [str(repo / ".githooks" / "pre-push"), "origin", "url"],
        cwd=repo,
        env=env or clean_git_env(),
        input=f"refs/heads/b {sha} refs/heads/b {ZERO_SHA}\n",
        capture_output=True,
        text=True,
    )


def _pre_commit(repo: Path, tmp_path: Path):
    venv = tmp_path / "venv"
    _write(
        venv / "bin" / "python",
        f'#!/bin/sh\n[ "$1" = "-m" ] && exit 0\nexec "{sys.executable}" "$@"\n',
        0o755,
    )
    env = clean_git_env()
    env["UV_PROJECT_ENVIRONMENT"] = str(venv)
    return subprocess.run(
        [str(repo / ".githooks" / "pre-commit")],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )


def test_pre_push_rejects_committed_comment(repo: Path):
    result = _pre_push(repo, _commit(repo, BAD))
    assert result.returncode == 1
    assert "tools/x.py" in result.stderr
    assert "/delete-comment" in result.stderr


def test_pre_push_passes_clean_commit(repo: Path):
    result = _pre_push(repo, _commit(repo, CLEAN))
    assert result.returncode == 0, result.stderr


def test_pre_push_ignores_uncommitted_fix(repo: Path):
    sha = _commit(repo, BAD)
    _write(repo / "tools" / "x.py", CLEAN)
    assert _pre_push(repo, sha).returncode == 1


def test_pre_push_checks_annotated_tag(repo: Path):
    _commit(repo, BAD)
    _git(repo, "tag", "-a", "v1", "-m", "v1")
    tag = _git(repo, "rev-parse", "v1")
    assert _git(repo, "cat-file", "-t", tag) == "tag"
    assert _pre_push(repo, tag).returncode == 1


def test_pre_push_allows_ref_deletion(repo: Path):
    _commit(repo, BAD)
    result = _pre_push(repo, ZERO_SHA)
    assert result.returncode == 0, result.stderr


def test_pre_push_allows_commit_without_baseline(repo: Path):
    (repo / "tools" / "comment-baseline.json").unlink()
    result = _pre_push(repo, _commit(repo, BAD))
    assert result.returncode == 0, result.stderr
    assert "skipped" in result.stdout + result.stderr


def test_pre_push_fails_when_checker_errors(repo: Path):
    _write(repo / "tools" / "comment-baseline.json", "not json\n")
    result = _pre_push(repo, _commit(repo, CLEAN))
    assert result.returncode != 0
    assert "baseline is not valid JSON" in result.stderr
    assert "/delete-comment" not in result.stderr


@pytest.mark.parametrize(
    ("source", "worktree_exit", "expected"), [(BAD, 0, 1), (CLEAN, 1, 0)], ids=["looser", "strict"]
)
def test_pre_push_uses_the_pushed_checker(
    repo: Path, source: str, worktree_exit: int, expected: int
):
    sha = _commit(repo, source)
    _write(repo / "tools" / "check_comments.py", f"raise SystemExit({worktree_exit})\n")
    result = _pre_push(repo, sha)
    assert result.returncode == expected, result.stderr


def test_pre_push_rejects_baseline_without_checker(repo: Path):
    checker = repo / "tools" / "check_comments.py"
    checker.unlink()
    sha = _commit(repo, CLEAN)
    shutil.copy(ROOT / "tools" / "check_comments.py", checker)
    result = _pre_push(repo, sha)
    assert result.returncode != 0
    assert "check_comments.py" in result.stderr


def test_pre_push_fails_on_unknown_object(repo: Path):
    _commit(repo, CLEAN)
    assert _pre_push(repo, "1" * 40).returncode != 0


@pytest.mark.parametrize(("tool", "failing"), [("git", "archive"), ("tar", "-x")])
def test_pre_push_fails_when_snapshot_fails(repo: Path, tmp_path: Path, tool: str, failing: str):
    sha = _commit(repo, CLEAN)
    real = shutil.which(tool)
    _write(
        tmp_path / "stubs" / tool,
        f'#!/bin/sh\n[ "$1" = "{failing}" ] && exit 1\nexec "{real}" "$@"\n',
        0o755,
    )
    env = clean_git_env()
    env["PATH"] = f"{tmp_path / 'stubs'}{os.pathsep}{env['PATH']}"
    assert _pre_push(repo, sha, env).returncode != 0


def test_pre_commit_rejects_staged_comment(repo: Path, tmp_path: Path):
    _write(repo / "tools" / "x.py", BAD)
    _git(repo, "add", "-A")
    _write(repo / "tools" / "x.py", CLEAN)
    result = _pre_commit(repo, tmp_path)
    assert result.returncode == 1
    assert "/delete-comment" in result.stderr


def test_pre_commit_ignores_untracked_file(repo: Path, tmp_path: Path):
    _git(repo, "add", "-A")
    _write(repo / "tools" / "x.py", BAD)
    result = _pre_commit(repo, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr


def test_pre_commit_uses_the_staged_checker(repo: Path, tmp_path: Path):
    _write(repo / "tools" / "x.py", BAD)
    _git(repo, "add", "-A")
    _write(repo / "tools" / "check_comments.py", "raise SystemExit(0)\n")
    result = _pre_commit(repo, tmp_path)
    assert result.returncode == 1
    assert "tools/x.py" in result.stderr


def test_pre_commit_rejects_index_without_checker(repo: Path, tmp_path: Path):
    _git(repo, "add", "-A")
    _git(repo, "rm", "-q", "--cached", "tools/check_comments.py")
    result = _pre_commit(repo, tmp_path)
    assert result.returncode == 1
    assert "check_comments.py" in result.stderr
    assert "/delete-comment" not in result.stderr


def test_pre_commit_omits_advice_when_checker_errors(repo: Path, tmp_path: Path):
    _write(repo / "tools" / "comment-baseline.json", "not json\n")
    _git(repo, "add", "-A")
    result = _pre_commit(repo, tmp_path)
    assert result.returncode == 1
    assert "baseline is not valid JSON" in result.stderr
    assert "/delete-comment" not in result.stderr
