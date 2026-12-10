#!/usr/bin/env python3
"""Comment ratchet: prose comments are frozen at a committed baseline and may only shrink.

The project wants code to explain itself, so prose comments are banned except an
allowlist of directives (linter pragmas, shebangs, ADR pointers, ...). Comments that
already exist are counted per file in ``tools/comment-baseline.json``; the check fails
when a file gains a prose comment line and passes (with a note) when one loses some.

    python3 tools/check_comments.py                 check against the baseline
    python3 tools/check_comments.py --update        lower the baseline after removing comments
    python3 tools/check_comments.py --update --allow-increase
                                                    reviewable exception: accept an increase
    python3 tools/check_comments.py --init [--force]
                                                    create the baseline from the current scan
    python3 tools/check_comments.py --list [PATH ...]
                                                    print every prose comment as path:line: text

Scanned files: ``*.py`` (tokenizer based, so strings and docstrings never count) and
shell, YAML, Dockerfile, CODEOWNERS and .gitignore files (line based). Each comment line
counts once. Comments inside YAML block scalars count, because they are shell comments
in workflow ``run:`` blocks, except under the keys in DATA_BLOCK_KEYS.

Exit codes: 0 = pass (or --list/--update/--init succeeded), 1 = the ratchet was violated or
a baseline write was refused, 2 = a file could not be scanned or the baseline is unusable.
"""

import argparse
import io
import json
import os
import re
import sys
import tokenize
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BASELINE = REPO_ROOT / "tools" / "comment-baseline.json"

BASELINE_VERSION = 1
BASELINE_DESCRIPTION = "Per-file prose comment line counts; may only shrink; see CONTRIBUTING.md."

SCAN_ROOT_DIRS = ("tf_eu_guard", "tests", "tools", ".github", ".githooks")
SCAN_ROOT_FILES = ("Dockerfile", "action.yml", "install_and_test.sh")

EXCLUDED_PREFIXES = ("tests/fixtures/", "tests/emulator/fixtures/", "examples/")
EXCLUDED_DIR_NAMES = frozenset(
    {"__pycache__", ".venv", ".mypy_cache", ".ruff_cache", ".pytest_cache", "node_modules"}
)

HASH_SUFFIXES = frozenset({".sh", ".yml", ".yaml"})
YAML_SUFFIXES = frozenset({".yml", ".yaml"})
HASH_FILE_NAMES = frozenset({"Dockerfile", "CODEOWNERS", ".gitignore"})
SHELL_SHEBANG = re.compile(r"^#!.*\b(?:ba|z|da|k)?sh\b")

DATA_BLOCK_KEYS = frozenset({"remediation"})

ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("shebang", re.compile(r"^#!")),
    ("encoding", re.compile(r"^#.*?coding[:=]\s*[-\w.]+")),
    ("noqa", re.compile(r"^#\s*(?:ruff:\s*)?noqa\b")),
    ("type-ignore", re.compile(r"^#\s*type:\s*ignore\b")),
    ("pragma", re.compile(r"^#\s*pragma\b")),
    ("fmt", re.compile(r"^#\s*fmt:\s*(?:off|on|skip)\b")),
    ("tool-config", re.compile(r"^#\s*(?:isort|pylint|mypy|pyright|ruff)\s*:")),
    ("checkov", re.compile(r"^#\s*checkov:skip=")),
    ("nosec", re.compile(r"^#\s*nosec\b")),
    ("trivy", re.compile(r"^#\s*trivy:")),
    (
        "shellcheck",
        re.compile(r"^#\s*shellcheck\s+(?:disable|enable|source|shell|external-sources)="),
    ),
    ("zizmor", re.compile(r"^#\s*zizmor:\s*ignore\b")),
    ("hadolint", re.compile(r"^#\s*hadolint\s+(?:ignore|global|shell)\s*=")),
    ("dockerfile-directive", re.compile(r"^#\s*(?:syntax|escape|check)\s*=")),
    ("spdx", re.compile(r"^#\s*SPDX-License-Identifier:")),
    ("copyright", re.compile(r"^#\s*Copyright\s+(?:\(c\)|©|\d{4})", re.IGNORECASE)),
    ("adr-pointer", re.compile(r"^#\s*ADR-\d{4}(?:\s*,\s*ADR-\d{4})*\s*$")),
)

POSITION_LIMITS = {"shebang": 1, "encoding": 2}

USES_PINNED_LINE = re.compile(r"^(?:-\s+)?uses:\s*\S+@[0-9a-f]{40}$")
VERSION_TAG_COMMENT = re.compile(r"^#\s*v\d+(?:\.\d+){0,2}\s*$")
PERMISSION_WRITE_LINE = re.compile(r"^[\w-]+:\s*write$")

BLOCK_SCALAR_HEADER = re.compile(
    r"^(?P<indent>\s*)(?:-\s+)*"
    r"(?:(?P<key>[^\s#:'\"][^:]*?|\"[^\"]*\"|'[^']*')\s*:\s+)?"
    r"[|>][+-]?[1-9]?[+-]?\s*(?:#.*)?$"
)


class CheckError(Exception):
    """A file could not be scanned or the baseline could not be used."""


@dataclass(frozen=True)
class Comment:
    """One prose comment line: 1-based line number and the comment text from the hash."""

    line: int
    text: str


@dataclass(frozen=True)
class RawComment:
    """A comment plus the context the directive rules need."""

    line: int
    text: str
    code_before: str
    next_line: str


@dataclass(frozen=True)
class Comparison:
    """Outcome of comparing current counts with the baseline."""

    regressions: tuple[tuple[str, int, int], ...]
    improvements: tuple[tuple[str, int, int], ...]
    stale: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.regressions


def is_directive(
    text: str,
    line: int,
    code_before: str = "",
    next_line: str = "",
    is_yaml: bool = False,
) -> bool:
    """Return True when the comment is a directive from the allowlist, not prose."""
    for name, pattern in ALLOWLIST:
        if not pattern.search(text):
            continue
        limit = POSITION_LIMITS.get(name)
        if limit is None or (line <= limit and not code_before):
            return True
    return is_yaml and _is_workflow_convention(text, code_before, next_line)


def _is_workflow_convention(text: str, code_before: str, next_line: str) -> bool:
    """GitHub workflow conventions (a comment block above permissions: counts) that tests/test_ci_workflows.py and Dependabot rely on."""
    if USES_PINNED_LINE.match(code_before) and VERSION_TAG_COMMENT.match(text):
        return True
    if not code_before and next_line.strip() == "permissions:":
        return True
    return bool(PERMISSION_WRITE_LINE.match(code_before))


def _python_comments(path: Path, text: str) -> list[RawComment]:
    found: list[RawComment] = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                row, column = token.start
                found.append(
                    RawComment(row, token.string.rstrip(), token.line[:column].strip(), "")
                )
    except (tokenize.TokenError, SyntaxError) as exc:
        raise CheckError(f"{path}: cannot tokenize: {exc}") from exc
    return found


def _comment_start(line: str) -> int:
    """Index of the first hash that starts a shell/YAML comment, or -1."""
    quote = ""
    index = 0
    while index < len(line):
        char = line[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 1
            elif char == quote:
                quote = ""
        elif char == "\\":
            index += 1
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return index
        index += 1
    return -1


def _hash_comments(text: str, is_yaml: bool) -> list[RawComment]:
    lines = text.splitlines()
    found: list[RawComment] = []
    block_indent = -1
    block_is_data = False
    in_block = False
    for index, line in enumerate(lines):
        indent = len(line) - len(line.lstrip())
        if in_block:
            if not line.strip() or indent > block_indent:
                if not block_is_data:
                    _collect(found, lines, index)
                continue
            in_block = False
        _collect(found, lines, index)
        header = BLOCK_SCALAR_HEADER.match(line) if is_yaml else None
        if header:
            key = header.group("key")
            in_block = True
            block_indent = header.start("key") if key else len(header.group("indent"))
            block_is_data = key is not None and key.strip("\"'") in DATA_BLOCK_KEYS
    return found


def _collect(found: list[RawComment], lines: list[str], index: int) -> None:
    line = lines[index]
    start = _comment_start(line)
    if start < 0:
        return
    following = index + 1
    while following < len(lines) and lines[following].lstrip().startswith("#"):
        following += 1
    next_line = lines[following] if following < len(lines) else ""
    found.append(RawComment(index + 1, line[start:].rstrip(), line[:start].strip(), next_line))


def find_comments(path: Path, text: str) -> list[Comment]:
    """Return the prose comments of one file (directives removed), in line order."""
    is_yaml = path.suffix in YAML_SUFFIXES
    if path.suffix == ".py":  # noqa: SIM108
        raw = _python_comments(path, text)
    else:
        raw = _hash_comments(text, is_yaml)
    return [
        Comment(item.line, item.text)
        for item in raw
        if not is_directive(item.text, item.line, item.code_before, item.next_line, is_yaml)
    ]


def _is_excluded(rel: str) -> bool:
    if EXCLUDED_DIR_NAMES.intersection(rel.split("/")):
        return True
    return any(rel == prefix.rstrip("/") or rel.startswith(prefix) for prefix in EXCLUDED_PREFIXES)


def _is_scannable(path: Path) -> bool:
    if path.suffix == ".py" or path.suffix in HASH_SUFFIXES or path.name in HASH_FILE_NAMES:
        return True
    if path.suffix:
        return False
    try:
        with path.open("rb") as handle:
            first = handle.readline(256).decode("utf-8", errors="replace")
    except OSError:
        return False
    return bool(SHELL_SHEBANG.match(first))


def _walk(directory: Path) -> list[Path]:
    files: list[Path] = []
    for current, dirs, names in os.walk(directory):
        dirs[:] = sorted(name for name in dirs if name not in EXCLUDED_DIR_NAMES)
        files.extend(Path(current) / name for name in sorted(names))
    return files


def discover(root: Path, paths: Sequence[Path] = ()) -> list[str]:
    """Return sorted POSIX paths (relative to root) of every file to scan."""
    root = root.resolve()
    starts: list[Path] = []
    if paths:
        for given in paths:
            candidate = given if given.is_absolute() else root / given
            if not candidate.exists() and given.exists():
                candidate = given.resolve()
            starts.append(candidate)
    else:
        starts = [root / name for name in (*SCAN_ROOT_DIRS, *SCAN_ROOT_FILES)]

    found: set[str] = set()
    for start in starts:
        if start.is_file():
            candidates = [start]
        elif start.is_dir():
            candidates = _walk(start)
        else:
            continue
        for candidate in candidates:
            try:
                rel = candidate.resolve().relative_to(root).as_posix()
            except ValueError as exc:
                raise CheckError(f"{candidate}: not inside the root {root}") from exc
            if not _is_excluded(rel) and _is_scannable(candidate):
                found.add(rel)
    return sorted(found)


def scan(root: Path, paths: Sequence[Path] = ()) -> dict[str, list[Comment]]:
    """Map every scanned file (relative POSIX path) to its prose comments."""
    root = root.resolve()
    result: dict[str, list[Comment]] = {}
    for rel in discover(root, paths):
        file_path = root / rel
        try:
            text = file_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CheckError(f"{rel}: cannot read: {exc}") from exc
        result[rel] = find_comments(file_path, text)
    return result


def compare(
    baseline: dict[str, int], found: dict[str, list[Comment]], partial: bool = False
) -> Comparison:
    """Compare current prose comment counts with the baseline.

    ``partial`` means only some files were scanned, so absent baseline entries are
    not reported as stale.
    """
    regressions: list[tuple[str, int, int]] = []
    improvements: list[tuple[str, int, int]] = []
    for path in sorted(found):
        now = len(found[path])
        allowed = baseline.get(path, 0)
        if now > allowed:
            regressions.append((path, allowed, now))
        elif now < allowed:
            improvements.append((path, allowed, now))
    stale = () if partial else tuple(sorted(set(baseline) - set(found)))
    return Comparison(tuple(regressions), tuple(improvements), stale)


def load_baseline(path: Path) -> dict[str, int]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CheckError(f"{path}: cannot read baseline: {exc} (create it with --init)") from exc
    except json.JSONDecodeError as exc:
        raise CheckError(f"{path}: baseline is not valid JSON: {exc}") from exc
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not all(
        isinstance(key, str) and isinstance(value, int) and value > 0
        for key, value in files.items()
    ):
        raise CheckError(f"{path}: baseline needs a 'files' object of path -> positive count")
    return dict(files)


def write_baseline(path: Path, counts: dict[str, int]) -> None:
    payload = {
        "version": BASELINE_VERSION,
        "description": BASELINE_DESCRIPTION,
        "files": {key: counts[key] for key in sorted(counts)},
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _counts(found: dict[str, list[Comment]]) -> dict[str, int]:
    return {path: len(comments) for path, comments in found.items() if comments}


def _format_comment(path: str, comment: Comment) -> str:
    return f"{path}:{comment.line}: {comment.text}"


def _run_check(baseline_path: Path, found: dict[str, list[Comment]], partial: bool) -> int:
    baseline = load_baseline(baseline_path)
    result = compare(baseline, found, partial)
    if not result.ok:
        print("check_comments: FAIL - prose comments above the baseline", file=sys.stderr)
        for path, allowed, now in result.regressions:
            print(f"  {path}: baseline {allowed}, now {now}", file=sys.stderr)
            for comment in found[path]:
                print(f"    {_format_comment(path, comment)}", file=sys.stderr)
        print(
            "Remove the comments and make the code say it (names, small functions, tests). "
            "Directives such as noqa or type: ignore are allowed; see ALLOWLIST.",
            file=sys.stderr,
        )
        return 1
    if result.improvements or result.stale:
        print("check_comments: note - the baseline can shrink:")
        for path, allowed, now in result.improvements:
            print(f"  {path}: baseline {allowed}, now {now}")
        for path in result.stale:
            print(f"  {path}: in the baseline but the file no longer exists")
        print("Run 'python tools/check_comments.py --update' to lower the baseline.")
    total = sum(len(comments) for comments in found.values())
    files = sum(1 for comments in found.values() if comments)
    print(
        f"check_comments: OK - {total} prose comment lines across {files} files "
        f"(baseline total {sum(baseline.values())})"
    )
    return 0


def _run_update(baseline_path: Path, found: dict[str, list[Comment]], allow_increase: bool) -> int:
    baseline = load_baseline(baseline_path) if baseline_path.exists() else {}
    current = _counts(found)
    increases = {
        path: (baseline.get(path, 0), now)
        for path, now in current.items()
        if now > baseline.get(path, 0)
    }
    if increases and not allow_increase:
        print("check_comments: refusing to raise the baseline", file=sys.stderr)
        for path, (allowed, now) in sorted(increases.items()):
            print(f"  {path}: baseline {allowed}, now {now}", file=sys.stderr)
        print(
            "The baseline may only shrink. Remove the new comments, or pass --allow-increase "
            "so the increase shows up in the baseline diff for review.",
            file=sys.stderr,
        )
        return 1
    updated = {
        path: now if allow_increase else min(now, baseline[path])
        for path, now in current.items()
        if allow_increase or path in baseline
    }
    write_baseline(baseline_path, updated)
    print(
        f"check_comments: baseline written (total {sum(baseline.values())} -> "
        f"{sum(updated.values())} across {len(updated)} files)"
    )
    return 0


def _run_init(baseline_path: Path, found: dict[str, list[Comment]], force: bool) -> int:
    if baseline_path.exists() and not force:
        print(
            f"check_comments: {baseline_path} already exists; use --force to overwrite it "
            "(that can raise the baseline, so review the diff)",
            file=sys.stderr,
        )
        return 1
    counts = _counts(found)
    write_baseline(baseline_path, counts)
    print(
        f"check_comments: baseline created ({sum(counts.values())} prose comment lines "
        f"across {len(counts)} files)"
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Comment ratchet: prose comments may only shrink.")
    parser.add_argument("paths", nargs="*", type=Path, help="restrict the scan (check, --list)")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root")
    parser.add_argument("--baseline", type=Path, default=None, help="baseline JSON path")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--update", action="store_true", help="lower the baseline")
    mode.add_argument("--init", action="store_true", help="create the baseline")
    mode.add_argument("--list", action="store_true", help="print every prose comment")
    parser.add_argument("--allow-increase", action="store_true", help="with --update")
    parser.add_argument("--force", action="store_true", help="with --init")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.allow_increase and not args.update:
        parser.error("--allow-increase only applies to --update")
    if args.force and not args.init:
        parser.error("--force only applies to --init")
    if args.paths and (args.update or args.init):
        parser.error("PATH arguments only apply to the check and --list")

    root = args.root.resolve()
    baseline_path = args.baseline or root / "tools" / "comment-baseline.json"
    try:
        found = scan(root, args.paths)
        if args.list:
            for path, comments in found.items():
                for comment in comments:
                    print(_format_comment(path, comment))
            return 0
        if args.init:
            return _run_init(baseline_path, found, args.force)
        if args.update:
            return _run_update(baseline_path, found, args.allow_increase)
        return _run_check(baseline_path, found, partial=bool(args.paths))
    except CheckError as exc:
        print(f"check_comments: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
