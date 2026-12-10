"""Mapping registry loader — joins Checkov findings with EU compliance articles.

Loads every ``registry-*.yaml`` file in the mapping directory and merges them
into one registry (check_id -> ComplianceMapping), with schema validation.
"""

import dataclasses
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from tf_eu_guard.errors import InvalidInputError
from tf_eu_guard.mapping.enrichment import split_findings
from tf_eu_guard.mapping.requirements import ARTICLE_TITLES, canonical_article_title
from tf_eu_guard.mapping.schema import (
    ARTICLE_KEYS,
    CHECK_ID_RE,
    ENTRY_KEYS,
    REQUIRED_FIELDS,
    VALID_FRAMEWORKS,
    VALID_SEVERITIES,
)
from tf_eu_guard.models import (
    ArticleReference,
    ComplianceMapping,
    EnrichedFinding,
    Framework,
    Severity,
)


class RegistryValidationError(ValueError):
    """Raised when a registry file violates the mapping schema."""


# These namespaces are part of the runtime contract: a package with one of
# them missing cannot produce a complete compliance report, even if the YAML
# files that remain are individually valid.
EXPECTED_REGISTRY_NAMESPACES = ("aws", "azure", "gcp", "kubernetes")


_ARTICLE_RE = re.compile(r"^(Art\. \d+(\(\d+\))?(\([a-z]\))?|Policy [A-Za-z0-9_.-]+)$")


def _require_expected_registry_namespaces(paths: list[Path]) -> None:
    """Raise when a registry directory does not contain every required namespace."""
    found_namespaces = {path.stem.removeprefix("registry-") for path in paths}
    missing_namespaces = sorted(set(EXPECTED_REGISTRY_NAMESPACES) - found_namespaces)
    if missing_namespaces:
        raise RegistryValidationError(
            f"missing expected registry namespace(s): {', '.join(missing_namespaces)}"
        )


class _UniqueKeyLoader(yaml.SafeLoader):
    """A SafeLoader that refuses duplicate mapping keys.

    PyYAML's standard parsers silently keep the *last* definition when a
    key appears twice in one mapping — so a check_id defined twice in the
    same registry file would silently overwrite its predecessor before any
    validation code runs (the cross-file duplicate guard can't see it).
    This loader surfaces the collision as a :class:`RegistryValidationError`
    instead, with the offending key and line number. It also rejects
    non-string keys before checking the duplicate-key set, so unhashable YAML
    keys cannot leak a ``TypeError``.
    """

    def construct_mapping(self, node, deep=False):
        seen: set = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise RegistryValidationError(
                    f"non-string mapping key {key!r} (line {key_node.start_mark.line + 1})"
                )
            if key in seen:
                raise RegistryValidationError(
                    f"duplicate key '{key}' (line {key_node.start_mark.line + 1})"
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def _validate_entry(
    check_id: str,
    data: dict[str, Any],
    source: Path,
    strict_policy_titles: bool = True,
) -> None:
    """Validate one registry entry against the mapping schema.

    Registry files are shipped application data, so malformed YAML must fail at
    this boundary with a useful, stable error rather than leaking incidental
    ``TypeError``/``AttributeError`` exceptions from later indexing.
    """
    where = f"{source.name}:{check_id}"
    if not isinstance(data, dict):
        raise RegistryValidationError(f"{where}: entry must be a mapping")

    if not CHECK_ID_RE.fullmatch(check_id):
        raise RegistryValidationError(
            f"{where}: check ID '{check_id}' does not match {CHECK_ID_RE.pattern}"
        )

    unknown = sorted(set(data) - ENTRY_KEYS)
    if unknown:
        raise RegistryValidationError(f"{where}: unknown key(s) {unknown}")

    for field in REQUIRED_FIELDS:
        if field not in data or data[field] is None:
            raise RegistryValidationError(f"{where}: missing required field '{field}'")

    for field in ("check_name", "risk", "remediation"):
        if not isinstance(data[field], str):
            raise RegistryValidationError(f"{where}: '{field}' must be a string")
        if not data[field].strip():
            raise RegistryValidationError(f"{where}: missing required field '{field}'")

    if not isinstance(data["severity"], str):
        raise RegistryValidationError(f"{where}: 'severity' must be a string")
    if data["severity"] not in VALID_SEVERITIES:
        raise RegistryValidationError(
            f"{where}: severity '{data['severity']}' not in {sorted(VALID_SEVERITIES)}"
        )

    articles = data["articles"]
    if not isinstance(articles, list) or not articles:
        raise RegistryValidationError(f"{where}: 'articles' must be a non-empty list")

    for article in articles:
        if not isinstance(article, dict):
            raise RegistryValidationError(f"{where}: article must be a mapping")
        unknown = sorted(set(article) - ARTICLE_KEYS)
        if unknown:
            raise RegistryValidationError(f"{where}: unknown article key(s) {unknown}")
        for field in ("framework", "article", "title"):
            if field not in article or article[field] is None:
                raise RegistryValidationError(f"{where}: article missing required field '{field}'")
        if not isinstance(article["framework"], str):
            raise RegistryValidationError(f"{where}: article framework must be a string")
        if article["framework"] not in VALID_FRAMEWORKS:
            raise RegistryValidationError(
                f"{where}: framework '{article['framework']}' not in {sorted(VALID_FRAMEWORKS)}"
            )
        if not isinstance(article["article"], str) or not _ARTICLE_RE.fullmatch(article["article"]):
            raise RegistryValidationError(f"{where}: malformed article '{article['article']}'")
        if not isinstance(article["title"], str) or not article["title"].strip():
            raise RegistryValidationError(f"{where}: article title must be a string")
        framework = Framework(article["framework"])
        if (
            not strict_policy_titles
            and framework is Framework.POLICY
            and article["article"].startswith("Policy ")
        ):
            continue  # overlay policy articles are user-defined; any title is fine
        canonical = canonical_article_title(framework, article["article"])
        if canonical is None:
            elsewhere = sorted(
                fw.value for (fw, art) in ARTICLE_TITLES if art == article["article"]
            )
            hint = f" (it belongs to {', '.join(elsewhere)})" if elsewhere else ""
            raise RegistryValidationError(
                f"{where}: {article['framework']} article '{article['article']}' "
                f"is not a known article in ARTICLE_TITLES{hint}"
            )
        if article["title"] != canonical:
            raise RegistryValidationError(
                f"{where}: title for {article['framework']} {article['article']} "
                f"must be '{canonical}'"
            )


def load_registry_file(
    registry_path: Path, *, strict_policy_titles: bool = True
) -> dict[str, ComplianceMapping]:
    """Load and validate a single registry YAML file.

    Raises :class:`RegistryValidationError` on schema violations — and on
    duplicate keys *within* the file, which ``yaml.safe_load`` would
    silently collapse to the last definition.
    """
    with open(registry_path, encoding="utf-8") as f:
        try:
            raw_registry = yaml.load(f, Loader=_UniqueKeyLoader)  # noqa: S506
        except RegistryValidationError as exc:
            raise RegistryValidationError(f"{registry_path.name}: {exc}") from None
        except yaml.YAMLError as exc:
            raise RegistryValidationError(f"{registry_path.name}: invalid YAML: {exc}") from exc
    if not isinstance(raw_registry, dict):
        raise RegistryValidationError(f"{registry_path.name}: registry root must be a mapping")

    mappings = {}
    for check_id, data in raw_registry.items():
        if not isinstance(check_id, str) or not check_id.strip():
            raise RegistryValidationError(
                f"{registry_path.name}:{check_id}: check_id must be a non-empty string"
            )
        _validate_entry(check_id, data, registry_path, strict_policy_titles)
        articles = [
            ArticleReference(
                framework=Framework(article["framework"]),
                article=article["article"],
                title=article["title"],
            )
            for article in data["articles"]
        ]

        mappings[check_id] = ComplianceMapping(
            check_id=check_id,
            check_name=data.get("check_name", ""),
            articles=articles,
            risk_explanation=data["risk"],
            remediation=data["remediation"],
            severity=Severity(data["severity"]),
        )

    return mappings


def load_registry(registry_path: Path) -> dict[str, ComplianceMapping]:
    """
    Load a compliance mapping registry from YAML.

    Accepts either a single registry file (``registry-*.yaml``) or — when given
    the mapping directory — merges every ``registry-*.yaml`` file found there.
    """
    if not registry_path.exists():
        raise RegistryValidationError(f"registry path does not exist: {registry_path}")

    if registry_path.is_dir():
        paths = sorted(registry_path.glob("registry-*.yaml"))
        if not paths:
            raise RegistryValidationError(
                f"no registry-*.yaml files found in {registry_path}; expected "
                f"namespaces: {', '.join(EXPECTED_REGISTRY_NAMESPACES)}"
            )

        merged: dict[str, ComplianceMapping] = {}
        for path in paths:
            file_mappings = load_registry_file(path)
            if not file_mappings:
                raise RegistryValidationError(f"{path.name}: no entries found")
            for check_id, mapping in file_mappings.items():
                if check_id in merged:
                    raise RegistryValidationError(f"duplicate check_id '{check_id}' in {path.name}")
                merged[check_id] = mapping

        _require_expected_registry_namespaces(paths)
        return merged

    return load_registry_file(registry_path)


@dataclass
class LoadedRegistry:
    """A merged registry plus a record of which overlays shaped it."""

    mappings: dict[str, ComplianceMapping]
    overridden: list[str] = dataclasses.field(default_factory=list)
    # overlay file -> (entry count, number of entries replacing an existing check)
    file_stats: dict[Path, tuple[int, int]] = dataclasses.field(default_factory=dict)
    # every file read, bundled first then overlays, in load order (provenance digest)
    files: list[Path] = dataclasses.field(default_factory=list)

    @property
    def overlay_files(self) -> list[Path]:
        return list(self.file_stats)


def load_overlay_file(path: Path) -> dict[str, ComplianceMapping]:
    """Load one overlay file: same schema, user-defined POLICY titles, may not be empty."""
    mappings = load_registry_file(path, strict_policy_titles=False)
    if not mappings:
        raise RegistryValidationError(f"{path.name}: no entries found")
    return mappings


def overlay_files_in(directory: Path) -> list[Path]:
    """Return the ``*.yaml`` files of an overlay directory, sorted by name."""
    if not directory.is_dir():
        raise FileNotFoundError(f"registry overlay directory does not exist: {directory}")
    paths = sorted(directory.glob("*.yaml"))
    if not paths:
        raise InvalidInputError(f"no *.yaml files found in overlay directory {directory}")
    return paths


def load_registry_with_overlays(base: Path, overlays: Sequence[Path]) -> LoadedRegistry:
    """Load the base registry, then apply overlay directories in order (later wins)."""
    mappings = load_registry(base)
    loaded = LoadedRegistry(mappings)
    loaded.files = sorted(base.glob("registry-*.yaml")) if base.is_dir() else [base]
    overridden: set[str] = set()
    for directory in overlays:
        for path in overlay_files_in(directory):
            file_mappings = load_overlay_file(path)
            replaced = file_mappings.keys() & mappings.keys()
            overridden |= replaced
            mappings.update(file_mappings)
            loaded.files.append(path)
            loaded.file_stats[path] = (len(file_mappings), len(replaced))
    loaded.overridden = sorted(overridden)
    return loaded


def validate_all(mapping_dir: Path | None = None) -> dict[str, int]:
    """Validate every registry file against the schema.

    Returns a dict of {filename: entry_count}. Raises RegistryValidationError
    on the first schema violation. Used by CI and tests.
    """
    mapping_dir = mapping_dir or Path(__file__).parent
    counts = {}
    paths = sorted(mapping_dir.glob("registry-*.yaml"))
    for path in paths:
        mappings = load_registry_file(path)
        if not mappings:
            raise RegistryValidationError(f"{path.name}: no entries found")
        counts[path.name] = len(mappings)
    if not counts:
        raise RegistryValidationError(f"no registry-*.yaml files found in {mapping_dir}")
    _require_expected_registry_namespaces(paths)
    return counts


def enrich_findings(
    checkov_findings: list[dict[str, Any]],
    registry: dict[str, ComplianceMapping],
) -> list[EnrichedFinding]:
    """
    Enrich Checkov findings with EU compliance context from registry.

    Only findings with a registry mapping are returned. Findings whose check
    ID has no mapping are dropped here — use :func:`split_findings` when the
    unmapped findings also need to be surfaced (the CLI does).

    Args:
        checkov_findings: List of failed checks from Checkov
        registry: Loaded compliance mapping registry

    Returns:
        List of enriched findings with EU article mappings
    """
    return split_findings(checkov_findings, registry)[0]
