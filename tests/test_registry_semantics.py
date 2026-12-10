"""Regression probes for the Azure/GCP checks reconciled with Checkov 3.3.29."""

from pathlib import Path

import checkov.terraform.checks.resource  # noqa: F401
import pytest
import yaml
from checkov.common.models.enums import CheckResult
from checkov.terraform.checks.resource.registry import resource_registry

from tf_eu_guard.mapping.requirements import ARTICLE_TITLES, NIS2_TITLES
from tf_eu_guard.models import Severity

FIXTURE = Path(__file__).parent / "fixtures" / "registry-semantics.yaml"
TARGET_IDS = tuple(yaml.safe_load(FIXTURE.read_text(encoding="utf-8")))
REGISTRY_DIR = FIXTURE.parents[2] / "tf_eu_guard" / "mapping"


def _checkov_checks_by_id():
    """Load the installed Terraform Checkov registry, including Azure/GCP checks."""
    checks = {}
    for group in resource_registry.checks.values():
        for check in group:
            if check.id in TARGET_IDS:
                checks.setdefault(check.id, []).append(check)
    return checks


@pytest.fixture(scope="module")
def semantic_cases():
    return yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def checkov_checks():
    return _checkov_checks_by_id()


@pytest.mark.parametrize("check_id", TARGET_IDS)
def test_registry_entry_matches_checkov_semantics(
    registry, semantic_cases, checkov_checks, check_id
):
    case = semantic_cases[check_id]
    mapping = registry[check_id]
    checks = checkov_checks[check_id]

    assert checks, f"{check_id} is not present in installed Checkov"
    assert mapping.check_name == case["check_name"]
    assert {check.name for check in checks} == {mapping.check_name}
    assert {resource for check in checks for resource in check.supported_resources} >= {
        case["supported_resource"]
    }
    assert mapping.severity is Severity[case["severity"]]
    assert {(article.framework.value, article.article) for article in mapping.articles} == {
        tuple(article) for article in case["articles"]
    }
    assert all(text in mapping.remediation for text in case["remediation_contains"])

    for check in checks:
        assert check.scan_resource_conf(case["fail_conf"]) is CheckResult.FAILED
        assert check.scan_resource_conf(case["pass_conf"]) is CheckResult.PASSED


def test_target_ids_are_exactly_the_fixture_scope():
    """Every Azure/GCP registry ID must have a semantic fixture."""
    registry_ids = set()
    for path in (REGISTRY_DIR / "registry-azure.yaml", REGISTRY_DIR / "registry-gcp.yaml"):
        registry_ids.update(yaml.safe_load(path.read_text(encoding="utf-8")))
    # Custom tf-eu-guard checks are not Checkov checks; test_residency_azure.py covers them.
    registry_ids = {check_id for check_id in registry_ids if not check_id.startswith("EUGUARD_")}
    assert set(TARGET_IDS) == registry_ids


F06_REMAPS = [
    ("CKV_AWS_237", "NIS2", "Art. 21(2)(e)"),
    ("CKV_AWS_237", "GDPR", "Art. 32(1)(b)"),
    ("CKV_AWS_217", "NIS2", "Art. 21(2)(e)"),
    ("CKV_AWS_217", "GDPR", "Art. 32(1)(b)"),
    ("CKV_AWS_157", "NIS2", "Art. 21(2)(c)"),
    ("CKV_AWS_157", "GDPR", "Art. 32(1)(b)"),
    ("CKV_AZURE_103", "NIS2", "Art. 21(2)(e)"),
    ("CKV_AZURE_103", "GDPR", "Art. 32(1)(b)"),
    ("CKV_GCP_13", "NIS2", "Art. 21(2)(i)"),
    ("CKV_GCP_13", "GDPR", "Art. 32(1)(b)"),
    ("CKV_AZURE_49", "NIS2", "Art. 21(2)(i)"),
    ("CKV_AZURE_49", "GDPR", "Art. 32(1)(b)"),
    ("CKV2_AWS_51", "NIS2", "Art. 21(2)(i)"),
    ("CKV2_AWS_51", "GDPR", "Art. 32(1)(b)"),
    ("CKV_K8S_10", "NIS2", "Art. 21(2)(e)"),
    ("CKV_K8S_10", "GDPR", "Art. 32(1)(b)"),
    ("CKV_K8S_12", "NIS2", "Art. 21(2)(e)"),
    ("CKV_K8S_12", "GDPR", "Art. 32(1)(b)"),
    ("CKV_K8S_8", "NIS2", "Art. 21(2)(c)"),
    ("CKV_K8S_8", "GDPR", "Art. 32(1)(b)"),
    ("CKV_K8S_9", "NIS2", "Art. 21(2)(c)"),
    ("CKV_K8S_9", "GDPR", "Art. 32(1)(b)"),
]


def test_j_title_names_multi_factor():
    assert (
        NIS2_TITLES["j"] == "Multi-factor or continuous authentication and secured communications"
    )


@pytest.mark.parametrize("check_id,framework,article", F06_REMAPS)
def test_f06_remaps(registry, check_id, framework, article):
    cited = {a.framework.value: a for a in registry[check_id].articles}
    assert cited[framework].article == article
    assert cited[framework].title == ARTICLE_TITLES[(cited[framework].framework, article)]


@pytest.mark.parametrize(
    "check_id",
    [
        "CKV_AWS_237",
        "CKV_AWS_217",
        "CKV_AWS_157",
        "CKV_K8S_8",
        "CKV_K8S_9",
        "CKV_K8S_10",
        "CKV_K8S_12",
    ],
)
def test_no_restore_article_for_non_restore_controls(registry, check_id):
    mapping = registry[check_id]
    assert all(a.article != "Art. 32(1)(c)" for a in mapping.articles)
    assert "32(1)(c)" not in mapping.risk_explanation


def test_no_registry_entry_cites_j_for_non_mfa_authentication(registry):
    for check_id in ("CKV_GCP_13", "CKV_AZURE_49", "CKV2_AWS_51"):
        assert all(a.article != "Art. 21(2)(j)" for a in registry[check_id].articles)
        assert "21(2)(j)" not in registry[check_id].risk_explanation


def test_ckv_gcp_51_is_intentionally_unmapped(registry):
    triage = yaml.safe_load(
        (REGISTRY_DIR.parents[1] / "tools" / "checkov_triage.yaml").read_text(encoding="utf-8")
    )
    assert "CKV_GCP_51" not in registry
    assert triage["intentionally_unmapped"]["CKV_GCP_51"] == (
        "Performance diagnostic, not security logging (v0.10.2 review F-06)."
    )
