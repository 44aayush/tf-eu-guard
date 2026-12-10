"""GCP residency policy and Chapter V review checks (TEG-05)."""

import json

import pytest
from checkov.common.models.enums import CheckResult

from tests.cli_helpers import run_cli
from tf_eu_guard.checks.gdpr.gcp_residency import (
    GcpLocationPolicy,
    GcpLocationTransferReview,
    GcpProviderRegionPolicy,
    GcpProviderRegionTransferReview,
)
from tf_eu_guard.regions import (
    GCP_EU_EEA_LOCATIONS,
    GCP_KNOWN_LOCATIONS,
    normalise_gcp_location,
)
from tf_eu_guard.residency import (
    ALLOWED_REGIONS_ENV_VAR,
    POLICY_ENV_VAR,
    allowed_regions_from_env,
)

FIXTURE = "tests/fixtures/residency-gcp"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv(POLICY_ENV_VAR, raising=False)
    monkeypatch.delenv(ALLOWED_REGIONS_ENV_VAR, raising=False)


def _scan(conf):
    """Run the resource policy and review checks over a resource conf."""
    policy = GcpLocationPolicy()
    policy.entity_type = "google_storage_bucket"
    review = GcpLocationTransferReview()
    review.entity_type = "google_storage_bucket"
    return policy.scan_resource_conf(conf), review.scan_resource_conf(conf)


def _loc(location):
    return _scan({} if location is None else {"location": [location]})


def test_gcp_location_normalisation():
    assert normalise_gcp_location("EU") == "eu"
    assert normalise_gcp_location(" US ") == "us"
    assert normalise_gcp_location("ASIA") == "asia"
    assert normalise_gcp_location("Europe-West4") == "europe-west4"
    assert normalise_gcp_location("europe-west4-a") == "europe-west4"
    assert _loc("EU") == (CheckResult.PASSED, CheckResult.PASSED)


def test_gcp_eu_region_and_multiregion_pass():
    for location in ("europe-west1", "europe-north2", "europe-southwest1", "eu", "EU"):
        assert _loc(location) == (CheckResult.PASSED, CheckResult.PASSED)
    assert GCP_EU_EEA_LOCATIONS <= GCP_KNOWN_LOCATIONS


def test_gcp_london_and_zurich_fail_both():
    for location in ("europe-west2", "europe-west6"):
        assert _loc(location) == (CheckResult.FAILED, CheckResult.FAILED)


def test_gcp_us_multiregion_fails_both():
    assert _loc("US") == (CheckResult.FAILED, CheckResult.FAILED)
    assert _loc("us-central1") == (CheckResult.FAILED, CheckResult.FAILED)


def test_gcp_unverified_location_fails_policy_only():
    assert "eur4" not in GCP_KNOWN_LOCATIONS
    assert _loc("EUR4") == (CheckResult.FAILED, CheckResult.UNKNOWN)
    assert _loc("var.location") == (CheckResult.FAILED, CheckResult.UNKNOWN)
    assert _loc(None) == (CheckResult.UNKNOWN, CheckResult.UNKNOWN)


def test_gcp_zone_maps_to_region():
    assert _scan({"zone": ["europe-west4-a"]}) == (CheckResult.PASSED, CheckResult.PASSED)
    assert _scan({"zone": ["us-central1-a"]}) == (CheckResult.FAILED, CheckResult.FAILED)
    assert _scan({"region": ["us-east1"]}) == (CheckResult.FAILED, CheckResult.FAILED)


def test_gcp_resource_with_several_arguments():
    conf = {"region": ["europe-west1"], "zone": ["us-central1-a"]}
    assert _scan(conf) == (CheckResult.FAILED, CheckResult.FAILED)


def test_gcp_provider_region_checked():
    policy = GcpProviderRegionPolicy()
    review = GcpProviderRegionTransferReview()
    assert (policy.scan_provider_conf({"region": ["us-central1"]})) == CheckResult.FAILED
    assert review.scan_provider_conf({"region": ["us-central1"]}) == CheckResult.FAILED
    assert policy.scan_provider_conf({"region": ["europe-west3"]}) == CheckResult.PASSED
    assert review.scan_provider_conf({"region": ["europe-west3"]}) == CheckResult.PASSED
    assert policy.scan_provider_conf({}) == CheckResult.UNKNOWN
    assert review.scan_provider_conf({"region": ["var.region"]}) == CheckResult.UNKNOWN
    assert policy.scan_provider_conf({"region": ["var.region"]}) == CheckResult.FAILED


def test_gcp_provider_checks_cover_google_beta():
    for check in (GcpProviderRegionPolicy(), GcpProviderRegionTransferReview()):
        assert check.supported_provider == ["google", "google-beta"]


def test_gcp_new_third_country_regions_get_review_signal():
    for location in ("northamerica-south1", "asia-southeast3"):
        assert _loc(location) == (CheckResult.FAILED, CheckResult.FAILED)


def test_gcp_google_beta_provider_region_fails_policy_end_to_end(
    monkeypatch, tmp_path, repo_root, capsys
):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.tf").write_text(
        'provider "google-beta" {\n  region = "us-central1"\n}\n'
    )
    run_cli(monkeypatch, tmp_path, str(tmp_path / "src"), "--output", "json")
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert any(f["check_id"] == "EUGUARD_POLICY_004" for f in findings)


def test_gcp_provider_zone_checked():
    policy = GcpProviderRegionPolicy()
    review = GcpProviderRegionTransferReview()
    assert policy.scan_provider_conf({"zone": ["us-central1-a"]}) == CheckResult.FAILED
    assert review.scan_provider_conf({"zone": ["us-central1-a"]}) == CheckResult.FAILED
    assert policy.scan_provider_conf({"zone": ["europe-west3-a"]}) == CheckResult.PASSED
    assert review.scan_provider_conf({"zone": ["europe-west3-a"]}) == CheckResult.PASSED
    both = {"region": ["europe-west3"], "zone": ["us-central1-a"]}
    assert policy.scan_provider_conf(both) == CheckResult.FAILED


def _scan_source(monkeypatch, tmp_path, capsys, provider_body):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.tf").write_text(
        f'provider "google" {{\n  {provider_body}\n}}\n'
        'resource "google_compute_disk" "d" {\n  name = "d"\n}\n'
    )
    run_cli(monkeypatch, tmp_path, str(tmp_path / "src"), "--output", "json")
    return json.loads(capsys.readouterr().out)["findings"]


def test_gcp_us_provider_zone_fails_end_to_end(monkeypatch, tmp_path, capsys):
    findings = _scan_source(monkeypatch, tmp_path, capsys, 'zone = "us-central1-a"')
    by_id = {f["check_id"]: f for f in findings}
    assert by_id["EUGUARD_POLICY_004"]["severity"] == "HIGH"
    assert "EUGUARD_GDPR_005" in by_id
    assert "EUGUARD_POLICY_006" not in by_id


def test_gcp_eu_provider_zone_passes_end_to_end(monkeypatch, tmp_path, capsys):
    findings = _scan_source(monkeypatch, tmp_path, capsys, 'zone = "europe-west3-a"')
    ids = {f["check_id"] for f in findings}
    assert not ids & {"EUGUARD_POLICY_004", "EUGUARD_GDPR_005", "EUGUARD_POLICY_006"}


def test_gcp_custom_policy(monkeypatch):
    monkeypatch.setenv(POLICY_ENV_VAR, "custom")
    monkeypatch.setenv(ALLOWED_REGIONS_ENV_VAR, "europe-west4,EU")
    assert _loc("europe-west4")[0] == CheckResult.PASSED
    assert _scan({"zone": ["europe-west4-b"]})[0] == CheckResult.PASSED
    assert _loc("europe-west1")[0] == CheckResult.FAILED


def test_unusable_custom_allowlist_fails_gcp_closed(monkeypatch):
    monkeypatch.setenv(POLICY_ENV_VAR, "custom")
    assert _loc("europe-west4")[0] == CheckResult.FAILED


def test_allowed_regions_gcp():
    assert allowed_regions_from_env({}, "gcp") == GCP_EU_EEA_LOCATIONS
    assert allowed_regions_from_env({POLICY_ENV_VAR: "eusc"}, "gcp") == GCP_EU_EEA_LOCATIONS
    custom = {POLICY_ENV_VAR: "custom", ALLOWED_REGIONS_ENV_VAR: "europe-west4"}
    assert allowed_regions_from_env(custom, "gcp") == frozenset({"europe-west4"})
    for bad in ({POLICY_ENV_VAR: "custom"}, {POLICY_ENV_VAR: "bogus"}):
        assert allowed_regions_from_env(bad, "gcp") == frozenset()


def test_check_identities():
    assert GcpProviderRegionPolicy().id == GcpLocationPolicy().id == "EUGUARD_POLICY_004"
    assert (
        GcpProviderRegionTransferReview().id == GcpLocationTransferReview().id == "EUGUARD_GDPR_005"
    )


def test_gcp_end_to_end_live(monkeypatch, tmp_path, repo_root, capsys):
    run_cli(monkeypatch, tmp_path, str(repo_root / FIXTURE), "--output", "json")
    findings = json.loads(capsys.readouterr().out)["findings"]
    by_resource = {}
    for f in findings:
        by_resource.setdefault(f["resource"], set()).add(f["check_id"])
    assert {"EUGUARD_POLICY_004", "EUGUARD_GDPR_005"} <= by_resource["google_storage_bucket.us"]
    provider_ids = {i for r, ids in by_resource.items() if r.startswith("google.") for i in ids}
    assert {"EUGUARD_POLICY_004", "EUGUARD_GDPR_005"} <= provider_ids


def _typed(entity_type, conf):
    policy = GcpLocationPolicy()
    policy.entity_type = entity_type
    review = GcpLocationTransferReview()
    review.entity_type = entity_type
    return policy.scan_resource_conf(conf), review.scan_resource_conf(conf)


def _secret(replication):
    return _typed("google_secret_manager_secret", {"replication": [replication]})


def _user_managed(*locations):
    replicas = [{"location": [location]} for location in locations]
    return {"user_managed": [{"replicas": replicas}]}


def _topic(regions=None):
    if regions is None:
        return _typed("google_pubsub_topic", {"name": ["t"]})
    policy = {"allowed_persistence_regions": [list(regions)]}
    return _typed("google_pubsub_topic", {"message_storage_policy": [policy]})


def test_secret_manager_auto_replication_fails_policy():
    assert _secret({"auto": [{}]}) == (CheckResult.FAILED, CheckResult.UNKNOWN)


def test_secret_manager_automatic_replication_fails_policy():
    assert _secret({"automatic": [True]}) == (CheckResult.FAILED, CheckResult.UNKNOWN)


def test_secret_manager_user_managed_eu_replicas_pass():
    result = _secret(_user_managed("europe-west1", "europe-west4"))
    assert result == (CheckResult.PASSED, CheckResult.PASSED)


def test_secret_manager_plan_shaped_empty_auto_does_not_mean_global():
    replicas = _user_managed("europe-west1", "europe-west4")
    for empty_auto in ([[]], []):
        result = _secret({"auto": empty_auto, **replicas})
        assert result == (CheckResult.PASSED, CheckResult.PASSED)
    assert _secret({"auto": [{}], **replicas})[0] == CheckResult.FAILED


def test_secret_manager_user_managed_us_replica_fails():
    result = _secret(_user_managed("europe-west1", "us-central1"))
    assert result == (CheckResult.FAILED, CheckResult.FAILED)


def test_secret_manager_without_usable_replication_fails_closed():
    assert _typed("google_secret_manager_secret", {})[0] == CheckResult.FAILED
    assert _secret(_user_managed("var.region"))[0] == CheckResult.FAILED


def test_pubsub_topic_without_storage_policy_fails():
    assert _topic() == (CheckResult.FAILED, CheckResult.UNKNOWN)
    assert _topic([])[0] == CheckResult.FAILED


def test_global_default_evaluated_keys_name_the_resource_argument():
    for entity_type, conf, expected in (
        ("google_pubsub_topic", {"name": ["t"]}, ["message_storage_policy"]),
        ("google_secret_manager_secret", {}, ["replication"]),
    ):
        policy = GcpLocationPolicy()
        policy.entity_type = entity_type
        assert policy.scan_resource_conf(conf) == CheckResult.FAILED
        assert policy.evaluated_keys == expected


def test_pubsub_topic_eu_persistence_regions_pass():
    assert _topic(["europe-west1", "europe-north1"]) == (CheckResult.PASSED, CheckResult.PASSED)


def test_pubsub_topic_us_persistence_region_fails():
    assert _topic(["europe-west1", "us-east1"]) == (CheckResult.FAILED, CheckResult.FAILED)


def test_global_default_rules_ignore_other_resource_types():
    assert _typed("google_storage_bucket", {}) == (CheckResult.UNKNOWN, CheckResult.UNKNOWN)


def test_europe_location():
    assert "europe" in GCP_EU_EEA_LOCATIONS
    assert _loc("europe") == (CheckResult.PASSED, CheckResult.PASSED)
    assert _loc("EUROPE")[0] == CheckResult.PASSED


def test_global_default_resources_do_not_trigger_no_region_finding(monkeypatch, tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.tf").write_text(
        'resource "google_secret_manager_secret" "s" {\n'
        '  secret_id = "s"\n  replication {\n    auto {}\n  }\n}\n'
        'resource "google_pubsub_topic" "t" {\n  name = "t"\n}\n'
    )
    run_cli(monkeypatch, tmp_path, str(tmp_path / "src"), "--output", "json")
    findings = json.loads(capsys.readouterr().out)["findings"]
    by_resource = {
        f["resource"]: f["check_id"] for f in findings if f["check_id"] != "EUGUARD_POLICY_006"
    }
    assert by_resource["google_secret_manager_secret.s"] == "EUGUARD_POLICY_004"
    assert by_resource["google_pubsub_topic.t"] == "EUGUARD_POLICY_004"
    assert "EUGUARD_POLICY_006" not in {f["check_id"] for f in findings}


def test_plan_mode_user_managed_eu_secret_and_topic_pass(monkeypatch, tmp_path, repo_root, capsys):
    plan = repo_root / "tests" / "fixtures" / "plan-gcp-global-defaults.json"
    (tmp_path / "plan.json").write_text(plan.read_text(encoding="utf-8"))
    run_cli(
        monkeypatch, tmp_path, str(tmp_path / "plan.json"), "--no-config", "--iac-type", "terraform_plan",
        "--output", "json", "--json-format", "object",
    )  # fmt: skip
    findings = json.loads(capsys.readouterr().out)["findings"]
    assert not [f for f in findings if f["check_id"] in {"EUGUARD_POLICY_004", "EUGUARD_GDPR_005"}]
