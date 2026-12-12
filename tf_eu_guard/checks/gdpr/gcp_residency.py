"""
Custom Checkov checks for GCP regions and locations.

Mirrors the AWS and Azure residency checks (:mod:`tf_eu_guard.checks.gdpr.aws_residency`,
:mod:`tf_eu_guard.checks.gdpr.azure_residency`). The provider-block and resource-level
classes share one check ID each, because they enforce one rule at two levels:

* ``EUGUARD_POLICY_004`` enforces the configured *residency policy* (see
  :mod:`tf_eu_guard.residency`) over the ``region`` of each ``provider "google"``
  block (``region`` and ``zone``) and the ``region``, ``location`` and ``zone`` of every ``google_*`` resource.
  It is fail-closed: a location off the allowlist -- including a dual-region or newer
  location not yet verified, a malformed string or an unresolved variable reference --
  fails. It is a project-policy finding, not a legal conclusion. EUSC is an AWS
  partition, so ``eusc`` uses the GCP EU/EEA table here.
* ``EUGUARD_GDPR_005`` is a narrower Chapter V review signal. It fails only for a
  known third-country location (the UK and Switzerland included) and leaves every
  other value undecided; it does not decide whether a transfer is lawful.

Locations are compared in normalised form: lower case, a zone mapped to its region
(``europe-west4-a`` is ``europe-west4``), the multi-region ``EU`` equal to ``eu``.
"""

import os
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.provider.base_check import BaseProviderCheck
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

from tf_eu_guard.checks.values import unwrap_checkov_scalar
from tf_eu_guard.regions import (
    GCP_EU_EEA_LOCATIONS,
    GCP_KNOWN_LOCATIONS,
    normalise_gcp_location,
)
from tf_eu_guard.residency import allowed_regions_from_env

POLICY_ID = "EUGUARD_POLICY_004"
POLICY_NAME = "Ensure GCP regions and locations are within the configured residency policy"
REVIEW_ID = "EUGUARD_GDPR_005"
REVIEW_NAME = (
    "Review GCP regions and locations outside the EU/EEA for GDPR Chapter V transfer safeguards"
)
_RESOURCE_KEYS = ("region", "location", "zone")
_PROVIDER_KEYS = ("region", "zone")


def _locations(conf: dict[str, Any], keys: Iterable[str]) -> dict[str, str]:
    """Return ``{key: normalised value}`` for each usable string argument in *keys*."""
    found = {}
    for key in keys:
        value = unwrap_checkov_scalar(conf.get(key))
        if isinstance(value, str) and value.strip():
            found[key] = normalise_gcp_location(value)
    return found


def _first_block(value: Any) -> dict[str, Any]:
    """Return the first dict of a Checkov nested block (a list of dicts), else ``{}``."""
    if isinstance(value, list):
        value = value[0] if value else None
    return value if isinstance(value, dict) else {}


def _has_block(value: Any) -> bool:
    """True when a nested block is present: plan JSON lists absent blocks as empty lists."""
    return isinstance(value, list) and any(isinstance(item, dict) for item in value)


def _is_truthy(value: Any) -> bool:
    value = unwrap_checkov_scalar(value)
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def _flatten_strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _flatten_strings(item)


def _secret_locations(conf: dict[str, Any]) -> tuple[dict[str, str], str | None]:
    """Return ``(locations, global_key)`` for a Secret Manager secret's replication."""
    replication = _first_block(conf.get("replication"))
    found = {}
    replicas = _first_block(replication.get("user_managed")).get("replicas")
    for index, replica in enumerate(replicas if isinstance(replicas, list) else []):
        value = unwrap_checkov_scalar(_first_block(replica).get("location"))
        if isinstance(value, str) and value.strip():
            found[f"replication.user_managed.replicas[{index}].location"] = normalise_gcp_location(
                value
            )
    is_global = (
        _has_block(replication.get("auto")) or _is_truthy(replication.get("automatic")) or not found
    )
    return found, "replication" if is_global else None


def _topic_locations(conf: dict[str, Any]) -> tuple[dict[str, str], str | None]:
    """Return ``(locations, global_key)`` for a Pub/Sub topic's message storage policy."""
    policy = _first_block(conf.get("message_storage_policy"))
    regions = [
        normalise_gcp_location(item)
        for item in _flatten_strings(policy.get("allowed_persistence_regions"))
        if item.strip()
    ]
    found = {
        f"message_storage_policy.allowed_persistence_regions[{index}]": region
        for index, region in enumerate(regions)
    }
    return found, None if found else "message_storage_policy"


_GLOBAL_DEFAULT_LOCATIONS: dict[
    str, Callable[[dict[str, Any]], tuple[dict[str, str], str | None]]
] = {
    "google_secret_manager_secret": _secret_locations,
    "google_pubsub_topic": _topic_locations,
}


def _resource_locations(
    entity_type: str, conf: dict[str, Any]
) -> tuple[dict[str, str], str | None]:
    """Return ``(locations, global_key)`` for a ``google_*`` resource conf.

    Secret Manager secrets and Pub/Sub topics carry no top-level location: their placement
    is a nested block, and leaving it out (or using automatic replication) means global.
    """
    found = _locations(conf, _RESOURCE_KEYS)
    reader = _GLOBAL_DEFAULT_LOCATIONS.get(entity_type)
    if reader is None:
        return found, None
    nested, global_key = reader(conf)
    return {**found, **nested}, global_key


def _policy_result(
    found: dict[str, str], global_key: str | None = None
) -> tuple[CheckResult, list[str]]:
    """FAILED for a global default or any location off the allowlist, PASSED if all are on it,
    UNKNOWN if none.
    """
    if global_key:
        return CheckResult.FAILED, [*found] or [global_key]
    if not found:
        return CheckResult.UNKNOWN, []
    allowed = {normalise_gcp_location(item) for item in allowed_regions_from_env(os.environ, "gcp")}
    offending = [key for key, location in found.items() if location not in allowed]
    if offending:
        return CheckResult.FAILED, offending
    return CheckResult.PASSED, list(found)


def _review_result(found: dict[str, str]) -> tuple[CheckResult, list[str]]:
    """FAILED for a known third country, PASSED if all are EU/EEA, else UNKNOWN."""
    third_country = [
        key
        for key, location in found.items()
        if location in GCP_KNOWN_LOCATIONS and location not in GCP_EU_EEA_LOCATIONS
    ]
    if third_country:
        return CheckResult.FAILED, third_country
    if found and all(location in GCP_EU_EEA_LOCATIONS for location in found.values()):
        return CheckResult.PASSED, list(found)
    return CheckResult.UNKNOWN, []


class GcpProviderRegionPolicy(BaseProviderCheck):
    """Flag ``provider "google"`` regions and zones outside the configured residency policy."""

    def __init__(self) -> None:
        super().__init__(
            name=POLICY_NAME,
            id=POLICY_ID,
            categories=[CheckCategories.GENERAL_SECURITY],
            supported_provider=["google", "google-beta"],
        )

    def scan_provider_conf(self, conf: dict[str, Any]) -> CheckResult:
        """PASSED for an allowlisted region or zone, FAILED otherwise; none set is UNKNOWN."""
        result, keys = _policy_result(_locations(conf, _PROVIDER_KEYS))
        self.evaluated_keys = keys
        return result


class GcpProviderRegionTransferReview(BaseProviderCheck):
    """Flag known non-EU/EEA GCP provider regions for a hedged Chapter V review."""

    def __init__(self) -> None:
        super().__init__(
            name=REVIEW_NAME,
            id=REVIEW_ID,
            categories=[CheckCategories.GENERAL_SECURITY],
            supported_provider=["google", "google-beta"],
        )

    def scan_provider_conf(self, conf: dict[str, Any]) -> CheckResult:
        """FAILED only for a known third-country region; EU/EEA PASSED; else UNKNOWN."""
        result, keys = _review_result(_locations(conf, _PROVIDER_KEYS))
        self.evaluated_keys = keys
        return result


class GcpLocationPolicy(BaseResourceCheck):
    """Flag GCP resource locations outside the configured residency policy."""

    def __init__(self) -> None:
        super().__init__(
            name=POLICY_NAME,
            id=POLICY_ID,
            categories=[CheckCategories.GENERAL_SECURITY],
            supported_resources=["google_*"],
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        """PASSED if every region/location/zone is allowlisted; FAILED on any other or on a
        global default.
        """
        found, global_key = _resource_locations(self.entity_type, conf)
        result, keys = _policy_result(found, global_key)
        self.evaluated_keys = keys
        return result


class GcpLocationTransferReview(BaseResourceCheck):
    """Flag known non-EU/EEA GCP resource locations for a hedged Chapter V review."""

    def __init__(self) -> None:
        super().__init__(
            name=REVIEW_NAME,
            id=REVIEW_ID,
            categories=[CheckCategories.GENERAL_SECURITY],
            supported_resources=["google_*"],
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        """FAILED only for a known third-country location; EU/EEA PASSED; else UNKNOWN."""
        found, _ = _resource_locations(self.entity_type, conf)
        result, keys = _review_result(found)
        self.evaluated_keys = keys
        return result


provider_policy_check = GcpProviderRegionPolicy()
provider_transfer_review_check = GcpProviderRegionTransferReview()
policy_check = GcpLocationPolicy()
transfer_review_check = GcpLocationTransferReview()
