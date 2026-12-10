"""AWS region, Azure and GCP location policy tables — the single source of truth.

The residency policies (``eu-eea``, ``eusc``, ``custom``; see
:mod:`tf_eu_guard.residency`) and the Chapter V review checks in
``checks/gdpr/aws_residency.py`` (AWS), ``checks/gdpr/azure_residency.py`` (Azure) and
``checks/gdpr/gcp_residency.py`` (GCP) import these tables rather than defining
them inline, so the policy is reviewable — and pin-able by tests — on its own.
"""

import re

EUSC_REGIONS = frozenset(
    {
        "eusc-de-east-1",  # AWS European Sovereign Cloud (Brandenburg, Germany)
    }
)

EU_EEA_REGIONS = (
    frozenset(
        {
            "eu-central-1",  # Frankfurt, Germany
            "eu-north-1",  # Stockholm, Sweden
            "eu-south-1",  # Milan, Italy
            "eu-south-2",  # Aragon, Spain
            "eu-west-1",  # Dublin, Ireland
            "eu-west-3",  # Paris, France
        }
    )
    | EUSC_REGIONS
)

# ADR-0002
AZURE_EU_EEA_LOCATIONS = frozenset(
    {
        "northeurope",  # Ireland
        "westeurope",  # Netherlands
        "francecentral",
        "francesouth",
        "germanywestcentral",
        "germanynorth",
        "swedencentral",
        "swedensouth",
        "italynorth",
        "polandcentral",
        "spaincentral",
        "norwayeast",
        "norwaywest",
        "austriaeast",
        "belgiumcentral",  # Brussels
        "denmarkeast",  # Copenhagen
    }
)

AZURE_KNOWN_LOCATIONS = frozenset(
    {
        "uksouth",
        "ukwest",
        "switzerlandnorth",
        "switzerlandwest",
        "eastus",
        "eastus2",
        "westus",
        "westus2",
        "westus3",
        "centralus",
        "northcentralus",
        "southcentralus",
        "westcentralus",
        "canadacentral",
        "canadaeast",
        "brazilsouth",
        "eastasia",
        "southeastasia",
        "japaneast",
        "japanwest",
        "australiaeast",
        "australiasoutheast",
        "centralindia",
        "southindia",
        "koreacentral",
        "uaenorth",
        "southafricanorth",
        "australiacentral",
        "australiacentral2",
        "brazilsoutheast",
        "chilecentral",
        "indiasouthcentral",
        "indonesiacentral",
        "israelcentral",
        "koreasouth",
        "malaysiawest",
        "mexicocentral",
        "newzealandnorth",
        "qatarcentral",
        "southafricawest",
        "uaecentral",
        "westindia",
        *AZURE_EU_EEA_LOCATIONS,
    }
)


def normalise_azure_location(value: str) -> str:
    """Lower-case *value* and drop spaces, hyphens and underscores."""
    return re.sub(r"[\s_-]+", "", value).lower()


# ADR-0002
GCP_EU_EEA_LOCATIONS = frozenset(
    {
        "europe-west1",  # Belgium
        "europe-west3",  # Frankfurt
        "europe-west4",  # Netherlands
        "europe-west8",  # Milan
        "europe-west9",  # Paris
        "europe-west10",  # Berlin
        "europe-west12",  # Turin
        "europe-north1",  # Finland
        "europe-north2",  # Stockholm
        "europe-central2",  # Warsaw
        "europe-southwest1",  # Madrid
        "eu",  # multi-region
        "europe",
    }
)

GCP_KNOWN_LOCATIONS = frozenset(
    {
        "europe-west2",  # London
        "europe-west6",  # Zurich
        "us",
        "asia",
        "us-central1",
        "us-east1",
        "us-east4",
        "us-east5",
        "us-south1",
        "us-west1",
        "us-west2",
        "us-west3",
        "us-west4",
        "northamerica-northeast1",
        "northamerica-northeast2",
        "southamerica-east1",
        "southamerica-west1",
        "asia-east1",
        "asia-east2",
        "asia-northeast1",
        "asia-northeast2",
        "asia-northeast3",
        "asia-south1",
        "asia-south2",
        "asia-southeast1",
        "asia-southeast2",
        "australia-southeast1",
        "australia-southeast2",
        "me-west1",
        "me-central1",
        "me-central2",
        "africa-south1",
        "northamerica-south1",
        "asia-southeast3",
        *GCP_EU_EEA_LOCATIONS,
    }
)

_GCP_ZONE_RE = re.compile(r"^([a-z]+-[a-z]+[0-9]+)-[a-z]$")


def normalise_gcp_location(value: str) -> str:
    """Lower-case *value* and map a zone (``europe-west4-a``) to its region."""
    location = value.strip().lower()
    zone = _GCP_ZONE_RE.match(location)
    return zone.group(1) if zone else location


UNCLASSIFIED_AWS_REGIONS = frozenset({"eu-isoe-west-1"})

KNOWN_AWS_REGIONS = frozenset(
    {
        "af-south-1",
        "ap-east-1",
        "ap-east-2",  # Taipei
        "ap-northeast-1",
        "ap-northeast-2",
        "ap-northeast-3",
        "ap-south-1",
        "ap-south-2",
        "ap-southeast-1",
        "ap-southeast-2",
        "ap-southeast-3",
        "ap-southeast-4",
        "ap-southeast-5",
        "ap-southeast-6",  # New Zealand
        "ap-southeast-7",
        "ca-central-1",
        "ca-west-1",
        "cn-north-1",
        "cn-northwest-1",
        "il-central-1",
        "me-central-1",
        "me-south-1",
        "mx-central-1",
        "sa-east-1",
        "us-east-1",
        "us-east-2",
        "us-gov-east-1",
        "us-gov-west-1",
        "us-iso-east-1",
        "us-iso-west-1",
        "us-isob-west-1",
        "us-isof-east-1",
        "us-isof-south-1",
        "us-isob-east-1",
        "us-west-1",
        "us-west-2",
        "eu-central-2",  # Zurich, Switzerland
        "eu-west-2",  # London, United Kingdom
        *EU_EEA_REGIONS,
    }
)
