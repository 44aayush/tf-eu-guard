"""Schema constants for the compliance-mapping registries.

Pure data: what a valid ``registry-*.yaml`` entry must look like. The loader
(:mod:`tf_eu_guard.mapping.loader`) imports these instead of defining them
inline, so the registry format is specified in one reviewable place.
"""

import re

from tf_eu_guard.models import Framework, Severity

REQUIRED_FIELDS = ("check_name", "articles", "risk", "remediation", "severity")

VALID_SEVERITIES = {s.value for s in Severity}

VALID_FRAMEWORKS = {f.value for f in Framework}

ENTRY_KEYS = frozenset(REQUIRED_FIELDS)

ARTICLE_KEYS = frozenset({"framework", "article", "title"})

CHECK_ID_RE = re.compile(
    r"^(CKV\d?_(AWS|AZURE|GCP|K8S|TF)_\d+|CKV_SECRET_\d+|EUGUARD_(NIS2|GDPR|POLICY)_\d{3})$"
)
