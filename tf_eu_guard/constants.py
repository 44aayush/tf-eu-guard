"""Cross-cutting constants shared by the CLI, the scanner, and tooling.

Domain-specific constants live next to their consumers instead (AWS region
policy in :mod:`tf_eu_guard.regions`, registry schema in
:mod:`tf_eu_guard.mapping.schema`, regulatory data in
:mod:`tf_eu_guard.mapping.requirements`, report styling in
:mod:`tf_eu_guard.reporting.styles`); only what crosses module boundaries
belongs here. Import this module — never re-type these values — so the CLI's
argparse choices and the Checkov runner's dispatch can't drift apart.
"""

SUPPORTED_IAC_TYPES = ("terraform", "terraform_plan", "kubernetes")

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INVALID_INPUT = 2
EXIT_RUNTIME_FAILURE = 3

DEFAULT_CHECKOV_TIMEOUT = 600

OUTPUT_FORMATS = ("dev", "security", "auditor", "json", "sarif", "markdown", "csv", "all")

FRAMEWORK_FILTERS = ("nis2", "gdpr", "all")
