"""The effective ``--json-format`` layout, shared by the reports and provenance."""

import argparse


def resolve_json_format(args: argparse.Namespace | None) -> str:
    """Return the effective ``--json-format``: ``"object"`` unless ``"array"`` was given."""
    return "array" if getattr(args, "json_format", None) == "array" else "object"
