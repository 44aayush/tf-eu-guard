"""Argument value validators shared by the CLI parser and the config file loader."""

import argparse
import math

from tf_eu_guard.models import Severity
from tf_eu_guard.residency import parse_allowed_regions


def fail_on_severity_arg(value: str) -> str | None:
    """Parse ``--fail-on-severity`` while allowing an empty disabled value."""
    if value == "":
        return None
    normalised = value.strip().upper()
    if normalised not in {severity.value for severity in Severity}:
        raise argparse.ArgumentTypeError(
            f"invalid choice: {value!r} "
            f"(choose from CRITICAL, HIGH, MEDIUM, LOW, INFO, or '' to disable)"
        )
    return normalised


def timeout_arg(value: str) -> float:
    """Parse ``--timeout`` as a non-negative number of seconds (0 disables)."""
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number of seconds: {value!r}") from None
    if not math.isfinite(seconds) or seconds < 0:
        raise argparse.ArgumentTypeError(f"must be a finite number >= 0, got {value!r}")
    return seconds


def max_waiver_days_arg(value: str) -> int:
    """Parse ``--max-waiver-days`` as a whole number of days, at least 1."""
    try:
        days = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"invalid number of days: {value!r}") from None
    if days < 1:
        raise argparse.ArgumentTypeError(f"must be an integer >= 1, got {value!r}")
    return days


def allowed_regions_arg(value: str) -> tuple[str, ...]:
    """Parse ``--allowed-regions`` into normalised region codes."""
    try:
        return parse_allowed_regions(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
