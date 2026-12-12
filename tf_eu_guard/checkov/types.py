"""Shared Checkov exception types."""

from tf_eu_guard.errors import InvalidInputError


class CheckovRuntimeError(RuntimeError):
    """Raised when Checkov fails or does not return parseable JSON."""


class CheckovInputError(InvalidInputError):
    """Raised when a user-supplied Checkov JSON path cannot be read."""
