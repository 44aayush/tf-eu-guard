"""Stable Python API: ``tf_eu_guard.scan``."""

import contextlib
import io
from collections.abc import Sequence
from pathlib import Path

from tf_eu_guard.cli.app import ScanResult, prepare_scan_args, run_scan
from tf_eu_guard.errors import InvalidInputError

__all__ = ["ScanResult", "scan"]


def scan(
    path: str | Path | None = None,
    *,
    iac_type: str = "terraform",
    checkov_json: str | Path | None = None,
    framework: str = "all",
    residency_policy: str = "eu-eea",
    allowed_regions: Sequence[str] | None = None,
    exclude: Sequence[str] = (),
    var_files: Sequence[str | Path] = (),
    registry_dirs: Sequence[str | Path] = (),
    waivers: str | Path | None = None,
    max_waiver_days: int | None = None,
    baseline: str | Path | None = None,
    config: str | Path | None = None,
    no_config: bool = False,
    discover: bool = False,
    no_discovery: bool = False,
    secrets: bool = False,
    timeout: float = 600,
) -> ScanResult:
    """Scan like the CLI and return the result; never prints to stdout or exits.

    Invalid arguments raise ``ValueError``; config, waiver, baseline and scanner
    errors raise the same exceptions the CLI maps to exit codes.

    Keywords left at their default yield to a config file (``config=``, or with
    ``discover=True`` a ``.tf-eu-guard.yaml`` in the scan root); ``no_config=True`` makes the
    keywords authoritative and also ignores ``config=``. Files in the scan root
    (``.tf-eu-guard.yaml``, ``.tf-eu-guard-waivers.yaml``) are read only with
    ``discover=True``; ``no_discovery=True`` wins over it. ``waivers=`` always applies, and so
    does ``config=`` unless ``no_config=True``; a ``config=`` also turns waiver discovery off.
    """
    argv = ["scan"]
    if path is not None:
        argv.append(str(path))
    scalars = {
        "iac-type": (iac_type, "terraform"),
        "checkov-json": (checkov_json, None),
        "framework": (framework, "all"),
        "residency-policy": (residency_policy, "eu-eea"),
        "allowed-regions": (",".join(allowed_regions) if allowed_regions else None, None),
        "waivers": (waivers, None),
        "max-waiver-days": (max_waiver_days, None),
        "baseline": (baseline, None),
        "config": (config, None),
        "timeout": (timeout, 600),
    }
    for flag, (value, default) in scalars.items():
        if value != default:
            argv += [f"--{flag}", str(value)]
    for flag, values in (
        ("exclude", exclude),
        ("var-file", var_files),
        ("registry-dir", registry_dirs),
    ):
        for value in values:
            argv += [f"--{flag}", str(value)]
    if secrets:
        argv.append("--secrets")
    if no_config:
        argv.append("--no-config")
    if discover:
        argv.append("--discover")
    if no_discovery:
        argv.append("--no-discovery")

    captured = io.StringIO()
    try:
        with contextlib.redirect_stderr(captured):
            args = prepare_scan_args(argv)
    except SystemExit as error:
        raise InvalidInputError(captured.getvalue().strip() or "invalid arguments") from error
    return run_scan(args, with_provenance=True)
