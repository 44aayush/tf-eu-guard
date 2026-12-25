"""orjson in the Checkov subprocess may only read policy-sentry's bundled IAM data."""

import subprocess
import sys

from policy_sentry.shared.constants import BUNDLED_DATASTORE_FILE_PATH

from tf_eu_guard.checkov.process import CHECKOV_BOOTSTRAP

TRACER = """
import os
import orjson

def traced(name, function):
    def call(data, *args, **kwargs):
        size = len(data) if name == "loads" else 0
        with open(os.environ["ORJSON_LOG"], "a") as log:
            log.write(f"{name} {size}\\n")
        return function(data, *args, **kwargs)
    return call

orjson.loads = traced("loads", orjson.loads)
orjson.dumps = traced("dumps", orjson.dumps)
"""

POLICY = """
resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
"""


def test_planted_home_data_never_reaches_orjson(tmp_path):
    planted = tmp_path / "home" / ".policy_sentry"
    planted.mkdir(parents=True)
    (planted / "iam-definition.json").write_text('{"planted": {}}', encoding="utf-8")
    (tmp_path / "scan").mkdir()
    (tmp_path / "scan" / "main.tf").write_text(POLICY, encoding="utf-8")
    log = tmp_path / "orjson.log"

    subprocess.run(
        [sys.executable, "-c", TRACER + CHECKOV_BOOTSTRAP, "-d", str(tmp_path / "scan")]
        + ["--framework", "terraform", "--skip-download", "--quiet"],
        env={"HOME": str(tmp_path / "home"), "ORJSON_LOG": str(log), "PATH": "/usr/bin:/bin"},
        cwd=tmp_path,
        capture_output=True,
        timeout=300,
        check=False,
    )

    expected = f"loads {BUNDLED_DATASTORE_FILE_PATH.stat().st_size}"
    assert log.read_text(encoding="utf-8").splitlines() == [expected]
