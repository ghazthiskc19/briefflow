"""Run the single provisioning implementation with a private container-only config."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import psycopg
from dev import SetupError, _fixtures, _migrate, _provision_roles


def main() -> int:
    parser = argparse.ArgumentParser(description="BriefFlow one-shot provisioning")
    parser.add_argument("--config", type=Path, required=True)
    arguments = parser.parse_args()
    try:
        configuration = json.loads(arguments.config.read_text(encoding="utf-8"))
        runtime = configuration["runtime"]
        if runtime.get("container") is not True:
            raise SetupError("Provisioning requires the private container configuration.")
        _provision_roles(runtime, configuration["state"])
        _migrate(runtime)
        _fixtures(runtime)
    except (SetupError, OSError, ValueError, KeyError, TypeError, psycopg.Error):
        print(
            "BriefFlow provisioning failed; runtime startup is blocked. Keep diagnostics private.",
            file=sys.stderr,
        )
        return 1
    print("BriefFlow schema, restricted roles and account fixtures are ready.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
