"""Run and record the real API workflow plus owned-database delivery recovery cases."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from demo_support import ROOT, DemoContext, DemoError, public_json, require
from demo_workflow import run_workflow


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's normal diagnostic echoes arbitrary user input and private paths.
        raise DemoError("invalid_arguments")


def _output_path(raw: Path) -> Path:
    evidence = ROOT.resolve() / "evidence"
    output = (raw if raw.is_absolute() else ROOT / raw).resolve()
    require(
        output.is_relative_to(evidence) and output.suffix == ".json" and output != evidence,
        "evidence_output_required",
    )
    return output


def _save(output: Path, serialized: str) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_suffix(".json.tmp")
    try:
        temporary.write_text(serialized + "\n", encoding="utf-8")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def main(arguments: list[str] | None = None) -> int:
    context: DemoContext | None = None
    output: Path | None = None
    report: dict[str, Any] = {"status": "failed", "code": "demo_failed", "steps": []}
    try:
        parser = _Parser(description=__doc__)
        parser.add_argument("--config", type=Path, default=ROOT / ".local" / "runtime.json")
        parser.add_argument(
            "--output", type=Path, default=ROOT / "evidence" / "gate5" / "demo.json"
        )
        options = parser.parse_args(arguments)
        output = _output_path(options.output)
        context = DemoContext(options.config)
        context.emit("isolated_profile_validated")
        # No fallback: all delivery recovery cases must be present and pass for success.
        from demo_recovery import run_recovery

        workflow = run_workflow(context)
        recovery = run_recovery(context)
        report = {
            "status": "passed",
            "steps": context.steps,
            "workflow": workflow,
            "recovery": recovery,
        }
        serialized = public_json(report)
        context.scan_public(serialized)
    except (Exception, KeyboardInterrupt) as error:
        code = "demo_interrupted" if isinstance(error, KeyboardInterrupt) else "demo_failed"
        report = {
            "status": "failed",
            "code": error.code if isinstance(error, DemoError) else code,
            "steps": context.steps if context is not None else [],
        }
    finally:
        if context is not None:
            try:
                context.close()
            except Exception:
                report = {
                    "status": "failed",
                    "code": "resource_close_failed",
                    "steps": context.steps,
                }

    try:
        serialized = public_json(report)
        if context is not None:
            context.scan_public(serialized)
        if output is not None:
            _save(output, serialized)
    except Exception:
        # Do not echo the exception, paths, config, SQL, or subprocess diagnostics.
        report = {"status": "failed", "code": "evidence_write_failed", "steps": report["steps"]}
        serialized = json.dumps(report, sort_keys=True, separators=(",", ":"))
    print(serialized, flush=True)
    return 0 if report["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
