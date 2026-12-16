"""Run the same ordered Gate 4 checks locally and in CI; publish safe evidence only."""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROFILE_FLAGS = ("project", "postgres_port", "keycloak_port", "api_port", "receiver_port")
SAFE_PROFILE = {
    "project": "briefflow-gate4-proof",
    "postgres_port": 25432,
    "keycloak_port": 28080,
    "api_port": 28000,
    "receiver_port": 28090,
}
LEGACY_PORTS = {15432, 18080, 18000, 18090}


def test_groups() -> list[tuple[str, list[str]]]:
    """Reuse real session fixtures within four bounded, sequential check groups."""
    groups: dict[str, list[str]] = {
        "unit": [],
        "integration-core": [],
        "integration-delivery": [],
        "integration-runtime": [],
    }
    for kind in ("unit", "integration"):
        for path in sorted((ROOT / "tests" / kind).glob("test_*.py")):
            if kind == "unit":
                group = "unit"
            elif path.stem.startswith(("test_runtime_", "test_network")):
                group = "integration-runtime"
            elif path.stem.startswith(("test_delivery_", "test_receiver_", "test_worker_")):
                group = "integration-delivery"
            else:
                group = "integration-core"
            groups[group].append(path.relative_to(ROOT).as_posix())
    return [(name, paths) for name, paths in groups.items() if paths]


def sanitize_junit(source: Path, destination: Path, group: str) -> dict[str, int]:
    """Rebuild an allowlisted report: assertions, locals, output and params are private."""
    raw = ET.parse(source).getroot()
    suite = ET.Element("testsuite", name=group)
    counts = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for index, case in enumerate(raw.iter("testcase"), 1):
        name = case.get("name", "").split("[", 1)[0]
        if not re.fullmatch(r"test_[A-Za-z0-9_]+", name):
            name = f"case_{index}"
        safe = ET.SubElement(suite, "testcase", classname=group, name=f"{name}[case_{index}]")
        duration = case.get("time", "0")
        if re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", duration):
            safe.set("time", duration)
        counts["tests"] += 1
        for status in ("failure", "error", "skipped"):
            if case.find(status) is not None:
                counts[
                    {"failure": "failures", "error": "errors", "skipped": "skipped"}[status]
                ] += 1
                ET.SubElement(safe, status, message="Details withheld from public evidence")
                break
    # Collection errors can live outside testcase elements.
    if counts["tests"] == 0:
        counts["errors"] = 1
        safe = ET.SubElement(suite, "testcase", classname=group, name="collection")
        ET.SubElement(safe, "error", message="No test results were produced")
        counts["tests"] = 1
    for key, value in counts.items():
        suite.set(key, str(value))
    destination.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(suite).write(destination, encoding="utf-8", xml_declaration=True)
    return counts


def _json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _command(
    arguments: list[str],
    *,
    timeout: int = 600,
    group: str = "preflight",
) -> subprocess.CompletedProcess[str]:
    # Neither inherited pytest addopts nor shell expansion may widen the public report.
    environment = os.environ.copy()
    environment.pop("PYTEST_ADDOPTS", None)
    try:
        result = subprocess.run(
            arguments,
            cwd=ROOT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        _private_diagnostics(group, error.stdout, error.stderr)
        raise
    if result.returncode:
        _private_diagnostics(group, result.stdout, result.stderr)
    return result


def _private_diagnostics(
    group: str,
    stdout: str | bytes | None,
    stderr: str | bytes | None,
) -> None:
    directory = ROOT / ".local" / "verification"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{group}.log"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        for label, value in (("stdout", stdout), ("stderr", stderr)):
            stream.write(f"--- {label} ---\n")
            if isinstance(value, bytes):
                stream.write(value.decode("utf-8", errors="replace"))
            elif value is not None:
                stream.write(value)
            stream.write("\n")


def _metadata() -> dict[str, Any]:
    revision = _command(["git", "rev-parse", "--verify", "HEAD"], timeout=10)
    if revision.returncode or not re.fullmatch(r"[0-9a-f]{40,64}", revision.stdout.strip()):
        raise RuntimeError("A real source commit is required for verification evidence")
    metadata: dict[str, Any] = {
        "source_commit": revision.stdout.strip(),
        "python": platform.python_version(),
        "platform": sys.platform,
        "packages": {
            name: importlib.metadata.version(name)
            for name in ("briefflow", "pytest", "ruff", "mypy", "httpx", "sqlalchemy")
        },
    }
    for name, command, pattern in (
        ("uv", ["uv", "--version"], r"uv ([0-9]+\.[0-9]+\.[0-9]+)(?:\s.*)?"),
        (
            "compose",
            ["docker", "compose", "version", "--short"],
            r"v?([0-9]+\.[0-9]+\.[0-9]+)(?:[-+].*)?",
        ),
        (
            "docker",
            ["docker", "version", "--format", "{{.Server.Version}}"],
            r"([0-9]+\.[0-9]+\.[0-9]+)(?:[-+].*)?",
        ),
    ):
        result = _command(command, timeout=20)
        match = re.fullmatch(pattern, result.stdout.strip())
        if result.returncode or match is None:
            raise RuntimeError(f"Required {name} version check failed")
        metadata[name] = match.group(1)
    return metadata


def _isolated_profile(profile: Any) -> dict[str, Any]:
    if (
        not isinstance(profile, dict)
        or set(profile) != set(PROFILE_FLAGS)
        or not isinstance(profile["project"], str)
        or not re.fullmatch(r"briefflow-[a-z0-9][a-z0-9_-]{0,47}", profile["project"])
        or profile["project"] == "briefflow-gate1"
        or any(
            type(profile[key]) is not int or not 1024 <= profile[key] <= 65535
            for key in PROFILE_FLAGS[1:]
        )
        or len({profile[key] for key in PROFILE_FLAGS[1:]}) != 4
        or LEGACY_PORTS.intersection(profile[key] for key in PROFILE_FLAGS[1:])
    ):
        raise RuntimeError("Verification requires a fully isolated non-legacy profile")
    return profile


def _existing_profile(*, require_runtime: bool) -> dict[str, Any] | None:
    state_path = ROOT / ".local" / "state.json"
    runtime_path = ROOT / ".local" / "runtime.json"
    if not state_path.exists():
        if runtime_path.exists() or require_runtime:
            raise RuntimeError("Verification requires matching generated local state")
        return None
    state = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(state, dict):
        raise RuntimeError("Generated local state must be an object")
    profile = _isolated_profile(state.get("profile"))
    if state.get("version") != 1 or state.get("project") != profile["project"]:
        raise RuntimeError("Generated state does not match its project profile")
    if runtime_path.exists():
        runtime = json.loads(runtime_path.read_text(encoding="utf-8"))
        if not isinstance(runtime, dict) or runtime.get("profile") != profile:
            raise RuntimeError("Generated runtime does not match its persisted profile")
    elif require_runtime:
        raise RuntimeError("A generated local runtime is required")
    return profile


def _preflight_profile(args: argparse.Namespace) -> dict[str, Any]:
    planned = None
    if args.setup:
        planned = _isolated_profile(
            {
                key: getattr(args, key) if getattr(args, key) is not None else SAFE_PROFILE[key]
                for key in PROFILE_FLAGS
            }
        )
    existing = _existing_profile(require_runtime=not args.setup)
    if planned is not None:
        if existing is not None and existing != planned:
            raise RuntimeError("Refusing to change the checkout's persisted profile")
        return planned
    if existing is None:
        raise RuntimeError("An isolated generated profile is required")
    return existing


def _profile_metadata(expected: dict[str, Any]) -> dict[str, Any]:
    profile = _existing_profile(require_runtime=True)
    if profile != expected:
        raise RuntimeError("Provisioning changed the planned profile")
    return {
        "profile": profile,
        "oidc_issuer": f"http://localhost:{profile['keycloak_port']}/realms/briefflow",
        "api_url": f"http://127.0.0.1:{profile['api_port']}",
        "receiver_url": f"https://127.0.0.1:{profile['receiver_port']}",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("evidence/gate4"))
    parser.add_argument("--setup", action="store_true", help="Provision before host-side checks")
    parser.add_argument("--project")
    for field in PROFILE_FLAGS[1:]:
        parser.add_argument("--" + field.replace("_", "-"), type=int)
    args = parser.parse_args(argv)
    if not args.setup and any(getattr(args, key) is not None for key in PROFILE_FLAGS):
        parser.error("Project/port flags require --setup; existing profiles are immutable")
    output = args.output if args.output.is_absolute() else ROOT / args.output
    output.mkdir(parents=True, exist_ok=True)
    # Never leave stale successful evidence after a failed rerun.
    for path in (output / "metadata.json", output / "runtime.json"):
        path.unlink(missing_ok=True)
    junit_directory = output / "junit"
    if junit_directory.exists():
        for path in junit_directory.glob("*.xml"):
            path.unlink()
    summary: dict[str, Any] = {"status": "running", "checks": []}
    summary_path = output / "summary.json"
    _json(summary_path, summary)
    current = "profile"
    try:
        profile = _preflight_profile(args)
        current = "preflight"
        metadata = _metadata()
        _json(output / "metadata.json", metadata)
        commands: list[tuple[str, list[str]]] = []
        if args.setup:
            setup = [sys.executable, "scripts/dev.py", "setup"]
            for key in PROFILE_FLAGS:
                setup.extend(["--" + key.replace("_", "-"), str(profile[key])])
            commands.append(("setup", setup))
        commands.extend(
            [
                ("ruff", [sys.executable, "-m", "ruff", "check", "."]),
                ("mypy", [sys.executable, "-m", "mypy"]),
                ("worker-stop", [sys.executable, "scripts/dev.py", "stop", "worker"]),
            ]
        )
        for current, command in commands:
            started = time.monotonic()
            result = _command(command, group=current)
            summary["checks"].append(
                {
                    "name": current,
                    "returncode": result.returncode,
                    "seconds": round(time.monotonic() - started, 3),
                }
            )
            _json(summary_path, summary)
            print(f"{current}: {'passed' if result.returncode == 0 else 'failed'}", flush=True)
            if result.returncode:
                raise RuntimeError("Check returned nonzero")
        current = "profile"
        metadata["configuration"] = _profile_metadata(profile)
        _json(output / "metadata.json", metadata)
        for current, files in test_groups():
            started = time.monotonic()
            with tempfile.TemporaryDirectory(prefix="briefflow-junit-") as temporary:
                raw = Path(temporary) / "private.xml"
                result = _command(
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        *files,
                        "-q",
                        "--tb=short",
                        f"--junitxml={raw}",
                        "-o",
                        "junit_logging=no",
                    ],
                    group=current,
                )
                counts = (
                    sanitize_junit(raw, junit_directory / f"{current}.xml", current)
                    if raw.exists()
                    else {}
                )
            summary["checks"].append(
                {
                    "name": current,
                    "returncode": result.returncode,
                    "counts": counts,
                    "seconds": round(time.monotonic() - started, 3),
                }
            )
            _json(summary_path, summary)
            print(f"{current}: {'passed' if result.returncode == 0 else 'failed'}", flush=True)
            if result.returncode or not counts or counts.get("errors"):
                raise RuntimeError("Test check failed")
        current = "runtime-smoke"
        started = time.monotonic()
        result = _command(
            [
                sys.executable,
                "scripts/runtime_smoke.py",
                "--output",
                str(output / "runtime.json"),
            ],
            group=current,
        )
        summary["checks"].append(
            {
                "name": current,
                "returncode": result.returncode,
                "seconds": round(time.monotonic() - started, 3),
            }
        )
        if result.returncode:
            raise RuntimeError("Runtime acceptance failed")
        summary["status"] = "passed"
        print("runtime-smoke: passed", flush=True)
        return 0
    except (
        OSError,
        RuntimeError,
        subprocess.TimeoutExpired,
        ET.ParseError,
        importlib.metadata.PackageNotFoundError,
        json.JSONDecodeError,
    ):
        summary["status"] = "failed"
        summary["failed_check"] = current
        # Subprocess output, exception messages and private configuration stay unpublished.
        print(
            f"{current}: failed; subprocess diagnostics, when available, "
            f"are private in .local/verification/{current}.log",
            flush=True,
        )
        return 1
    finally:
        _json(summary_path, summary)


if __name__ == "__main__":
    raise SystemExit(main())
