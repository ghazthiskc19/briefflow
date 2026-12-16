"""Public verification artifacts must never carry private pytest diagnostics."""

import importlib.util
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "verification_runner", Path(__file__).resolve().parents[2] / "scripts" / "verify.py"
)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


@pytest.mark.parametrize("status", ["failure", "error", "skipped"])
def test_public_junit_retains_result_without_private_diagnostics(
    tmp_path: Path,
    status: str,
) -> None:
    secret = "private-client-secret-DO-NOT-PUBLISH"
    source = tmp_path / "private.xml"
    source.write_text(
        f'<testsuites><testsuite name="{secret}" hostname="{secret}">'
        f'<properties><property name="config" value="{secret}"/></properties>'
        f'<testcase classname="{secret}" name="test_delivery[{secret}]" time="0.125">'
        f'<{status} message="{secret}" type="{secret}">{secret}</{status}>'
        f"<system-out>{secret}</system-out><system-err>{secret}</system-err>"
        "</testcase></testsuite></testsuites>",
        encoding="utf-8",
    )
    output = tmp_path / "public" / "group.xml"
    counts = runner.sanitize_junit(source, output, "integration-worker")
    public = output.read_text(encoding="utf-8")
    case = ET.fromstring(public).find("testcase")
    assert secret not in public
    assert case is not None
    assert case.attrib == {
        "classname": "integration-worker",
        "name": "test_delivery[case_1]",
        "time": "0.125",
    }
    assert case.find(status) is not None
    assert counts == {
        "tests": 1,
        "failures": int(status == "failure"),
        "errors": int(status == "error"),
        "skipped": int(status == "skipped"),
    }


def test_parameterized_results_keep_unique_ids_without_publishing_private_values(
    tmp_path: Path,
) -> None:
    secrets = ("private-password-first", "private-token-second")
    raw = ET.Element("testsuites")
    suite = ET.SubElement(raw, "testsuite")
    for secret in secrets:
        case = ET.SubElement(suite, "testcase", name=f"test_delivery[{secret}]")
        ET.SubElement(case, "failure", message=secret).text = f"locals: password={secret}"
        ET.SubElement(case, "system-out").text = f"malicious stdout: {secret}"
        ET.SubElement(case, "system-err").text = f"malicious stderr: {secret}"
    source = tmp_path / "private.xml"
    ET.ElementTree(raw).write(source, encoding="utf-8", xml_declaration=True)
    output = tmp_path / "public.xml"

    counts = runner.sanitize_junit(source, output, "integration-delivery")

    public = output.read_text(encoding="utf-8")
    cases = ET.fromstring(public).findall("testcase")
    assert counts["tests"] == 2 and counts["failures"] == 2
    assert [case.get("name") for case in cases] == [
        "test_delivery[case_1]",
        "test_delivery[case_2]",
    ]
    assert all(secret not in public for secret in secrets)
    assert "locals:" not in public and "malicious stdout" not in public
    assert all(case.find("failure") is not None for case in cases)


def test_failed_command_keeps_diagnostics_private(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    secret = "private-subprocess-diagnostic"
    result = runner._command(
        [
            sys.executable,
            "-c",
            "import sys; print(sys.argv[1]); print(sys.argv[1], file=sys.stderr); sys.exit(7)",
            secret,
        ],
        group="unit",
    )

    assert result.returncode == 7
    private_log = tmp_path / ".local" / "verification" / "unit.log"
    assert private_log.read_text(encoding="utf-8").count(secret) == 2
    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert not (tmp_path / "evidence").exists()


@pytest.mark.parametrize(
    ("arguments", "existing"),
    [
        (
            [],
            {
                "project": "briefflow-gate1",
                "postgres_port": 15432,
                "keycloak_port": 18080,
                "api_port": 18000,
                "receiver_port": 18090,
            },
        ),
        (
            ["--setup"],
            {
                "project": "briefflow-gate1",
                "postgres_port": 15432,
                "keycloak_port": 18080,
                "api_port": 18000,
                "receiver_port": 18090,
            },
        ),
        (["--setup", "--project", "briefflow-gate1"], None),
        (["--setup", "--postgres-port", "15432"], None),
        (["--setup", "--keycloak-port", "18080"], None),
        (["--setup", "--api-port", "18000"], None),
        (["--setup", "--receiver-port", "18090"], None),
        (["--setup", "--api-port", "28080"], None),
        (
            ["--setup"],
            {
                "project": "briefflow-existing-proof",
                "postgres_port": 25432,
                "keycloak_port": 28080,
                "api_port": 28000,
                "receiver_port": 28090,
            },
        ),
    ],
)
def test_unsafe_or_changed_profile_cannot_provision_or_stop_processes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    arguments: list[str],
    existing: dict[str, str | int] | None,
) -> None:
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    if existing is not None:
        local = tmp_path / ".local"
        local.mkdir()
        (local / "state.json").write_text(
            json.dumps({"version": 1, "project": existing["project"], "profile": existing}),
            encoding="utf-8",
        )
        (local / "runtime.json").write_text(
            json.dumps({"profile": existing}),
            encoding="utf-8",
        )
    commands: list[list[str]] = []

    def forbidden_command(arguments: list[str], **kwargs: object) -> None:
        commands.append(arguments)
        raise AssertionError("An unsafe profile reached a subprocess")

    monkeypatch.setattr(runner, "_command", forbidden_command)

    assert runner.main(arguments) == 1
    assert commands == []
    summary = json.loads((tmp_path / "evidence" / "gate4" / "summary.json").read_text())
    assert summary["status"] == "failed" and summary["failed_check"] == "profile"


def test_missing_test_results_are_not_reported_as_a_success(tmp_path: Path) -> None:
    source = tmp_path / "private.xml"
    source.write_text("<testsuites/>", encoding="utf-8")
    output = tmp_path / "public.xml"
    counts = runner.sanitize_junit(source, output, "unit-example")
    case = ET.parse(output).getroot().find("testcase")
    assert counts["errors"] == 1
    assert counts["tests"] == 1
    assert case is not None and case.find("error") is not None
