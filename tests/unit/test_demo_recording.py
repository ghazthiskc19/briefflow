"""Consumer-visible recording safety and offline playback data integrity."""

import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("record_demo", ROOT / "scripts/record_demo.py")
assert SPEC is not None and SPEC.loader is not None
recorder: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(recorder)


@pytest.mark.parametrize(
    "value",
    [
        "generated-secret-value",
        "Bearer token-fragment",
        "v1=" + "a" * 64,
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
        "-----BEGIN PRIVATE KEY-----",
    ],
)
def test_sensitive_capture_is_not_publishable(value: str) -> None:
    with pytest.raises(recorder.RecordingError):
        recorder.scan_capture(value, {"generated-secret-value"})


def test_private_values_in_nested_runtime_are_scanned() -> None:
    values = recorder.private_values(
        {
            "environment": {"BF_WEBHOOK_SECRET": "signing-value"},
            "clients": {"requester": {"secret": "actor-value"}},
            "client_secrets": {"designer": "mapping-value"},
            "profile": {"project": "safe-project"},
        }
    )
    assert values == {"signing-value", "actor-value", "mapping-value"}


def test_offline_player_preserves_recorded_timing_and_does_not_inject_html() -> None:
    header = {"timestamp": 1700000000, "duration": 1.5}
    events = [[0.25, "o", '{"step":"accepted"}\r\n'], [1.25, "o", "</script><img src=x>\r\n"]]
    html = recorder.render_player(header, events)
    soup = BeautifulSoup(html, "html.parser")
    data = soup.find("script", id="recording")
    assert data is not None
    assert json.loads(data.string) == {"header": header, "events": events}
    assert soup.find("img") is None
    assert not soup.find_all("script", src=True)
    assert soup.find("button", id="play") is not None
    assert soup.find("input", id="seek").get("type") == "range"


def test_recording_cannot_escape_evidence_directory(tmp_path: Path) -> None:
    with pytest.raises(recorder.RecordingError):
        recorder.evidence_path(tmp_path / "outside.cast")
