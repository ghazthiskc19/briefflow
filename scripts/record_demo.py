"""Record the actual safe demo stdout as asciicast v2 plus an offline player.

No invented keystrokes or response frames are added. Files are published only
when the real child exits successfully and its evidence and output pass scans.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
MAX_CAPTURE_BYTES = 4 * 1024 * 1024


class RecordingError(Exception):
    """Fixed public failure codes, never child output or configuration."""


def evidence_path(path: Path) -> Path:
    resolved = path.resolve()
    if not resolved.is_relative_to((ROOT / "evidence").resolve()):
        raise RecordingError("recording_requires_evidence_directory")
    return resolved


def private_values(value: Any, key: str = "") -> set[str]:
    if isinstance(value, dict):
        return {
            secret
            for name, child in value.items()
            for secret in private_values(
                child, key if key == "client_secrets" else str(name).lower()
            )
        }
    if isinstance(value, list):
        return {secret for child in value for secret in private_values(child, key)}
    if isinstance(value, str) and (
        "secret" in key or "password" in key or key in {"token", "authorization", "client_secrets"}
    ):
        return {value} if value else set()
    return set()


def scan_capture(raw: str, secrets: set[str]) -> None:
    if any(secret in raw for secret in secrets):
        raise RecordingError("recording_contains_private_value")
    if re.search(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", raw):
        raise RecordingError("recording_contains_bearer_token")
    if re.search(r"(?:Bearer\s+\S+|v1=[0-9a-fA-F]{64}|-----BEGIN .*PRIVATE KEY-----)", raw):
        raise RecordingError("recording_contains_authentication_material")


def render_player(header: dict[str, Any], events: list[list[Any]]) -> str:
    # Escape HTML-significant characters inside the inert JSON data element.
    embedded = json.dumps({"header": header, "events": events}, ensure_ascii=True).replace(
        "<", "\\u003c"
    )
    return (
        """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>BriefFlow recorded demo</title><style>
:root{color-scheme:light dark}body{max-width:1100px;margin:2rem auto;padding:0 1rem;font:16px system-ui}
nav{display:flex;gap:.8rem;align-items:center;flex-wrap:wrap}button,select{font:inherit;padding:.4rem}
pre{white-space:pre-wrap;overflow-wrap:anywhere;border:1px solid GrayText;padding:1rem;min-height:24rem}
small{color:GrayText}input{width:min(30rem,60vw)}</style></head>
<body><h1>BriefFlow recorded demo</h1>
<p>Recorded stdout from an actual CLI invocation. No synthetic typing, API responses, or pass states.</p>
<nav><button id="play">Play</button><button id="restart">Restart</button>
<label>Speed <select id="speed"><option value="1">1x</option><option value="2">2x</option><option value="4">4x</option></select></label>
<label>Position <input id="seek" type="range" min="0" step="0.01" value="0"></label>
<output id="position">0.00 s</output></nav>
<p><small id="meta"></small></p><pre id="terminal" aria-label="Recorded CLI output"></pre>
<script id="recording" type="application/json">"""
        + embedded
        + """</script>
<script>
'use strict';
const recording=JSON.parse(document.getElementById('recording').textContent);
const events=recording.events, duration=recording.header.duration;
const terminal=document.getElementById('terminal'), play=document.getElementById('play');
const seek=document.getElementById('seek'), speed=document.getElementById('speed');
let position=0,playing=false,last=0,shown=-1;
seek.max=duration;
document.getElementById('meta').textContent='Recorded '+new Date(recording.header.timestamp*1000).toISOString()+' | duration '+duration.toFixed(2)+' s | stdout only';
function draw(){let end=0;while(end<events.length&&events[end][0]<=position)end++;
 if(end!==shown){terminal.textContent=events.slice(0,end).map(e=>e[2]).join('');shown=end;}
 seek.value=position;document.getElementById('position').textContent=position.toFixed(2)+' / '+duration.toFixed(2)+' s';}
function pause(){playing=false;play.textContent='Play';}
play.onclick=()=>{if(playing){pause();return;}if(position>=duration){position=0;shown=-1;}playing=true;last=performance.now();play.textContent='Pause';draw();};
document.getElementById('restart').onclick=()=>{pause();position=0;shown=-1;draw();};
seek.oninput=()=>{position=Number(seek.value);draw();};
function tick(now){if(playing){position=Math.min(duration,position+(now-last)/1000*Number(speed.value));draw();if(position>=duration)pause();}last=now;requestAnimationFrame(tick);}
draw();requestAnimationFrame(tick);
</script></body></html>
"""
    )


def record(config: Path, directory: Path, *, timeout: float = 240) -> dict[str, Any]:
    directory = evidence_path(directory)
    if not 0 < timeout <= 600:
        raise RecordingError("invalid_recording_timeout")
    targets = [directory / name for name in ("demo.json", "demo.cast", "demo-player.html")]
    if any(path.exists() for path in targets):
        raise RecordingError("recording_already_exists")
    config = config.resolve()
    runtime = json.loads(config.read_text(encoding="utf-8"))
    state = json.loads((config.parent / "state.json").read_text(encoding="utf-8"))
    secrets = private_values(runtime) | private_values(state)
    directory.mkdir(parents=True, exist_ok=True)
    events: list[list[Any]] = []
    errors: list[str] = []
    captured_bytes = 0
    started_at = time.time()
    start = time.monotonic()
    child: subprocess.Popen[str] | None = None
    exceeded = threading.Event()

    # The child produces only its scanned summary in this temporary staging
    # path. Publish the final name after validating both report and recording.
    temporary_report = directory / (".recording-" + uuid4().hex + ".json")

    def collect_stdout() -> None:
        nonlocal captured_bytes
        assert child is not None and child.stdout is not None
        for line in child.stdout:
            captured_bytes += len(line.encode("utf-8"))
            if captured_bytes > MAX_CAPTURE_BYTES:
                exceeded.set()
                child.terminate()
                break
            events.append([round(time.monotonic() - start, 6), "o", line.rstrip("\r\n") + "\r\n"])

    def collect_stderr() -> None:
        assert child is not None and child.stderr is not None
        # Drain without storing arbitrary stderr. A successful demo must not
        # produce stderr; raw failures never become public recording frames.
        while child.stderr.read(4096):
            if not errors:
                errors.append("child_stderr")

    try:
        child = subprocess.Popen(
            [
                sys.executable,
                "-u",
                str(ROOT / "scripts/demo.py"),
                "--config",
                str(config),
                "--output",
                str(temporary_report),
            ],
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="strict",
            env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )
        readers = [threading.Thread(target=collect_stdout), threading.Thread(target=collect_stderr)]
        for reader in readers:
            reader.start()
        try:
            code = child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
            raise RecordingError("demo_recording_timed_out") from None
        finally:
            for reader in readers:
                reader.join(timeout=5)
            if any(reader.is_alive() for reader in readers):
                raise RecordingError("recording_stream_not_closed")
        if exceeded.is_set() or code != 0 or errors or not events:
            raise RecordingError("demo_recording_failed")
        report = json.loads(temporary_report.read_text(encoding="utf-8"))
        if report.get("status") != "passed":
            raise RecordingError("demo_report_not_passed")
        for event in events:
            value = json.loads(event[2])
            if not isinstance(value, dict):
                raise RecordingError("demo_output_not_structured")
        raw = "".join(event[2] for event in events)
        scan_capture(raw, secrets)
        scan_capture(json.dumps(report), secrets)
        duration = round(time.monotonic() - start, 6)
        header = {
            "version": 2,
            "width": 110,
            "height": 32,
            "timestamp": int(started_at),
            "duration": duration,
            "title": "BriefFlow real workflow and recovery demo",
            "env": {"TERM": "xterm-256color"},
        }
        cast = "\n".join(json.dumps(value, ensure_ascii=True) for value in [header, *events]) + "\n"
        (directory / "demo.cast").write_text(cast, encoding="utf-8")
        (directory / "demo-player.html").write_text(render_player(header, events), encoding="utf-8")
        temporary_report.replace(directory / "demo.json")
        return {
            "status": "passed",
            "frames": len(events),
            "duration_seconds": duration,
            "files": [path.name for path in targets],
        }
    finally:
        temporary_report.unlink(missing_ok=True)
        if child is not None:
            if child.stdout is not None:
                child.stdout.close()
            if child.stderr is not None:
                child.stderr.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Record the real BriefFlow demo, without secrets")
    parser.add_argument("--config", type=Path, default=ROOT / ".local/runtime.json")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "evidence/gate5")
    parser.add_argument("--timeout", type=float, default=240)
    args = parser.parse_args()
    try:
        result = record(args.config, args.output_dir, timeout=args.timeout)
    except (OSError, ValueError, RecordingError, subprocess.SubprocessError):
        print(json.dumps({"status": "failed", "error_code": "recording_failed"}), file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
