"""Hard process death and late senders must not corrupt delivery state."""

import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from uuid import UUID

import pytest
from gate3_support import ROOT

pytestmark = pytest.mark.integration

_CRASH_WORKER = r"""
import json,os,sys
from pathlib import Path
from briefflow.config import Settings
from briefflow.db import make_engine,make_session_factory
from briefflow.delivery.worker import Worker
config=json.loads(Path(sys.argv[1]).read_text())
os.environ.update(config['environment'])
s=Settings()
engine=make_engine(s.model_copy(update={'database_url':s.worker_database_url,'database_pool_size':2}))
def die_after_receiver_response(claim):
    os._exit(73)
worker=Worker(make_session_factory(engine),s,after_send=die_after_receiver_response)
worker.run_once()
raise SystemExit(2)
"""


def crash_after_send(gate3: Any) -> None:
    result = subprocess.run(
        [sys.executable, "-c", _CRASH_WORKER, str(gate3.worker_config())],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=8,
    )
    assert result.returncode == 73, "Worker did not reach the private post-response crash point"


def test_expired_unreclaimed_claim_cannot_acknowledge_success(gate3: Any) -> None:
    job_id = gate3.new_job()
    worker = gate3.worker()
    claim = worker.claim_next()
    assert claim is not None
    outcome = worker.send_claim(claim)
    assert outcome.success
    assert gate3.effects() == (1, 1)
    gate3.expire(job_id)
    assert not worker.acknowledge(claim, outcome)
    assert gate3.job(job_id)["status"] == "in_flight"
    assert [a["kind"] for a in gate3.attempts(job_id)] == ["claim"]
    assert worker.recover_expired() == 1
    assert worker.recover_expired() == 0
    assert worker.run_once()
    assert gate3.job(job_id)["status"] == "succeeded"
    assert gate3.job(job_id)["attempt_count"] == 2
    assert gate3.effects() == (1, 1)


def test_old_claim_cannot_overwrite_new_claim_or_add_an_outcome(gate3: Any) -> None:
    job_id = gate3.new_job()
    old, replacement = gate3.worker(), gate3.worker()
    old_claim = old.claim_next()
    assert old_claim is not None
    gate3.expire(job_id)
    assert replacement.recover_expired() == 1
    new_claim = replacement.claim_next()
    assert new_claim is not None
    assert new_claim.claim_token != old_claim.claim_token
    before = gate3.attempts(job_id)
    assert not old.acknowledge(old_claim, old.send_claim(old_claim))
    assert gate3.attempts(job_id) == before
    assert gate3.job(job_id)["claim_token"] == new_claim.claim_token
    assert replacement.acknowledge(new_claim, replacement.send_claim(new_claim))
    assert gate3.job(job_id)["status"] == "succeeded"
    assert gate3.effects() == (1, 1)


def test_slow_http_overlapping_lease_recovery_has_one_receiver_effect(gate3: Any) -> None:
    gate3.settings = gate3.settings.model_copy(update={"delivery_http_timeout_seconds": 2.0})
    job_id = gate3.new_job()
    gate3.receiver.hold_first = True
    old, replacement = gate3.worker(), gate3.worker()
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(old.run_once)
        try:
            assert gate3.receiver.entered.wait(3)
            gate3.expire(job_id)
            assert replacement.run_once()
            assert gate3.job(job_id)["status"] == "succeeded"
            assert gate3.effects() == (1, 1)
        finally:
            gate3.receiver.release.set()
        assert pending.result(timeout=3)
    assert gate3.job(job_id)["status"] == "succeeded"
    outcomes = [a["outcome_code"] for a in gate3.attempts(job_id) if a["kind"] == "outcome"]
    assert outcomes == ["lease_expired", "succeeded"]
    assert gate3.effects() == (1, 1)


def test_crash_after_receiver_commit_redelivers_same_event_without_duplicate_effect(
    gate3: Any,
) -> None:
    job_id = gate3.new_job()
    crash_after_send(gate3)
    before = gate3.job(job_id)
    assert before["status"] == "in_flight"
    assert before["attempt_count"] == 1
    assert gate3.effects() == (1, 1)
    gate3.expire(job_id)
    assert gate3.worker().run_once()
    after = gate3.job(job_id)
    assert after["status"] == "succeeded"
    assert after["event_id"] == before["event_id"]
    assert after["attempt_count"] == 2
    assert gate3.receiver.calls[0][0] == gate3.receiver.calls[1][0]
    assert gate3.effects() == (1, 1)


def test_repeated_crashes_consume_budget_and_replay_keeps_event_id(gate3: Any) -> None:
    job_id = gate3.new_job()
    worker = gate3.worker()
    for number in (1, 2):
        crash_after_send(gate3)
        assert gate3.job(job_id)["attempt_count"] == number
        assert gate3.effects() == (1, 1)
        gate3.expire(job_id)
        assert worker.recover_expired() == 1
    source = gate3.job(job_id)
    assert source["status"] == "dead_letter"
    assert not worker.run_once()
    replayed = gate3.replay(job_id)
    assert replayed.status_code == 201, replayed.text
    new_id = UUID(replayed.json()["id"])
    assert replayed.json()["event_id"] == str(source["event_id"])
    assert replayed.json()["generation"] == 1
    assert worker.run_once()
    assert gate3.job(new_id)["status"] == "succeeded"
    assert gate3.job(job_id)["status"] == "dead_letter"
    assert gate3.effects() == (1, 1)
