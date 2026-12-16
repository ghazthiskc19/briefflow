"""Real TCP delivery, bounded retry, role isolation, and concurrent claims."""

import json
import socket
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

pytestmark = pytest.mark.integration


def test_real_receiver_accepts_signed_exact_outbox_bytes(gate3: Any) -> None:
    job_id = gate3.new_job()
    worker = gate3.worker()
    assert worker.run_once()
    row = gate3.job(job_id)
    assert row["status"] == "succeeded"
    assert row["attempt_count"] == 1
    assert row["lease_until"] is None and row["claim_token"] is None
    assert gate3.effects() == (1, 1)
    attempts = gate3.attempts(job_id)
    assert [(a["kind"], a["outcome_code"]) for a in attempts] == [
        ("claim", None),
        ("outcome", "succeeded"),
    ]
    body, headers = gate3.receiver.calls[0]
    payload = json.loads(body)
    assert payload["event_id"] == str(row["event_id"])
    assert b"X-BriefFlow" not in body
    assert b"Registration is open" not in body
    normalized_headers = dict(headers)
    assert normalized_headers[b"x-briefflow-signature"].startswith(b"v1=")
    with gate3.admin.connect() as con:
        stored = con.execute(
            text("SELECT payload_bytes FROM outbox_events WHERE id=:id"), {"id": row["event_id"]}
        ).scalar_one()
    assert body == bytes(stored)
    assert not worker.run_once()


@pytest.mark.parametrize("status", [408, 429, 500, 503])
def test_retryable_http_status_eventually_succeeds(gate3: Any, status: int) -> None:
    job_id = gate3.new_job()
    gate3.receiver.statuses = [status]
    worker = gate3.worker()
    assert worker.run_once()
    failed = gate3.job(job_id)
    assert failed["status"] == "retry"
    assert failed["last_http_status"] == status
    assert failed["last_error_code"] == "http_retryable"
    assert worker.run_once()
    assert gate3.job(job_id)["status"] == "succeeded"
    assert gate3.job(job_id)["attempt_count"] == 2
    assert gate3.effects() == (1, 1)


@pytest.mark.parametrize("status", [301, 302, 400, 401, 403, 404, 422])
def test_permanent_errors_dead_letter_without_following_redirects(gate3: Any, status: int) -> None:
    job_id = gate3.new_job()
    gate3.receiver.statuses = [status]
    gate3.receiver.redirect_location = gate3.receiver.url + "?redirected=1"
    worker = gate3.worker()
    assert worker.run_once()
    row = gate3.job(job_id)
    assert row["status"] == "dead_letter"
    assert row["last_http_status"] == status
    assert row["last_error_code"] == "http_permanent"
    assert row["attempt_count"] == 1
    assert len(gate3.receiver.calls) == 1
    assert gate3.effects() == (0, 0)
    assert not worker.run_once()


def test_six_failed_claims_exhaust_budget(gate3: Any) -> None:
    gate3.settings = gate3.settings.model_copy(update={"delivery_max_attempts": 6})
    job_id = gate3.new_job()
    gate3.receiver.statuses = [500] * 6
    worker = gate3.worker()
    for number in range(1, 7):
        assert worker.run_once()
        row = gate3.job(job_id)
        assert row["attempt_count"] == number
        assert row["status"] == ("retry" if number < 6 else "dead_letter")
    assert not worker.run_once()
    assert len(gate3.attempts(job_id)) == 12
    assert gate3.effects() == (0, 0)


def test_retry_after_is_bounded_and_no_early_claim_occurs(gate3: Any) -> None:
    gate3.settings = gate3.settings.model_copy(update={"delivery_backoff_cap_seconds": 0.2})
    job_id = gate3.new_job()
    gate3.receiver.statuses = [429]
    gate3.receiver.retry_after = "99999999999999999999999"
    worker = gate3.worker()
    assert worker.run_once()
    row = gate3.job(job_id)
    assert (row["available_at"] - row["updated_at"]).total_seconds() == 0.2
    # A larger controlled due timestamp avoids depending on test execution speed.
    with gate3.admin.begin() as con:
        con.execute(
            text(
                "UPDATE notification_deliveries SET available_at=clock_timestamp()+interval '1 hour' WHERE id=:id"
            ),
            {"id": job_id},
        )
    assert worker.claim_next() is None
    gate3.due(job_id)
    assert worker.run_once()
    assert gate3.job(job_id)["status"] == "succeeded"


def test_connection_failure_is_retryable_without_receiver_effect(gate3: Any) -> None:
    # Close an accepted TCP connection before response headers: deterministic
    # protocol failure, unlike OS-dependent connect-refused versus timeout.
    with socket.socket() as unavailable, ThreadPoolExecutor(max_workers=1) as pool:
        unavailable.bind(("127.0.0.1", 0))
        unavailable.listen(1)
        unavailable.settimeout(3)

        def abort_connection() -> None:
            connection, _ = unavailable.accept()
            with connection:
                connection.recv(4096)

        closed = pool.submit(abort_connection)
        gate3.settings = gate3.settings.model_copy(
            update={
                "webhook_url": f"http://127.0.0.1:{unavailable.getsockname()[1]}/webhooks/briefflow",
                "delivery_http_timeout_seconds": 2.0,
            }
        )
        job_id = gate3.new_job()
        assert gate3.worker().run_once()
        closed.result(timeout=3)
    row = gate3.job(job_id)
    assert row["status"] == "retry"
    assert row["last_error_code"] == "network_error"
    assert gate3.effects() == (0, 0)


def test_timeout_can_be_retried_without_duplicate_effect(gate3: Any) -> None:
    gate3.settings = gate3.settings.model_copy(update={"delivery_http_timeout_seconds": 0.2})
    job_id = gate3.new_job()
    gate3.receiver.hold_first = True
    worker = gate3.worker()
    try:
        assert worker.run_once()
        assert gate3.receiver.entered.is_set()
        assert gate3.job(job_id)["status"] == "retry"
        assert gate3.job(job_id)["last_error_code"] == "timeout"
        assert gate3.effects() == (0, 0)
    finally:
        gate3.receiver.release.set()
    # Recovery uses a non-fault-injected I/O budget, not a cold-connection race.
    gate3.settings = gate3.settings.model_copy(update={"delivery_http_timeout_seconds": 2.0})
    assert gate3.worker().run_once()
    assert gate3.job(job_id)["status"] == "succeeded"
    assert gate3.effects() == (1, 1)


def test_http_delivery_does_not_hold_a_database_row_lock(gate3: Any) -> None:
    gate3.settings = gate3.settings.model_copy(update={"delivery_http_timeout_seconds": 2.0})
    job_id = gate3.new_job()
    gate3.receiver.hold_first = True
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(gate3.worker().run_once)
        try:
            assert gate3.receiver.entered.wait(3)
            with gate3.admin.begin() as con:
                assert (
                    con.execute(
                        text(
                            "SELECT id FROM notification_deliveries WHERE id=:id FOR UPDATE NOWAIT"
                        ),
                        {"id": job_id},
                    ).scalar_one()
                    == job_id
                )
        finally:
            gate3.receiver.release.set()
        assert pending.result(timeout=3)
    assert gate3.job(job_id)["status"] == "succeeded"


def test_skip_locked_claim_ignores_a_locked_candidate(gate3: Any) -> None:
    first, second = gate3.new_job(), gate3.new_job()
    worker = gate3.worker()
    with gate3.admin.begin() as con:
        con.execute(
            text("SELECT id FROM notification_deliveries WHERE id=:id FOR UPDATE"), {"id": first}
        )
        claim = worker.claim_next()
        assert claim is not None and claim.delivery_id == second
    assert worker.acknowledge(claim, worker.send_claim(claim))
    assert worker.run_once()
    assert gate3.effects() == (2, 2)


def test_two_real_worker_processes_deliver_distinct_jobs(gate3: Any) -> None:
    first, second = gate3.new_job(), gate3.new_job()
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: gate3.once_process(), range(2)))
    assert all(result.returncode == 0 for result in results), "A real worker process failed"
    assert all('"processed": true' in result.stdout for result in results)
    assert gate3.job(first)["status"] == gate3.job(second)["status"] == "succeeded"
    assert gate3.effects() == (2, 2)
    assert len(gate3.attempts(first)) == len(gate3.attempts(second)) == 2


@pytest.mark.parametrize(
    "role,statement",
    [
        ("worker_database_url", "UPDATE outbox_events SET event_type='submit' WHERE false"),
        ("worker_database_url", "UPDATE request_audit SET command='create' WHERE false"),
        ("worker_database_url", "SELECT * FROM accounts"),
        ("worker_database_url", "SELECT * FROM receiver.receiver_receipts"),
        ("receiver_database_url", "SELECT * FROM public.requests"),
        ("receiver_database_url", "DELETE FROM receiver.receiver_receipts WHERE false"),
        ("receiver_database_url", "CREATE TABLE receiver.should_not_exist(id int)"),
        ("database_url", "UPDATE delivery_attempt_events SET outcome_code='succeeded' WHERE false"),
        (
            "worker_database_url",
            "UPDATE delivery_attempt_events SET outcome_code='succeeded' WHERE false",
        ),
    ],
)
def test_runtime_roles_cannot_cross_boundaries_or_rewrite_history(
    gate3: Any, role: str, statement: str
) -> None:
    engine = create_engine(getattr(gate3.settings, role), hide_parameters=True)
    try:
        with pytest.raises(DBAPIError) as caught, engine.begin() as con:
            con.execute(text(statement))
        assert getattr(caught.value.orig, "sqlstate", None) == "42501"
    finally:
        engine.dispose()
