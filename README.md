# BriefFlow

Content brief workflow backend built with Python, FastAPI, and PostgreSQL.

Gates 1–4 implement real OIDC authentication, the complete brief workflow, permission-filtered queries, signed webhook delivery with recovery/replay, and a reproducible container runtime. Fresh-checkout acceptance passed locally using the same verification runner configured for CI. Remote publication and hosted GitHub Actions are deferred; no hosted-CI result, organizational adoption, or production readiness is claimed.

## Prerequisites

- Python 3.12, uv 0.13.5, Git, Docker Desktop with Linux containers, and Docker Compose v2.
- Run commands from the repository root. The application setup and verification commands work from PowerShell; Bash is not required on the host.
- Default local ports: PostgreSQL 15432, Keycloak 18080, API 18000, HTTPS receiver 18090.

## Local runtime

```text
uv sync --frozen
uv run --frozen python scripts/dev.py setup
uv run --frozen python scripts/dev.py up
```

Setup generates credentials and a private development CA under ignored `.local/`, starts the dependencies, and completes one-shot role provisioning, migrations, and account fixtures. Runtime containers start only after provisioning succeeds. API, worker, and receiver receive separate credentials; they do not run migrations themselves.

Do not share or commit `.local/`. Repeated setup preserves existing business data, credentials, and certificates. The persisted project and ports are immutable; use a separate checkout for another environment. Container images use pinned digests, and Python dependencies use `uv.lock`.

- Swagger UI: http://127.0.0.1:18000/docs
- OpenAPI: http://127.0.0.1:18000/openapi.json
- API readiness: http://127.0.0.1:18000/health/ready
- Receiver readiness: https://127.0.0.1:18090/health/ready, verified with `.local/certs/ca.pem`

The canonical issuer remains `http://localhost:18080/realms/briefflow`. Containers fetch discovery/JWKS through an explicit private backchannel while still validating the exact canonical issuer, audience, client, and algorithm. Receiver traffic uses HTTPS and the generated CA; certificate verification is not disabled.

```text
uv run --frozen python scripts/dev.py status
uv run --frozen python scripts/dev.py stop worker
uv run --frozen python scripts/dev.py restart
uv run --frozen python scripts/dev.py logs api --output .local/api.log
uv run --frozen python scripts/dev.py down
```

`down` retains volumes. Runtime restarts do not repeat provisioning. Logs stay private until checked for credentials and request content. Do not run the old host-mode API or receiver on ports already occupied by Compose.

Runtime containers use an unprivileged UID, a read-only root filesystem, dropped capabilities, and a bounded writable `/tmp`. Only the receiver gets its TLS leaf key; the CA private key is never mounted into runtime containers. Worker readiness requires a recent heartbeat and its database schema; receiver readiness checks only its own schema and counter, without broadening access to the business schema.

## Recruiter demo

[Open the recorded demo](evidence/gate5/demo-player.html) locally in a browser, or play [the asciicast recording](evidence/gate5/demo.cast). This is actual timestamped CLI output, not a screen video or proof of manual interaction. [The result](evidence/gate5/demo.json) records the successful run.

The demo reached approval with two design versions, checked current authorization and idempotent retries, and produced one accepted edit and one stale-version conflict over concurrent TCP requests. In an owned disposable database, two workers terminated after receiver commit; lease recovery exhausted the attempt budget, coordinator replay succeeded, and that event still had one receiver effect. A distinct event demonstrated HTTP 500 followed by successful retry.

```text
uv run --frozen python scripts/demo.py --config PATH_TO_ISOLATED_CHECKOUT/.local/runtime.json --output evidence/gate5/rerun/demo.json
uv run --frozen python scripts/export_api.py --check
```

The demo refuses the legacy runtime and never resets business data. See [demo setup and HTTP collection instructions](docs/demo-guide.md), [architecture and transaction diagrams](docs/architecture.md), [the HTTP collection](api/briefflow.http), and [interview walkthrough](docs/interview-walkthrough.md). The OpenAPI artifact is exported from actual application routes.

Gate 5 checks passed: 65 targeted unit tests without skips, Ruff, mypy, deterministic OpenAPI comparison, and the real recorded CLI. HTTP collection manual execution, the candidate's independent explanation, and the requirement-change exercise are not established by the recording. GitHub publication and hosted Actions remain deferred.

## HTTP contract

- `POST /v1/requests`: create a draft with `{ "brief": {} }`.
- `PATCH /v1/requests/{id}/brief`: replace the complete draft brief.
- `POST /v1/requests/{id}/submit`: validate and submit with `{}`.
- `GET /v1/requests` and `GET /v1/requests/{id}`: current permission-filtered summaries and detail.
- `POST /v1/requests/{id}/assign`: coordinator assigns an active `designer_id`.
- `POST /v1/requests/{id}/reassign`: coordinator changes the designer before work starts; requires `designer_id` and `reason`.
- `POST /v1/requests/{id}/start`: assigned designer starts work or a revision.
- `POST /v1/requests/{id}/deliveries`: assigned designer submits `result_urls` and `notes`, creating an immutable numbered result.
- `POST /v1/requests/{id}/revisions`: requester asks for a revision with `notes`.
- `POST /v1/requests/{id}/approve`: requester approves the latest result.
- `POST /v1/requests/{id}/cancel`: requester cancels a draft/submitted request; coordinator can cancel any nonterminal request. Requires `reason`.
- `GET /v1/requests/{id}/history`: bounded audit pages with the associated design version.
- `GET /v1/notification-deliveries` and `GET /v1/notification-deliveries/{id}`: coordinator-only metadata and attempt history.
- `POST /v1/notification-deliveries/{id}/replay`: coordinator-only replay of the latest dead-letter generation, with a required `reason`.

Business endpoints require a real bearer access token. Mutations require `Idempotency-Key`; mutations of an existing resource also require its exact quoted ETag in `If-Match`. Identical retries return the original status, bytes, Location, and ETag only after current authorization. Different input with the same key returns 409; a new key with a stale version returns 412.

Create/edit append audit and idempotency records without events. Other accepted lifecycle commands atomically store one outbox event and pending delivery. Brief/result URLs are references and are never fetched. Briefs freeze after submit; revisions append design versions. Completed/cancelled requests are terminal. Designers lose access after reassignment; coordinators cannot approve or deliver on another actor's behalf.

Lists/history use descending `(created_at, id)` cursors, with limits from 1 to 100 and a default of 20. Cursors bind the filter or resource and confer no permission. Invalid cursors return 400; unknown or repeated query parameters return 422.

## Delivery semantics

Workers claim one job with `FOR UPDATE SKIP LOCKED`, commit, then send HTTP outside the database transaction. Defaults: a 30-second lease, up to six attempts per generation, full-jitter backoff with a five-second base and 300-second cap. HTTPX phase timeouts are at most ten seconds, not a total elapsed-time deadline. Expired claims consume the attempt budget; expired or replaced tokens cannot acknowledge outcomes.

Redirects and environment proxies are disabled. Workers send the exact stored bytes with `X-BriefFlow-Event-ID`, `X-BriefFlow-Timestamp`, and `X-BriefFlow-Signature: v1=<HMAC-SHA256>`. The signed message is the timestamp, a period, and the raw body. The receiver enforces a five-minute freshness window and a 4,096-byte body limit.

A receipt and its example effect counter commit in one receiver transaction. Identical repeated events return success without another effect; different authenticated bytes with the same event ID return 409. Replay preserves the event ID and payload, creates a new generation, and atomically records the coordinator, reason, and idempotency response. Transport is at-least-once; bounded retries do not guarantee eventual delivery or exactly-once transport.

## Verification

Use a **new checkout with no `.local` state** for the shared acceptance runner:

```text
uv sync --frozen
uv run --frozen python scripts/verify.py --setup
```

The runner uses an isolated project and ports 25432/28080/28000/28090, refuses the protected legacy profile, and runs the same command sequence as `.github/workflows/ci.yml`. Custom project/ports can be supplied on initial setup. Existing profiles cannot be changed. Checks run sequentially: lint/types, unit tests, core integration, delivery integration, runtime integration, and container operations smoke. Workers are stopped before host tests inspect queued notifications.

Integration tests use actual PostgreSQL and Keycloak. Gate 3/4 failure probes create owned temporary databases and never reset application data. Receiver and TLS tests use real TCP. Recovery tests terminate child workers after receiver commit and before acknowledgement. Failure hooks are constructor-only; there is no public failure endpoint or authentication bypass.

Public reports are allowlisted under `evidence/gate4/`: version/commit metadata, check summaries, sanitized JUnit, and runtime outcomes. Failure diagnostics are private under `.local/verification/`; parameter values, captured output, environment files, and raw Docker logs are not uploaded as CI artifacts.

[Gate 4 local acceptance](evidence/gate4/manifest.json) passed from committed source `84db73a02383047d9e44f52ac62fed59edd5f396`: **526 tests (308 unit, 218 integration)**, Ruff, mypy on 23 source files, and eight runtime operations checks. The checkout began without `.local`, `.venv`, or existing volumes for its isolated project. Frozen installation, role provisioning, migrations, fixture setup, and the complete shared runner succeeded.

Reports: [check summary](evidence/gate4/summary.json), [environment/commit metadata](evidence/gate4/metadata.json), [runtime operations](evidence/gate4/runtime.json), [JUnit groups](evidence/gate4/junit/), and [actual container Swagger UI](evidence/gate4/swagger-ui.webp). Runtime checks cover HTTPS recovery after receiver outage, graceful shutdown, persisted data, unchanged provisioning identity, role isolation, and scans of actual secrets/input markers across six services' logs.

Historical [Gate 1](evidence/gate1/manifest.json), [Gate 2](evidence/gate2/manifest.json), and [Gate 3](evidence/gate3/manifest.json) test counts overlap these regressions and must not be added. Windows host verification and Linux containers were observed; the Ubuntu-hosted Actions workflow has not been executed. No GitHub repository was created or pushed.

Starlette currently warns that its legacy HTTPX TestClient integration is deprecated. Human PKCE sign-in, organizational use, production impact, and the candidate's independent understanding are not established by these tests.

## Code walkthrough

- `src/briefflow/app.py`: HTTP envelope, errors, wiring, readiness.
- `src/briefflow/identity/`: bounded discovery/JWKS cache and token verification.
- `src/briefflow/requests/`: strict commands, access control, transactions, cursors, history.
- `src/briefflow/delivery/`: worker, signing, retry policy, monitoring, replay.
- `src/briefflow/receiver.py`: bounded authentication and transactional receipt/effect deduplication.
- `src/briefflow/bootstrap.py` and `healthcheck.py`: process lifecycle, TLS, shutdown, readiness.
- `scripts/dev.py`, `provision.py`, `local_tls.py`: private setup and container orchestration.
- `scripts/verify.py` and `runtime_smoke.py`: shared checks and operations acceptance.
- `migrations/`: versioned schema and least-privilege grants.

Each operation owns and closes its Session. External HTTP never runs inside a business transaction. Runtime grants prevent DDL and edits to immutable audit/event history. Credentials and payloads must not appear in public logs or evidence.
