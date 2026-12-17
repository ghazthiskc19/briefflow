# Architecture

BriefFlow is a FastAPI backend for content-brief requests. Requesters submit briefs, coordinators assign designers, and designers deliver immutable design versions. A requester may request a revision or approve the latest result. PostgreSQL owns the workflow state, audit history, idempotency responses, and delivery queue.

This document describes the implementation. Execution results belong in the linked evidence, not in the diagrams. See [the demo guide](demo-guide.md) for a runnable scenario and [the interview walkthrough](interview-walkthrough.md) for source navigation.

## Context and process layout

```mermaid
flowchart LR
    People[Requester / coordinator / designer]
    Client[HTTP client or demo CLI]
    subgraph Local[Local Compose runtime]
        OIDC[Keycloak process]
        API[FastAPI process]
        Worker[Delivery worker process]
        Receiver[HTTPS receiver process]
        subgraph PG[PostgreSQL process]
            Business[(public schema: requests, audit, outbox, deliveries)]
            Receipts[(receiver schema: receipts and effect counter)]
        end
        Provision[One-shot provision process]
    end
    People --> Client
    Client -->|Obtain access token| OIDC
    Client -->|Bearer token + command headers| API
    API -->|Discovery / JWKS| OIDC
    API -->|briefflow_api role| Business
    Worker -->|briefflow_worker role: claim and acknowledge| Business
    Worker -->|Signed exact bytes over verified TLS| Receiver
    Receiver -->|briefflow_receiver role| Receipts
    Provision -->|Role provisioning and migrations| PG
    Provision -->|Account mappings| Business
```

The receiver is an example downstream consumer with its own database role and schema. It shares a PostgreSQL process in this deployment; it does not read the business schema. Keycloak uses its own development-file volume, not the BriefFlow business database. The setup process provisions credentials and certificates before runtime startup. Runtime processes do not run migrations.

The business module has one command interface, `Lifecycle.execute(...)`, and a read interface for detail. Its implementation owns authorization, locking, state transitions, audit, outbox writes, and the stored HTTP result. The HTTP adapter handles transport rules without duplicating those transaction rules. `RequestQueries` owns permission-filtered lists/history; `DeliveryAdmin` owns coordinator delivery inspection and replay. `Worker` and the receiver use separate transaction scopes because HTTP delivery cannot share a database commit with the sender.

## Command transaction

The example below is `POST /v1/requests/{id}/submit`. Create and draft replacement use the same transaction owner but do not emit an outbox event.

```mermaid
sequenceDiagram
    participant C as Client
    participant H as HTTP adapter
    participant V as TokenVerifier
    participant L as Lifecycle
    participant DB as PostgreSQL
    C->>H: Bearer token, Idempotency-Key, If-Match, JSON
    H->>H: Bound raw body
    H->>V: verify(token)
    Note over V: Cached keys or bounded discovery/JWKS refresh<br/>No business transaction is open
    V-->>H: VerifiedIdentity(issuer, subject)
    H->>H: Parse command headers and JSON
    H->>L: execute(identity, submit, body, key, version, target)
    L->>DB: BEGIN; resolve current active account
    L->>DB: Shared account advisory locks; visible request FOR UPDATE
    L->>L: Check current role
    L->>DB: Reserve idempotency key, or load committed result
    alt Authorized identical retry
        DB-->>L: Original status, body bytes, and headers
    else New command
        L->>L: Check version, transition, and complete brief
        L->>DB: Update request; append audit, event, pending delivery
        L->>DB: Store response bytes, status, ETag in idempotency record
    end
    L->>DB: COMMIT on transaction-context exit
    L-->>H: MutationResult
    H-->>C: Stored response bytes and headers
```

Source order matters: the envelope collects body bytes first; the route verifies identity before parsing command headers/JSON. `normalize_body` runs before opening the transaction. Inside it, `resolve_actor` obtains shared transaction-level advisory locks in sorted order, including assignment targets when applicable. `load_request` applies visibility in SQL before locking the row. The account is re-read after locking, so an inactive or unavailable account cannot use a previously valid token to mutate data.

The idempotency scope is `(actor_id, command, target_scope, key)`. Its fingerprint includes the normalized body and expected version. Under `READ COMMITTED`, a conflicting insert waits for the winner; the following statement can then read that committed result. Current visibility and command-role authorization are checked before a cached response is returned.

| Input or state | Outcome |
| --- | --- |
| Same scoped key, same normalized input and original version, still authorized | Original success status, bytes, ETag, and Location where present; no second mutation |
| Same scoped key with different input or expected version | `409 idempotency_conflict` |
| New key with stale `If-Match` | `412 version_conflict` |
| Missing `If-Match` on an existing resource | `428 precondition_required` |
| Valid identity without current request visibility | `404 not_found`, including cached retries |
| Visible request but role cannot issue that command | `403 forbidden` |
| Invalid transition | `409 invalid_transition` |

Each accepted command increments the aggregate version and appends an audit record. Deliveries append a numbered design version; revision/approval audit entries refer to the latest delivered version. The brief freezes after submission. Completed and cancelled requests are terminal. Any failure before commit rolls back the business writes, audit, outbox, delivery, and idempotency reservation together. A lost HTTP response after commit can therefore be retried without repeating the accepted command.

## Delivery leases and receiver deduplication

`Worker.claim_next` claims one due job with `FOR UPDATE SKIP LOCKED`. The claim transaction increments the attempt count, records a claim event, and stores a new UUID claim token and lease deadline. It commits before `send_claim` starts HTTP. Multiple worker processes can skip each other's locked rows; the current bootstrap runs one sequential loop per worker process and does not provide global event ordering.

`acknowledge` locks the delivery again. It accepts an outcome only while the row is `in_flight`, the token still matches, and the database clock is before the lease deadline. This fencing prevents an expired or replaced worker from overwriting current delivery state. It cannot undo an HTTP effect that already reached the receiver.

| Failure point | Stored outcome and recovery |
| --- | --- |
| Business transaction aborts | No committed event or delivery exists |
| Worker dies after claiming but before sending | Lease expires; `recover_expired` records `lease_expired` and schedules retry or dead-letter |
| Receiver commits, then worker dies before acknowledgement | The next attempt may send the same event again; receiver deduplication suppresses a second effect |
| HTTP timeout, network failure, `408`, `429`, or `5xx` | Retry while the generation has budget; otherwise dead-letter |
| Other non-`2xx` response, including redirects | Permanent failure; dead-letter |
| Stale worker returns after lease expiry/replacement | Acknowledgement returns false and makes no state change |

The worker sends immutable `outbox_events.payload_bytes`. `sign_headers` authenticates `timestamp + "." + raw_body` with HMAC-SHA256. The event-ID header must equal the event ID inside the authenticated body. TLS verifies the configured receiver certificate using the generated development CA. Redirects and environment proxies are disabled; response bodies are not consumed.

The receiver verifies signature, freshness, and payload shape before opening a transaction. A unique receipt keyed by event ID and an example effect-counter increment commit together. An identical authenticated repeat returns `200` with `duplicate`; different authenticated bytes under the same event ID return `409 payload_conflict`. The effect guarantee applies to this transactional receiver implementation, not to arbitrary downstream systems.

`DeliveryAdmin.replay` requires a coordinator, reason, idempotency key, and current delivery ETag. An event-scoped advisory lock serializes replay; only the latest dead-letter generation is eligible. One transaction increments the source version, creates a fresh pending generation with reset attempt budget, appends the replay audit, and stores the response. The event ID and payload bytes remain unchanged. Transport remains at-least-once, with bounded retries and no unconditional eventual-delivery guarantee.

## Current resource limits

These are source defaults and generated Compose settings, not throughput measurements. There is no custom application thread-pool size in the repository.

| Resource | Current setting | Source |
| --- | --- | --- |
| API / receiver server concurrency | Uvicorn `limit_concurrency=40` per process; no multiworker count configured | `bootstrap.py:91–140` |
| PostgreSQL pool | API 5 connections; worker 2; receiver 2; `max_overflow=0` per engine | `scripts/dev.py:316–347`, `bootstrap.py:25–32`, `receiver.py:233–244`, `db.py` |
| Pool / connection wait | Pool 1 s; PostgreSQL connection timeout 3 s | `config.py`, `db.py` |
| Database statements and locks | Lock timeout 500 ms; statement timeout 2,000 ms; idle-in-transaction timeout 3,000 ms; isolation `READ COMMITTED` | `config.py`, `db.py` |
| Sessions | `autobegin=False`, `expire_on_commit=False`; each operation opens/begins/closes its own Session | `db.py`, transaction owners |
| Worker scheduling | One claim per `run_once`; default idle poll 0.5 s; lease 30 s; at most 6 attempts per generation | `worker.py`, `config.py` |
| Retry scheduling | Full jitter, base 5 s, cap 300 s; valid `Retry-After` respected up to cap | `delivery/policy.py`, `config.py` |
| Webhook HTTP | Each HTTPX phase timeout at most 10 s; this is not a total request deadline | `worker.py`, `config.py` |
| OIDC fetches | Serialized refresh; HTTPX connection limit 1; phase timeout 2 s; document cap 65,536 bytes; at most 16 JWKS candidates | `identity/__init__.py`, `config.py` |
| OIDC cache | Key TTL 300 s; refresh cooldown 2 s; clock leeway 5 s; expired keys are not used as fallback | `identity/__init__.py`, `config.py` |
| Incoming bodies | API 65,536 bytes, brief snapshot 32,768 bytes, JSON depth 8; receiver 4,096 bytes | `app.py`, `requests/brief.py`, `requests/transport.py`, `receiver.py` |
| Read pages | Default 20, range 1–100; descending `(created_at, id)` keyset cursor bound to its query/resource | Request and delivery query modules |
| Shutdown | Uvicorn grace 35 s; Compose stop grace 45 s | `bootstrap.py`, `compose.yaml` |

Synchronous route functions run blocking SQLAlchemy/psycopg and HTTPX work in FastAPI's thread pool. A shared Engine and session factory are safe process-level objects; an individual Session is never shared between requests or threads. The async middleware only collects bounded bytes and emits the HTTP envelope. A server concurrency limit is not a database pool size or a throughput guarantee. Since HTTPX timeouts apply per phase, the lease is not a proof that a send has finished before expiry; fencing and receiver deduplication handle that ambiguity.

## Trust and operational scope

`TokenVerifier.verify` accepts RS256 Keycloak access tokens with the configured canonical issuer, audience, allowed `azp`, expiry, subject, and Bearer type. It returns only `(issuer, subject)`. Application roles and active status come from `accounts` on each operation; JWT role claims do not grant workflow permissions. PostgreSQL login roles are a separate least-privilege mechanism for processes, not end-user roles.

The API cannot edit immutable audit/event history, the worker cannot edit event payloads, and the receiver has no business-schema access. Only provisioning/migration credentials perform setup DDL. Runtime containers use an unprivileged UID, read-only root filesystem, dropped capabilities, and bounded temporary storage. Generated credentials, JWTs, TLS keys, raw payloads, and raw logs remain private under ignored `.local/`.

The runtime uses loopback-only published ports and a development Keycloak deployment. Human Authorization Code + PKCE sign-in, public deployment, organizational adoption, production impact, GitHub publication, and a hosted Actions result are not established by this implementation or by the local demo. Existing Gate 4 reports remain separate historical evidence.
