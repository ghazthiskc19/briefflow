# Demo Guide

Run commands from the repository root with the frozen dependency environment. This guide describes expected observations; it does not claim that a Gate 5 run has passed. Use the actual output and its source revision when presenting results. [Architecture](architecture.md) explains the implementation; [interview walkthrough](interview-walkthrough.md) supports a separate human explanation.

## Runtime selection and privacy

Use an already healthy, generated **isolated** runtime profile. Pass its existing `.local/runtime.json` explicitly, with the matching `state.json` in the same `.local` directory. The verified Gate 4 isolated port set is PostgreSQL `25432`, Keycloak `28080`, API `28000`, and HTTPS receiver `28090`; a dedicated generated Gate 5 profile may use its own accepted isolated ports.

The demo validates the canonical loopback database/URLs, project, ports, and matching state before mutations. It rejects the protected legacy project and legacy ports `15432`, `18080`, `18000`, and `18090`. The default config path is `.local/runtime.json`; the main checkout's legacy profile is not a demo target. Do not edit state to bypass validation or reset an existing runtime.

The main scenario uses real API routes and issuer tokens. It creates uniquely labelled demo requests and leaves that business history intact. It does not stop the Compose worker, reset queues, or mutate main business data with SQL. Recovery probes use an owned temporary database, a local TLS receiver, and child workers; they do not alter the background runtime queue. Keep the selected runtime available throughout the run. An unhealthy dependency is a failed prerequisite, not permission to switch to the legacy runtime.

**Keep private:** `.local/`, runtime/state files, passwords, JWTs, HTTP client environments, TLS keys, raw response bodies, and unreviewed logs. Do not display generated configuration or token responses in a recording. Public evidence is restricted to sanitized facts, IDs, counts, statuses, and command output checked for actual credentials. URLs and business content can also be sensitive; do not replace fixtures with personal or organizational data.

## Canonical scenario

Replace the config placeholder with the approved existing file. Do not include literal angle brackets in a shell command.

```text
uv run --frozen python scripts/demo.py --config <isolated-checkout>/.local/runtime.json --output evidence/gate5/demo.json
```

The CLI emits sanitized JSONL steps. A success artifact must only be accepted when the complete run succeeds; a partial transcript or earlier success line is not a complete pass. If the command exits nonzero, preserve the sanitized failure/previous steps and inspect private diagnostics without publishing credentials. Do not describe unexecuted later cases as passed.

Expected observations:

| Scenario | Evidence to inspect after execution |
| --- | --- |
| Workflow | Draft, submit, assign, reassign, start, deliver, revision, second delivery, and requester approval reach the expected states |
| Access | Previous designer loses access after reassignment; coordinator cannot approve for the requester |
| Retry contract | An identical authorized retry returns original bytes/headers without a second audit/event; changed input under the same key conflicts |
| Version race | Two concurrent draft replacements with fresh keys and the same old ETag produce one accepted command and one 412 |
| Transport retry | A real transient receiver failure/outage is followed by retry and success in the owned fixture |
| Crash recovery | Child-worker exit occurs after receiver commit and before acknowledgement; receipt/effect remain singular |
| Dead-letter and replay | Expired claims exhaust the fixture's bounded attempt budget; coordinator replay creates a new generation with unchanged event ID/bytes |
| Receiver deduplication | Replay succeeds without a second effect for the original event |

Recovery uses a scaled, at-most-two-attempt test configuration to keep failure probes bounded. Those fixture settings do not change default runtime worker settings. Inspect actual per-case output rather than assuming every expected row ran.

## Terminal recording

To record an actual run instead of invoking the canonical command separately:

```text
uv run --frozen python scripts/record_demo.py --config <isolated-checkout>/.local/runtime.json --output-dir evidence/gate5
```

The wrapper runs the real demo child and timestamps its structured stdout. A nonzero exit or any stderr prevents publication of the recording. It produces `demo.cast` in asciicast v2 format, an offline `demo-player.html` with playback controls, and `demo.json` from the child. This is a terminal-output recording, not a screen video, synthetic typing session, or proof of human narration. Do not present it as a recording of manual API interaction.

The wrapper refuses to overwrite existing artifacts. Choose a new directory beneath `evidence/` for a rerun, such as `evidence/gate5/rerun-1`; keep the matching JSON, cast, and player together. Do not run the canonical command first into the same directory and then expect the recording wrapper to replace it. Presence of a player or cast alone does not establish a successful demo; review the child exit status and corresponding JSON.

## OpenAPI and HTTP collection

Export the schema offline from the real application routes:

```text
uv run --frozen python scripts/export_api.py
```

This writes `api/openapi.json` without starting a server or obtaining tokens. `--check` compares the committed schema with the generated schema without writing it. Schema export does not execute the requests or establish runtime health.

For manual requests, explicitly opt into a private environment export against the same approved runtime:

```text
uv run --frozen python scripts/export_api.py --private-http-env --config <isolated-checkout>/.local/runtime.json
```

This obtains real issuer tokens and writes only ignored `.local/http-client.private.env.json`. It rejects the legacy/mismatched profile before network access. Tokens are short-lived; regenerate and reload them after expiry rather than pasting a JWT into the collection.

Open [`api/briefflow.http`](../api/briefflow.http) in VS Code REST Client. REST Client does **not** automatically load the generated private JSON file:

1. Copy its top-level `gate5` object's contents into VS Code **User** settings at `rest-client.environmentVariables.gate5`. Do not use repository/workspace settings, Settings Sync, or screenshots containing the values.
2. Select `gate5` using **REST Client: Switch Environment**.
3. Run the named requests in the collection's documented order. Response references carry IDs and ETags; fresh commands require fresh idempotency keys. Deliberate retries must retain their original key, body, and ETag.
4. Check actual HTTP status, ETag, and response content against the documented expectation. The collection uses native request/response references, not an automatic JavaScript assertion runner. Do not claim collection-wide execution from opening the file.
5. Remove private token values from User settings when finished. Clear response panes and recordings before sharing the editor.

The environment supplies `baseUrl`, requester/other-requester/designer/coordinator tokens, and designer account IDs. Requests must not contain hardcoded bearer tokens or credentials. An expired-token 401 is not the intended permission-denied scenario; reload tokens before interpreting it.

## Evidence and presentation limits

Expected recording artifacts are `demo.json`, `demo.cast`, and `demo-player.html` under the selected evidence directory. Report only the scenarios actually recorded, with the run's real source metadata. Existing `evidence/gate4/` is historical acceptance evidence; do not overwrite it or add its overlapping test counts to another gate.

Review all public artifacts for secrets and fixture content before sharing. Private configuration, raw Docker logs, and captured token responses are not evidence attachments. A generated file without a completed run is not a pass, and a terminal recording does not establish the candidate's independent understanding.

GitHub repository creation, push, and hosted Actions execution are explicitly deferred. A workflow file and local checks do not constitute hosted CI success. Human Authorization Code + PKCE sign-in is also outside this demo: obtaining local fixture tokens from the real issuer does not prove an interactive browser login. No production deployment, organizational adoption, or production impact is claimed.
