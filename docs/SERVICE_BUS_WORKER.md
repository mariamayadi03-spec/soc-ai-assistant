# Azure Service Bus Worker

## Phase 2B, Phase 2D, and Phase 3A boundary

Phase 2B added the transport adapter around the existing queue-independent message processor. Phase 2D composes that adapter with the same authoritative Sentinel, sanitizer, RAG, Ollama, and deterministic validation pipeline used by the live AI dry-run. It does not duplicate or bypass that pipeline.

Real queue access remains fail-closed unless the operator supplies both the `--live-service-bus` command option and `SOC_AI_ENABLE_LIVE_SERVICE_BUS=true`. Phase 3A adds a separately gated advisory-comment write-back path. Dry-run processing remains nonpublishing, while publication requires the CLI and both write-back environment controls described below. In every mode, `actions_executed_by_ai` must be `none`; the worker has no authorization to remediate an incident.

The automatic write-back sequence is:

```text
validated queue message
  -> authorized Sentinel incident
  -> sanitization
  -> RAG
  -> structured AI output
  -> grounding and security gates
  -> duplicate-comment check
  -> advisory comment publication
  -> post-publication verification
  -> idempotency success
  -> Service Bus settlement
```

Publishing the validated advisory comment is an integration action, not autonomous remediation. Blocking an IP, disabling an account, changing incident severity or status, and closing an incident remain prohibited.

## Peek-Lock processing

```text
Peek-Lock receive (one message; prefetch 0)
  -> bounded body collection
  -> strict UTF-8 validation
  -> existing process_dispatch_message function
  -> settlement decision
  -> sanitized transport receipt
  -> resource cleanup
```

The SDK receiver is configured for `PEEK_LOCK`, `max_message_count=1`, and `prefetch_count=0`. Message size is enforced while collecting SDK body chunks, before UTF-8 decoding and JSON parsing. `AutoLockRenewer` is registered before local processing and is closed in a `finally` block. The receiver, client, and credential are also closed after the attempt.

The settlement lifecycle is ordered deliberately: register the message and the same receiver with `AutoLockRenewer`, process the message, persist the processor receipt, persist the idempotency terminal state, settle through that still-open receiver, persist the transport receipt, close the renewer, then close the receiver, client, and credential. Settlement diagnostics contain only stable failure codes, exception class names, lock/receiver booleans, and the attempt count; raw SDK exception messages are excluded.

## Settlement matrix

| Processor result | Settlement action |
|---|---|
| `SUCCEEDED / PASSED`, `COMMENT_PUBLISHED`, or `COMMENT_ALREADY_EXISTS` | Complete |
| `SUCCEEDED / ALREADY_PROCESSED` | Complete |
| `FAILED_RETRYABLE` below maximum delivery attempts | Abandon |
| `FAILED_RETRYABLE` at or above maximum delivery attempts | Dead-letter |
| `FAILED_TERMINAL` | Dead-letter |
| `PROCESSING / ALREADY_IN_PROGRESS` | Abandon |
| Unexpected internal processor exception | Abandon |

A settlement exception is reported only as `SERVICE_BUS_SETTLEMENT_FAILED`. The transport receipt records `settlement_succeeded=false`; it never falsely claims that transport completion succeeded.

Dead-letter calls use Azure Service Bus's built-in dead-letter subqueue. They contain only a stable reason code and the fixed generic description `Message rejected by automated advisory triage policy.` Message bodies and raw exceptions are never placed in dead-letter metadata.

## Idempotency interaction

The adapter does not reimplement dispatch validation or idempotency. It passes bounded UTF-8 bytes to `process_dispatch_message`, which validates the existing `DispatchMessage`, atomically claims its SQLite key, invokes triage, writes the worker receipt, and records the terminal state.

A redelivered key already marked `SUCCEEDED` returns `ALREADY_PROCESSED` and is completed without running triage again. An in-progress key is abandoned. Retryable processor failures remain eligible for redelivery within both the processor attempt bound and transport delivery bound.

Live preview processing uses the separate database `.runtime/worker/live-dryrun/idempotency.sqlite3` by default. A future comment-publishing worker must use a distinct production idempotency database. This separation ensures that a successful nonpublishing preview cannot suppress a later, separately authorized publishing effect for the same incident.

An explicitly supplied `SOC_AI_IDEMPOTENCY_DB_PATH` takes precedence over the live dry-run default and the compatibility setting `SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH`. Configuration is resolved inside the worker entry point immediately before dependency construction; it is not cached at module import. Startup output reports only whether the selected database came from the environment, whether it existed before `IdempotencyStore` initialization, and a 12-character SHA-256 fingerprint of its normalized path. The path itself is never printed.

## Configuration

```text
SOC_AI_SERVICE_BUS_NAMESPACE=<SERVICE_BUS_NAMESPACE>.servicebus.windows.net
SOC_AI_SERVICE_BUS_QUEUE=soc-ai-triage
SOC_AI_SERVICE_BUS_AUTH=azure-cli
SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS=20
SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS=3
SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS=300
SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES=65536
SOC_AI_ENABLE_LIVE_SERVICE_BUS=false
SOC_AI_ENABLE_SENTINEL_WRITEBACK=false
SOC_AI_SENTINEL_WRITEBACK_MODE=disabled
SOC_AI_SENTINEL_COMMENT_MARKER=SOC-AI-TRIAGE-V2
SOC_AI_LIVE_DRYRUN_IDEMPOTENCY_DB_PATH=.runtime/worker/live-dryrun/idempotency.sqlite3
SOC_AI_WORKER_RECEIPT_DIRECTORY=.runtime/worker/live-dryrun/receipts
```

The namespace is a hostname, not a URL. Queue names and numeric bounds are validated before SDK construction. Configuration contains no connection string, SAS key, token, client secret, subscription ID, or tenant ID.

Transport receipts are written atomically below `.runtime/service-bus-worker/receipts/`. They contain only validated routing metadata when available, delivery count, processor state/reason, settlement action/result, safe lock-lifecycle diagnostics, timestamps, and the nonpublication fields. They never contain the namespace, message body, incident evidence, prompt, generated text, retrieved documents, credentials, tokens, or raw exceptions.

Live processor receipts are written to `.runtime/worker/live-dryrun/receipts/<correlation-id>/worker_receipt.json`. Each successful receipt records the incident number, processor state and reason, attempt number, analysis and comment hashes, `sentinel_comment_published=false`, and `actions_executed_by_ai=none`.

Message idempotency and future Sentinel-comment duplicate prevention are separate controls. Only a `SUCCEEDED` row for the dispatch `idempotency_key` in the selected SQLite database produces `ALREADY_PROCESSED`. Existing Sentinel comments do not short-circuit the live analysis pipeline or produce that message-ledger reason code.

Sentinel publication idempotency is independent of the local ledger. After the incident and analytics-rule identity are authoritatively authorized, the publisher derives a stable SHA-256 publication key from the configured marker/version, canonical incident resource UUID, and validated dispatch `idempotency_key`. The resulting publication marker and deterministic comment resource name remain unchanged across redelivery, correlation-ID changes, model wording or hash changes, worker restarts, and replacement SQLite databases. Analysis and rendered-comment hashes remain integrity evidence only; they do not define the duplicate identity.

For backward compatibility, the V2 publisher recognizes an exact legacy `[SOC-AI-TRACE: advisory-v2-<16 lowercase hex characters>]` marker returned by the authorized incident's comment-list endpoint. It reports `COMMENT_ALREADY_EXISTS` and performs no write, rather than adding a migration comment. This compatibility match applies only to the configured V2 marker; a future marker version can intentionally create a separately authorized analysis. A publication marker derived for a different incident does not match the current incident's publication key.

## Authentication and future RBAC

For local development, `SOC_AI_SERVICE_BUS_AUTH=azure-cli` selects `AzureCliCredential`. Phase 2D real dry-run execution requires this authentication mode. Future approved deployment uses `managed-identity`, which selects `ManagedIdentityCredential`. Connection strings and SAS authentication are not supported.

Future least-privilege assignments are:

- Local worker identity: `Azure Service Bus Data Receiver`, scoped to the one triage queue.
- PB-03 managed identity: `Azure Service Bus Data Sender`, scoped to the same queue.
- Neither runtime identity receives `Azure Service Bus Data Owner`.

These assignments are documented prerequisites only; Phase 2B creates no role assignment.

## CLI authorization contract

| Operation | Required CLI options | Required environment | Result |
|---|---|---|---|
| Configuration check | `--check-config` | Valid Service Bus and write-back configuration | Validates configuration only; performs no network operation. |
| Offline fixture | `--dry-run --once --test-mode` | None of the production Azure, Sentinel, Ollama, or write-back variables | Uses only local fakes and never publishes. |
| Live dry-run | `--dry-run --once --live-service-bus` | `SOC_AI_ENABLE_LIVE_SERVICE_BUS=true`; write-back mode may be `disabled` or an explicitly enabled `dry-run` | Receives at most one message and never publishes. |
| Advisory publication | `--once --live-service-bus --publish-comment` | `SOC_AI_ENABLE_LIVE_SERVICE_BUS=true`, `SOC_AI_ENABLE_SENTINEL_WRITEBACK=true`, and `SOC_AI_SENTINEL_WRITEBACK_MODE=publish` | May publish only after all authorization, validation, duplicate, and verification gates pass. |

The worker fails closed for contradictory authorization, including `--dry-run` with `--publish-comment`, `--publish-comment` without the live Service Bus option, publication while write-back is disabled, configured publish mode without `--publish-comment`, and any publication request in `--test-mode`.

## Offline verification

Configuration validation performs no SDK load or network call:

```powershell
$env:SOC_AI_SERVICE_BUS_NAMESPACE="synthetic.servicebus.windows.net"
& ".\.venv\Scripts\python.exe" src\run_service_bus_worker.py --check-config
```

Successful configuration checking prints only the configured write-back mode, write-back enabled boolean, authentication mode name, queue name, and configuration-valid status. It does not construct credentials or connect to Service Bus, Sentinel, or Ollama, and it does not print subscription IDs, tokens, endpoints, connection strings, or credentials.

The deterministic offline worker command is:

```powershell
$env:SOC_AI_SERVICE_BUS_NAMESPACE="synthetic.servicebus.windows.net"
& ".\.venv\Scripts\python.exe" src\run_service_bus_worker.py --dry-run --once --test-mode
```

The explicitly authorized one-message nonpublishing connectivity command is:

```powershell
$env:SOC_AI_ENABLE_LIVE_SERVICE_BUS="true"
$env:SOC_AI_SERVICE_BUS_AUTH="azure-cli"
& ".\.venv\Scripts\python.exe" src\run_service_bus_worker.py --dry-run --once --live-service-bus
```

All other required `SOC_AI_*` live dry-run settings must already be present in the environment. If the queue is empty, the command exits successfully with `[READY] NO_MESSAGE_AVAILABLE` and creates no processing receipt. Do not combine `--test-mode` with `--live-service-bus`. Live publication must not be attempted until its separate operational approval is granted.
