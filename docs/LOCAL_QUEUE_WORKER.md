# Local Queue Worker Core

## Phase 2A scope

Phase 2A provides the local, queue-independent processing core that a later Azure Service Bus receiver will call. It does not connect to Service Bus, settle messages, modify Sentinel, publish comments, or expose a local endpoint.

The processor accepts untrusted JSON bytes or text and follows this sequence:

```text
strict DispatchMessage validation
  -> atomic SQLite claim
  -> PROCESSING state
  -> injected live-triage dependency
  -> security-gate and nonpublication checks
  -> sanitized receipt persisted atomically
  -> terminal ledger state
```

The dispatch notification remains routing and correlation data only. It is not authoritative security evidence. The injected production triage dependency is responsible for retrieving the incident and related alerts from Sentinel and enforcing the existing authorization, sanitization, grounding, and advisory-only controls. `execution_from_triage_result()` converts the existing `TriageOrchestrator` result to the minimal processor outcome without retaining generated text.

## State and duplicate policy

The operational states are `RECEIVED`, `CLAIMED`, `PROCESSING`, `SUCCEEDED`, `FAILED_RETRYABLE`, and `FAILED_TERMINAL`.

- A new key is inserted as `CLAIMED` in a `BEGIN IMMEDIATE` transaction. The idempotency key is the table primary key, so only one concurrent claimant can own it.
- `CLAIMED` and `PROCESSING` return `ALREADY_IN_PROGRESS` without calling triage.
- `SUCCEEDED` returns `ALREADY_PROCESSED` permanently.
- `FAILED_RETRYABLE` can be claimed again until `SOC_AI_MAX_PROCESSING_ATTEMPTS` is reached.
- `FAILED_TERMINAL` is never retried automatically.
- Exhausted retryable work is converted to terminal `MAX_PROCESSING_ATTEMPTS_EXCEEDED`.

Success is not recorded until the sanitized receipt has been written. A receipt failure produces `FAILED_RETRYABLE`; it can never produce `SUCCEEDED`.

## Local state and configuration

The defaults are:

```text
SOC_AI_IDEMPOTENCY_DB_PATH=.runtime/worker/idempotency.sqlite3
SOC_AI_MAX_PROCESSING_ATTEMPTS=3
```

The database path must resolve to an ignored directory inside the repository and use the `.sqlite3` suffix. The attempt limit must be an integer from 1 through 10. Configuration is read only from the process environment; no dotenv file is read or created.

The SQLite ledger contains only the idempotency key, correlation ID, incident number, state, attempt count, timestamps, safe reason code, and optional analysis/comment hashes. It contains no incident evidence, prompt, model output, retrieved text, raw exception, credential, token, subscription ID, or tenant ID.

Receipts are written atomically to:

```text
.runtime/worker/receipts/<correlation-id>/worker_receipt.json
```

The receipt is the strict `ProcessingResult` model and records `sentinel_comment_published=false` and `actions_executed_by_ai=none`.

## Failure policy

Invalid JSON and dispatch-contract failures are terminal and occur before the triage dependency is called. Invalid values are not echoed, hashed, logged, or persisted.

Temporary Sentinel access failures, Ollama unavailability, model invocation timeouts, SQLite locks, and temporary receipt filesystem failures are retryable. Authorization, sanitization, prompt-injection, structured-output, grounding, and autonomous-action failures are terminal. Dependency exceptions carry only a stable reason code and retry classification; raw messages are discarded.

## Local CLI

Phase 2A refuses to run without `--dry-run`:

```powershell
& ".\.venv\Scripts\python.exe" src\run_message_processor.py --message-file tests\fixtures\synthetic_dispatch_message.json --dry-run
```

The production live-triage dependency is deliberately not assembled by this phase, so that command fails closed with `LIVE_TRIAGE_DEPENDENCY_NOT_CONFIGURED`. The deterministic offline smoke path requires the explicit hidden test boundary and performs no Azure, Sentinel, Ollama, or network operation:

```powershell
& ".\.venv\Scripts\python.exe" src\run_message_processor.py --message-file tests\fixtures\synthetic_dispatch_message.json --dry-run --test-mode --reset-test-state
```

`--reset-test-state` is rejected unless `--test-mode` is also supplied. It clears only rows in the configured local SQLite ledger. It never deletes Azure or Sentinel data.

## Transport boundary

`process_dispatch_message(raw_message, dependencies)` has no Service Bus import and performs no settlement operation. A later phase may add a receiver that passes the locked message body into this function and translates the returned state into complete, abandon, or dead-letter behavior. That later transport must not bypass the idempotency or receipt ordering implemented here.
