# Azure Service Bus Worker

## Phase 2B boundary

Phase 2B adds a transport adapter around the existing queue-independent message processor. Live Service Bus connectivity remains disabled. The executable receive path uses explicit offline test mode with fake Service Bus, credential, lock-renewal, and triage dependencies.

The worker remains nonpublishing: `sentinel_comment_published` must be `false` and `actions_executed_by_ai` must be `none`. This phase does not create Azure resources, change PB-03, mutate incidents, or publish Sentinel comments.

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

## Settlement matrix

| Processor result | Settlement action |
|---|---|
| `SUCCEEDED / PASSED` | Complete |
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

## Configuration

```text
SOC_AI_SERVICE_BUS_NAMESPACE=<SERVICE_BUS_NAMESPACE>.servicebus.windows.net
SOC_AI_SERVICE_BUS_QUEUE=soc-ai-triage
SOC_AI_SERVICE_BUS_AUTH=azure-cli
SOC_AI_SERVICE_BUS_MAX_WAIT_SECONDS=20
SOC_AI_SERVICE_BUS_MAX_DELIVERY_ATTEMPTS=3
SOC_AI_SERVICE_BUS_LOCK_RENEWAL_SECONDS=300
SOC_AI_SERVICE_BUS_MAX_MESSAGE_BYTES=65536
```

The namespace is a hostname, not a URL. Queue names and numeric bounds are validated before SDK construction. Configuration contains no connection string, SAS key, token, client secret, subscription ID, or tenant ID.

Transport receipts are written atomically below `.runtime/service-bus-worker/receipts/`. They contain only validated routing metadata when available, delivery count, processor state/reason, settlement action/result, timestamps, and the nonpublication fields. They never contain the namespace, message body, incident evidence, prompt, generated text, retrieved documents, credentials, tokens, or raw exceptions.

## Authentication and future RBAC

For local development, `SOC_AI_SERVICE_BUS_AUTH=azure-cli` selects `AzureCliCredential`. Future approved deployment uses `managed-identity`, which selects `ManagedIdentityCredential`. Connection strings and SAS authentication are not supported.

Future least-privilege assignments are:

- Local worker identity: `Azure Service Bus Data Receiver`, scoped to the one triage queue.
- PB-03 managed identity: `Azure Service Bus Data Sender`, scoped to the same queue.
- Neither runtime identity receives `Azure Service Bus Data Owner`.

These assignments are documented prerequisites only; Phase 2B creates no role assignment.

## Offline verification

Configuration validation performs no SDK load or network call:

```powershell
$env:SOC_AI_SERVICE_BUS_NAMESPACE="synthetic.servicebus.windows.net"
& ".\.venv\Scripts\python.exe" src\run_service_bus_worker.py --dry-run --check-config
```

The deterministic offline worker command is:

```powershell
$env:SOC_AI_SERVICE_BUS_NAMESPACE="synthetic.servicebus.windows.net"
& ".\.venv\Scripts\python.exe" src\run_service_bus_worker.py --dry-run --once --test-mode
```

Without `--dry-run`, the CLI refuses execution. Without hidden `--test-mode`, live namespace connectivity is refused as `LIVE_SERVICE_BUS_DISABLED` during Phase 2B.
