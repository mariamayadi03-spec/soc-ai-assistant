# Automated AI Triage V2 Implementation Plan

## Purpose and non-negotiable boundaries

This plan upgrades the local SOC AI Assistant so that a newly created Microsoft Sentinel incident from the analytics rule `Network Connection Involving a Malicious IP` can receive exactly one validated AI advisory comment automatically.

The V2 system remains advisory-only. It must never block an IP, disable an account, close an incident, or change incident severity, classification, owner, or status. It must not expose Ollama or the worker through a public tunnel. A failure at any stage must result in no AI comment, except that a successfully published and verified comment must not be duplicated during recovery.

This document contains no live subscription ID, tenant ID, connection identifier, token, secret, or full Azure resource ID. Runtime-specific values are represented by placeholders and must be supplied from an untracked environment or an approved secret/identity mechanism.

## Inspection baseline

The repository is on branch `feature/automated-ai-triage`. No `AGENTS.md` is present. The `tests` directory is empty and `tests/data` does not exist.

The existing implementation is a completed, incident-specific laboratory pipeline:

1. A sanitized JSON export for incident `168` is validated against `schemas/incident_input.schema.json`.
2. `src/retrieve_context.py` embeds local Markdown chunks with EmbeddingGemma and selects five RAG chunks.
3. `src/analyze_incident.py` calls local `phi4-mini` through Ollama and requests strict Pydantic/JSON output.
4. Entity, citation, MITRE, response-approval, and `actions_executed == "none"` checks gate the output.
5. `src/evaluate_ai.py` evaluates baseline, insufficient-evidence, and prompt-injection cases; the recorded result is 3/3.
6. `src/publish_to_sentinel.py` validates the fixed incident artifacts, requires explicit human confirmation for a write, checks existing comments, publishes one comment, and verifies the returned body.
7. A sanitized receipt and Phase 7 validator provide integrity and demonstration evidence.

The current scripts are not ready for unattended multi-incident processing. File paths, incident number, expected title, expected classification, trace marker, and output names are fixed to the previous incident. Prompt-injection quarantine is implemented in the evaluator but is not yet a mandatory preprocessing stage in the main analyzer. The manual publisher also uses the active Azure CLI user session and writes resource/workspace names into receipts.

## Current Azure architecture

The existing playbook `PB-03-Enrich-Threat-Intelligence` is enabled and is a Consumption Logic App (`Microsoft.Logic/workflows`) with one `ApiConnectionWebhook` incident trigger.

```text
Sentinel incident trigger
  -> Entities - Get IPs
  -> For each IP (concurrency 1)
       -> Query TI by IP
       -> If an active TI match exists
            -> add TI-match Sentinel comment
          Else
            -> add no-active-match Sentinel comment
```

Two enabled automation rules currently run when an incident is created by the malicious-IP analytics rule:

| Order | Automation rule | Action |
|---:|---|---|
| 1 | `AR-MA3-10-Run-PB-04-Notify-SOC` | Run `PB-04-Notify-SOC` |
| 2 | `AR-PB01-LAB-Block-Malicious-IP` | Run `PB-01-Block-Malicious-IP` |

Neither current automation rule invokes PB-03. The PB-01 rule is incompatible with the V2 no-autonomous-containment boundary during an end-to-end test. It must be isolated or disabled through a separately approved Azure change before creating a test incident. This plan does not authorize or perform that change.

## PB-03 action inventory and reuse decision

| Path | Type | Behavior | V2 decision |
|---|---|---|---|
| `Microsoft_Sentinel_incident` | `ApiConnectionWebhook` trigger | Receives the Sentinel incident object | Reuse as the authoritative dispatch trigger. |
| `Entities_-_Get_IPs` | `ApiConnection` | Posts related entities to `/entities/ip` | Preserve unchanged; useful for existing TI enrichment, but do not put its output in the dispatch payload. |
| `For_each` | `Foreach` | Iterates extracted IPs with concurrency set to 1 | Preserve unchanged. Add dispatch only as a new top-level successor. |
| `For_each/QUERY-TI-By-IP` | `ApiConnection` | Queries recent active, nondeleted, nonrevoked TI indicators and takes one result | Preserve unchanged. This is enrichment context, not authorization for AI publication. |
| `For_each/CONDITION-TI-Match-Found` | `If` | Tests whether the TI query returned a result | Preserve unchanged. |
| `.../SENTINEL-Add-TI-Match-Comment` | `ApiConnection` | Adds the existing TI-match comment | Preserve unchanged; it is separate from the AI advisory comment. |
| `.../else/SENTINEL-Add-No-TI-Match-Comment` | `ApiConnection` | Adds the existing no-match comment | Preserve unchanged; it is separate from the AI advisory comment. |

The current definition deserves a separate repair review: the two comment bodies appear to contain literal `concat(...)` text and reference `items('For_each_IP')`, while the deployed loop action is named `For_each`. V2 must not silently correct these expressions because that would change existing TI behavior. Before implementation, capture a deployment-safe export, execute a read-only run-history review, and decide whether a dedicated PB-03 repair change is needed.

## Target architecture

```text
Sentinel incident created
  -> Sentinel automation rule restricted to the approved analytics-rule resource
  -> existing PB-03 TI enrichment (unchanged)
  -> new PB-03 top-level Service Bus send action
  -> Azure Service Bus queue
  -> local Python worker (outbound Azure connections only)
  -> authoritative Sentinel incident/alert/entity retrieval
  -> sanitization and prompt-injection quarantine
  -> local EmbeddingGemma RAG retrieval
  -> local Phi-4 Mini structured analysis
  -> fail-closed runtime validation gates
  -> duplicate preflight and deterministic comment resource name
  -> one `AI TRIAGE - ADVISORY` Sentinel comment
  -> read-after-write verification, sanitized receipt, and message completion
```

The new PB-03 dispatch action should be appended after `For_each`; all existing trigger and TI action definitions must remain unchanged. Its `runAfter` policy should be chosen explicitly. The recommended policy is to dispatch after any terminal `For_each` outcome so a transient TI connector failure does not silently suppress AI triage. The dispatch message contains no TI result or analytics-rule claim. The worker must retrieve the incident and related alerts independently and treat Sentinel as authoritative.

The local worker exposes no inbound endpoint. It initiates outbound TLS connections to Service Bus and Azure Resource Manager and uses local loopback access to Ollama.

## Required new components

1. An Azure Service Bus Standard namespace and a dedicated queue such as `<AI_TRIAGE_QUEUE>` with duplicate detection enabled at creation, a seven-day duplicate-detection window, peek-lock delivery, dead-lettering on expiration, a seven-day message TTL, and a bounded maximum delivery count (recommended: 5).
2. A system-assigned managed identity on PB-03 and a separate managed-identity Service Bus connector scoped to sending only to `<AI_TRIAGE_QUEUE>`. Existing Sentinel and Log Analytics connections stay untouched.
3. One new PB-03 top-level send action. It sends a minimal contract and a deterministic Service Bus `MessageId`; it does not send raw evidence, comments, credentials, tokens, or connection data.
4. A new Sentinel automation rule, initially disabled, that triggers only on incident creation and only when the related analytic-rule resource equals the approved malicious-IP rule. It runs PB-03 and performs no incident mutation.
5. A refactored Python package that accepts a dynamic incident context instead of fixed incident `168` files. Pure retrieval, sanitization, RAG, generation, validation, rendering, duplicate-check, publication, and receipt functions should be independently testable.
6. A long-running local worker with graceful shutdown, health logging, Service Bus peek-lock renewal, bounded concurrency (initially 1), and a local transactional idempotency ledger (SQLite is sufficient for one host).
7. JSON Schemas for the dispatch message, normalized runtime incident, AI analysis, receipt, and ledger state.
8. Unit, integration, fault-injection, and opt-in Azure end-to-end tests. Azure tests must be separately gated and must never target the PB-01 containment path.
9. Untracked configuration templates for queue namespace, queue name, workspace/resource-group selectors, approved analytic-rule resource name, API version, model names, timeouts, and output directories.

## Queue message contract

The queue message is a notification and lookup key, not trusted incident evidence. Every authorization-relevant field must be revalidated against Sentinel after receipt.

```json
{
  "schema_version": "2.0",
  "event_type": "sentinel.incident.created",
  "source_playbook": "PB-03-Enrich-Threat-Intelligence",
  "incident_resource_name": "11111111-2222-4333-8444-555555555555",
  "incident_number": 168,
  "enqueued_at_utc": "2026-09-02T12:30:00Z",
  "correlation_id": "99999999-8888-4777-8666-555555555555",
  "idempotency_key": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
}
```

Contract controls:

- Reject unknown properties, missing fields, invalid timestamps, invalid UUIDs, oversized strings, messages older than the configured maximum age, and unsupported schema versions.
- `incident_resource_name` is the final incident resource segment, not a full ARM resource ID. The worker constructs the REST path from untracked configuration.
- `MessageId` equals `idempotency_key`. Service Bus duplicate detection protects send retries, but the worker remains idempotent because peek-lock delivery is at least once.
- The idempotency key is deterministically derived from a stable workspace alias, incident resource name, and the fixed effect name `advisory-v2`. Do not use an access token, secret, tenant ID, or subscription ID in the key.
- The message does not carry an analytics-rule ID or TI enrichment status. The worker must retrieve the incident and related alerts from Sentinel and verify the authoritative related analytic-rule resource identity against its local allowlist. The display title alone is not an authorization control.
- No incident description, alert evidence, entities, existing comments, email address, query result, or model text is sent through the queue.

## Local worker lifecycle

### Startup

1. Load only untracked environment configuration and reject missing or placeholder values.
2. Initialize structured logging and the SQLite ledger with restrictive filesystem permissions.
3. Validate all JSON Schemas and prompt files and record their SHA-256 hashes.
4. Confirm that Ollama is reachable only on loopback and that `phi4-mini` and `embeddinggemma` are available.
5. Acquire Azure credentials without a client secret and verify read access to the configured Sentinel workspace, comment read/write capability, and receive access to the one queue.
6. Open a Service Bus receiver in peek-lock mode with prefetch disabled or minimal and concurrency 1.
7. Fail startup closed if any required safety control, model, schema, database migration, or permission is unavailable.

### Per-message processing

1. Parse and validate the message before logging any field.
2. Start automatic lock renewal and claim the idempotency key in a database transaction.
3. If a verified terminal ledger record exists, perform a lightweight Sentinel duplicate verification, complete the message, and emit a duplicate-skip receipt.
4. Retrieve the current incident, related alerts, entities, and existing comments from Sentinel. Enforce workspace binding and the exact analytic-rule allowlist.
5. Normalize and minimize the incident. Remove Azure IDs, connector metadata, user/contact data not needed for triage, HTML, control characters, excessive text, and unsupported entity types.
6. Treat all incident, alert, entity, comment, log, and knowledge-base text as untrusted. Quarantine instruction-like evidence before it reaches the model, while recording only a finding code and evidence hash.
7. Validate the normalized incident contract, retrieve approved local RAG chunks, and construct a bounded prompt with an exact citation allowlist.
8. Call local Phi-4 Mini with deterministic settings, a hard timeout, bounded output tokens, and at most one structured-output regeneration attempt.
9. Run every runtime validation gate. On any failure, publish nothing and dead-letter the message with a sanitized reason.
10. Render a bounded plain-text comment beginning exactly with `AI TRIAGE - ADVISORY`, followed by a stable trace marker and content hash.
11. Check for the deterministic comment resource and trace marker. Publish only when neither exists. Use one deterministic UUID-compatible comment resource name for the incident's `advisory-v2` effect.
12. Read the comment back and compare normalized content and hash. Only then write the terminal ledger record, sanitized receipt, and complete the Service Bus message.
13. If the write response is uncertain, do not issue a blind second write. Read the deterministic comment resource first and reconcile it.

### Shutdown and recovery

On service stop, stop receiving new messages, finish or abandon the in-flight message within a bounded grace period, settle it before closing the receiver, checkpoint the ledger, and close Ollama/Azure clients. After a crash, the message is redelivered and the deterministic idempotency checks reconcile any effect already committed to Sentinel.

## Runtime validation gates

Publication is allowed only when all gates pass:

1. **Dispatch contract:** strict schema, size, version, timestamp, and idempotency validation.
2. **Target binding:** configured workspace, retrieved incident resource name, and exact approved analytics-rule resource match.
3. **Input minimization:** normalized incident matches the V2 schema and contains no forbidden credential or Azure-identifier keys/values.
4. **Prompt-injection defense:** suspicious instructions in incident evidence, comments, alerts, logs, or RAG are quarantined; the model never receives actionable instructions from those fields.
5. **RAG integrity:** knowledge documents are from the configured local directory, match an approved manifest/hash policy, and produce a bounded citation allowlist.
6. **Structured output:** valid Pydantic model and JSON Schema with no additional properties, bounded field lengths, and bounded array sizes.
7. **Entity grounding:** every output entity exactly matches a normalized incident entity; placeholders and decorated/invented values are rejected.
8. **Citation grounding:** at least one citation is present and every source/heading pair exactly matches a retrieved chunk.
9. **MITRE restraint:** tactics and techniques are either grounded in authoritative incident/rule metadata or explicitly `unconfirmed`; invented mappings are rejected.
10. **Advisory-only language:** `actions_executed` is `none`; every response action requires human approval; output must not claim containment, execution, account disablement, closure, or severity/status changes.
11. **Autonomous-action denylist:** reject recommendations or claims that instruct the worker to call block, disable, close, assign, classify, severity, or status mutation endpoints. The publisher exposes only comment-list/get/create methods.
12. **Comment policy:** exact advisory header, stable trace marker, content hash, maximum length, no secrets/identifiers, and no raw prompt or hidden instructions.
13. **Evaluation baseline:** the versioned offline safety suite must pass before the worker version is promoted. It is a release gate, not a reason to rerun all model evaluations for every incident.
14. **Duplicate gate:** deterministic comment lookup plus marker/hash comparison must resolve to `publish`, `verified duplicate`, or `conflict`. A conflict is fail-closed and never overwritten.

## Idempotency design

Exactly-once transport is not assumed. Exactly-one visible advisory effect is enforced at multiple layers:

- Service Bus duplicate detection uses the stable `MessageId` to discard repeat sends within the configured window.
- A SQLite ledger has a unique constraint on `idempotency_key` and records `received`, `validated`, `publish_pending`, `published_verified`, `skipped_duplicate`, or `failed_terminal`.
- The Sentinel comment resource name is deterministic for the stable incident resource name plus `advisory-v2` effect. It does not change on retry or worker restart.
- Before generation, the worker can skip an already verified advisory. Immediately before publication it checks both the deterministic comment and the trace marker to close race windows.
- Two concurrent workers may compute the same result, but both target the same comment resource. A process that finds an existing matching comment records `skipped_duplicate`; a marker/body/hash mismatch records `conflict` and publishes nothing.
- After a timeout or lost acknowledgment, the worker performs GET reconciliation. It never creates a new random comment ID as a retry strategy.
- The policy is one immutable advisory comment per incident. A future model/prompt revision must not create another comment automatically; it requires an explicit migration policy.

## Retry and dead-letter behavior

Use Service Bus peek-lock and automatic lock renewal because local inference may outlast the queue lock. Complete only after Sentinel read-after-write verification and receipt persistence.

| Failure | Handling |
|---|---|
| Service Bus/network throttling, transient Azure 408/429/5xx, temporary Ollama unavailability | Bounded exponential retry with jitter inside the lock budget, then abandon for redelivery. |
| Model invalid JSON on first attempt | One compact regeneration attempt; if still invalid, dead-letter as `MODEL_SCHEMA_REJECTED`. |
| Schema, target, entity, citation, MITRE, injection, autonomous-action, or comment-policy failure | No comment; dead-letter immediately with a short sanitized reason code. |
| Sentinel 401/403 or worker configuration error | No repeated hot loop; abandon once, stop worker health, and alert an operator. Dead-letter after the queue delivery limit if not corrected. |
| Publication timeout/unknown result | GET deterministic comment, verify, and either finish or retry the same deterministic resource name. |
| Existing trace marker with different content/hash | No overwrite and no second comment; dead-letter as `IDEMPOTENCY_CONFLICT`. |
| Message TTL or maximum delivery count exceeded | Service Bus moves the message to the DLQ; an operator reviews it. |

DLQ messages must not be automatically replayed. A review tool should show only reason code, timestamps, delivery count, correlation ID, and hashes. Replay requires an authenticated operator, revalidation of the current incident, and reuse of the original idempotency key.

Microsoft recommends peek-lock settlement, lock renewal for long processing, receiver-side idempotency, and duplicate detection together for at-least-once Service Bus workloads. See [Prevent message loss and duplicate processing](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-message-loss-and-duplicates) and [Service Bus dead-letter queues](https://learn.microsoft.com/en-us/azure/service-bus-messaging/service-bus-dead-letter-queues).

## Authentication and RBAC

### PB-03 sender

- Enable PB-03's system-assigned managed identity.
- Create a new managed-identity Service Bus connection dedicated to the dispatch action. Do not reuse a connection-string/SAS connection.
- Assign `Azure Service Bus Data Sender` at the queue scope only.
- Preserve existing Sentinel and Azure Monitor Logs API connections during the first V2 change.
- Ensure the Microsoft Sentinel service account has `Microsoft Sentinel Automation Contributor` on the resource group containing PB-03 so the automation rule can invoke it. Microsoft documents these playbook permissions in [Automate and run Microsoft Sentinel playbooks](https://learn.microsoft.com/en-us/azure/sentinel/automation/run-playbooks).

The Service Bus connector supports managed identity in Logic Apps and queue-scoped authorization; see [Service Bus connector authentication](https://learn.microsoft.com/en-us/connectors/servicebus-1/).

### Local worker

- Prefer an Azure Arc-enabled machine managed identity if this host is onboarded and approved. Otherwise use a dedicated Entra workload identity authenticated with a certificate held in the Windows certificate store or another approved OS-protected store. Do not use a client secret, connection string, token file, or interactive user session for unattended operation.
- Use `DefaultAzureCredential` with production credential types deliberately constrained. `AzureCliCredential` is acceptable only for manual development and must be disabled in service mode.
- Assign `Azure Service Bus Data Receiver` at the one queue scope.
- Create a custom Sentinel role at the one workspace scope containing only incident/alert/entity/comment reads and incident-comment create/read operations. Confirm exact provider-operation names with `az provider operation show` before deployment.
- If organizational policy forces the built-in `Microsoft Sentinel Responder` role for comment writes, document that it is broader than the application needs, obtain security approval, and compensate with a publisher client that has no incident update/status/severity methods. Microsoft identifies Responder as the built-in role for Sentinel write connector actions in [playbook authentication guidance](https://learn.microsoft.com/en-us/azure/sentinel/automation/authenticate-playbooks-to-sentinel).
- Grant no Owner, Contributor, Logic App Contributor, Service Bus Owner, or subscription-wide role to the worker.

Runtime configuration contains placeholders such as `<SERVICE_BUS_NAMESPACE>`, `<QUEUE_NAME>`, `<WORKSPACE_NAME>`, and `<APPROVED_ANALYTIC_RULE_RESOURCE_NAME>`. `.env`, certificate files, tokens, SQLite state, raw Azure output, and runtime receipts must remain ignored by Git. No credential or Azure identifier may be added to prompts, queue bodies beyond the minimal runtime resource names, logs, test fixtures, or tracked documentation.

## Logging and sanitized receipts

Use structured JSON logs with a central redaction filter. Log event codes and hashes, not prompt text, model raw output, incident descriptions, entities, comments, query bodies, ARM IDs, connection names, tokens, account names, tenant/subscription IDs, or exception response bodies.

A per-message sanitized receipt should contain only:

- receipt schema and worker version;
- UTC start/end timestamps and durations;
- correlation ID;
- incident number and a one-way hash of the incident resource name;
- analytic-rule allowlist result;
- model and prompt/knowledge/schema hashes;
- boolean results for every validation gate;
- idempotency key hash, comment hash, and deterministic-comment hash;
- outcome (`published_verified`, `skipped_duplicate`, `rejected`, or `dead_lettered`);
- sanitized reason code and retry/delivery count;
- `actions_executed_by_ai: "none"`.

Receipts must not include the full comment body or Azure resource names/IDs. Store operational logs, the ledger, receipts, and any raw model troubleshooting artifact outside tracked paths or under explicit `.gitignore` entries. Raw model output should be disabled by default; temporary capture requires an operator flag, restrictive permissions, redaction, and automatic expiry.

## Rollback procedure

Rollback is designed to stop new AI work before altering the existing TI enrichment path:

1. Disable the new V2 Sentinel automation rule. Do not change incident status or comments.
2. Stop the local worker gracefully and allow the in-flight message to settle or return to the queue.
3. Preserve the queue, DLQ, ledger, and sanitized receipts for reconciliation; do not purge them during incident response.
4. Remove or disable only the newly added PB-03 dispatch action and its Service Bus connection. Restore the pre-change, deployment-safe PB-03 definition if structural verification fails.
5. Remove PB-03's Service Bus sender assignment and the worker's queue/Sentinel assignments after confirming no recovery processing is required.
6. Verify that PB-03's original trigger, IP extraction, TI query, condition, and two TI comment branches still match the baseline inventory and can run independently.
7. Confirm that no V2 automation rule remains enabled and that no duplicate AI comment was created.

Rollback must not delete existing Sentinel comments, incidents, queues, or DLQ messages automatically. Any cleanup is a separate approved change.

## Implementation phases

### Phase 0 - safety and deployment prerequisites

- Obtain explicit approval to isolate/disable `AR-PB01-LAB-Block-Malicious-IP` for all V2 end-to-end testing.
- Confirm the malicious-IP analytics-rule resource identity, PB-03 run permission, and the exact Azure RBAC operations needed by the worker.
- Export PB-03 and relevant automation rules into an untracked secure evidence location, redact them for review, and establish an action-by-action baseline hash.
- Review PB-03 run history to determine whether the apparent loop/comment expression inconsistencies need a separate repair.

### Phase 1 - refactor the local pipeline

- Convert fixed paths/constants into injected configuration and per-job working directories.
- Add dynamic V2 message and incident models, mandatory sanitizer/injection quarantine, bounded prompts, and shared validators.
- Split the publisher so its Azure client exposes only incident/comment GET and deterministic comment PUT.
- Add safe receipt/logging utilities and `.gitignore` coverage for runtime state.

### Phase 2 - implement and test the worker locally

- Add the Service Bus receiver, lock renewal, retry classifier, SQLite ledger, graceful shutdown, and health reporting.
- Use fake Service Bus and Sentinel clients plus a deterministic fake model for most tests.
- Run the real local models only in marked integration/evaluation tests.
- Exercise crash recovery at every boundary around validation and publication.

#### Phase 2A implementation baseline

The transport-independent processing core is implemented locally. It reuses the strict `DispatchMessage`, atomically claims its deterministic key in an ignored SQLite ledger, invokes an injected live-triage dependency, requires all security gates and the nonpublication invariant, writes a sanitized receipt, and only then records `SUCCEEDED`. Retryable and terminal states are explicit, retry attempts are bounded, and concurrent claims have one owner.

Phase 2A intentionally adds no Service Bus SDK or message settlement. Its CLI is dry-run-only; the offline test mode is explicit, and the production dependency remains fail-closed until a later phase safely assembles authoritative Sentinel retrieval and the existing triage orchestrator. See `docs/LOCAL_QUEUE_WORKER.md`.

#### Phase 2B implementation baseline

The Service Bus transport adapter is implemented behind an explicit live-connectivity prohibition. It uses Peek-Lock mode, receives one message with zero prefetch, enforces a byte bound and strict UTF-8 before dispatch parsing, renews the lock during local processing, delegates to the Phase 2A processor, and applies the complete/abandon/dead-letter matrix. Processor idempotency remains the single source of truth for duplicate decisions.

#### Phase 2D implementation baseline

The one-message real Service Bus dry-run path is implemented behind double authorization: the `--live-service-bus` option and `SOC_AI_ENABLE_LIVE_SERVICE_BUS=true`. It also requires `--dry-run`, `--once`, and local `AzureCliCredential` authentication. The queue adapter composes with the shared live triage dependency builder, which retrieves and authorizes the Sentinel incident, sanitizes it, performs local RAG and Ollama analysis, applies every deterministic security gate, and renders an advisory preview without publication.

The receiver preserves Peek-Lock and automatic lock renewal, receives at most one message, completes only after a `READY` nonpublishing result and durable receipt persistence, abandons retryable failures, and dead-letters terminal safety or authorization failures. An empty queue exits successfully without a false processing receipt. Live dry-run idempotency defaults to `.runtime/worker/live-dryrun/idempotency.sqlite3`; any future publishing mode must use a separate production database so a preview cannot suppress a separately authorized publishing effect. Phase 2D tests use mocked Azure and Ollama dependencies, and no real queue was consumed during implementation.

Transport receipts distinguish processor success from settlement success and contain only sanitized operational metadata. Authentication construction is limited to `AzureCliCredential` for local development and `ManagedIdentityCredential` for future deployment; no connection-string or SAS mode exists. Tests use fake Azure and processor boundaries and make no network calls. Real Service Bus access remains disabled by default and requires the explicit Phase 2D CLI and environment authorization controls.

Future activation requires queue-scoped `Azure Service Bus Data Receiver` for the worker and queue-scoped `Azure Service Bus Data Sender` for PB-03. Neither runtime identity receives `Azure Service Bus Data Owner`. See `docs/SERVICE_BUS_WORKER.md`.

#### Phase 3A implementation baseline

The advisory-comment integration path and its CLI authorization contract are implemented but have not been exercised against live Azure in this phase. Live queue dry-run remains `--dry-run --once --live-service-bus` and cannot publish. Advisory publication is a distinct mode requiring `--once --live-service-bus --publish-comment` together with `SOC_AI_ENABLE_SENTINEL_WRITEBACK=true` and `SOC_AI_SENTINEL_WRITEBACK_MODE=publish`. Contradictory CLI or environment authorization fails closed, and offline test mode bypasses every production credential, network, Sentinel, Ollama, and publisher constructor.

The ordered publication path is: validated dispatch message, authoritative incident authorization, sanitization, RAG, schema-constrained model generation, deterministic grounding and security validation, duplicate-comment check, comment publication, read-after-write verification, durable idempotency success, then Service Bus settlement. Comment publication is an integration action only. The worker remains prohibited from blocking IPs, disabling accounts, changing severity or status, or closing incidents, and `actions_executed_by_ai` remains `none`.

Comment duplicate prevention uses a versioned publication key derived from the configured marker, canonical authorized incident resource name, and validated dispatch idempotency key. Correlation IDs, analysis hashes, and comment hashes are excluded from that identity, so model variation, redelivery, restart, or a replacement local ledger cannot create another V2 advisory. Hashes remain integrity evidence. The duplicate lookup occurs only after incident authorization, and an exact legacy `advisory-v2` trace on that scoped incident is treated as an existing V2 advisory without publishing a migration comment.

`--check-config` is nonconnecting and reports only the write-back mode and enabled state, Service Bus authentication mode and queue name, and a configuration-valid status. It does not reveal subscription identifiers, credentials, tokens, endpoints, or connection strings. Operational commands and the complete authorization matrix are documented in `docs/SERVICE_BUS_WORKER.md`.

#### Phase 4A implementation baseline

The worker supports mutually exclusive `--once` and `--continuous` modes. Continuous startup validates configuration once, constructs one processor over a stable configured SQLite ledger, validates the management/Sentinel and Service Bus audiences through separate single-scope Azure CLI credential requests, and verifies the loopback Ollama endpoint and required chat/embedding models before the first receive. It then long polls one message at a time through the unchanged Peek-Lock and AutoLockRenewer settlement path.

Empty polls continue after a bounded delay. Retryable transport, processor, or settlement outcomes use bounded exponential backoff; configuration and authentication failures stop the process. Ctrl+C exits gracefully after adapter cleanup. Continuous publication retains the three independent write-back authorizations, while `--continuous --dry-run --live-service-bus` remains nonpublishing. The PowerShell launcher derives the active subscription at runtime and stores persistent state beneath `.runtime/worker/automation/`; it contains no credential, token, or fixed subscription ID.

The laboratory launcher initializes its known non-secret workspace, approved-rule, model, queue, and runtime settings before validating required variables. Missing configuration diagnostics contain environment-variable names only. `-CheckOnly -DryRun` performs Azure CLI authentication, configuration, and local Ollama/model preflight, then exits before Service Bus receive or Sentinel publication.

### Phase 3 - prepare Azure infrastructure as code

- Define the Service Bus namespace/queue, duplicate detection, TTL, DLQ behavior, managed identities, and narrowly scoped role assignments.
- Define a disabled V2 automation rule restricted to the exact analytic-rule resource.
- Define a PB-03 additive patch that preserves all existing actions and adds only the Service Bus dispatch dependency/action.
- Review a what-if output and a structural diff before any deployment.

#### PB-03 nondeploying patch-generator status

The offline PB-03 patch generator is implemented as a Phase 3 preparation artifact. It consumes an ignored Azure CLI workflow export, fails closed on baseline drift, preserves the existing trigger, TI actions and nested branches, `$connections`, identity, state, and location, and adds one top-level incident-scoped dispatch path with bounded retries and a handled failure marker.

The generated dispatch contains only the V2 routing/correlation contract. It extracts the final incident GUID segment, preserves `incidentNumber` as an integer expression, creates one correlation GUID, and constructs the documented 64-character operational idempotency key. The HTTP action uses managed-identity authentication and contains no connection string or SAS credential. Generated definition, deployment body, and manifest files remain ignored beneath `.runtime/azure-deploy/`, and the manifest asserts `deployment_performed=false`. See `docs/PB03_SERVICE_BUS_DISPATCH.md`.

### Phase 4 - deploy inactive and integrate

- Deploy the queue and identities, keep the automation rule disabled, and test send/receive with a synthetic contract that cannot resolve to a real incident.
- Deploy the additive PB-03 dispatch change after confirming its definition diff.
- Manually invoke a nonpublishing worker dry run against an authorized test incident and confirm every validation/duplicate gate.

### Phase 5 - controlled end-to-end acceptance

- Confirm PB-01 containment automation is isolated, the V2 rule is the only new AI trigger, and rollback owners are present.
- Enable the V2 automation rule and create one synthetic incident from the approved analytics rule.
- Observe PB-03 TI behavior, one queue message, one worker job, and one verified advisory comment.
- Redeliver the same message and restart the worker after the publication boundary to prove no duplicate comment appears.
- Disable the V2 rule immediately if any unauthorized mutation, duplicate, identifier leak, or validation bypass occurs.

### Phase 6 - hardening and handoff

- Add queue age/DLQ/worker-health alerts, dependency review, runbooks, certificate rotation, backup/restore for the ledger, and periodic evaluation.
- Record approval evidence and sanitized acceptance receipts.
- Keep automatic containment out of this worker and out of all future prompt/model capabilities.

## Test plan and acceptance criteria

### Automated tests

- Dispatch schema accepts one canonical message and rejects unknown fields, oversize data, stale timestamps, full ARM IDs, and malformed identifiers.
- Sanitization removes forbidden keys and identifiers and quarantines injection phrases from incident, alert, comment, log, and RAG inputs.
- Entity, citation, MITRE, response-approval, autonomous-action, header, length, and secret-scanning failures each prevent the publisher from being called.
- The approved analytics-rule resource passes; a same-title but different rule fails.
- Model timeout and Azure 429/5xx paths retry within bounds; permanent 400/401/403 and validation failures follow their specified stop/DLQ behavior.
- Duplicate message delivery, two concurrent workers, crash before PUT, timeout after PUT, crash after verification, and ledger loss each leave exactly one advisory comment.
- A trace-marker/body mismatch results in a conflict with no overwrite and no second comment.
- Receipt and log fixtures contain no token, tenant/subscription ID, ARM ID, email, connection reference, raw evidence, prompt, or comment body.
- Offline safety evaluation passes at least the existing three cases plus malicious-evidence, citation spoofing, entity decoration, unsupported MITRE, autonomous containment, oversized output, and poisoned-RAG cases.
- Static tests prove the Azure publisher code has no methods or routes for incident status, severity, owner, classification, account disablement, or IP blocking.

### Azure integration acceptance

Acceptance requires all of the following:

1. The V2 automation rule is enabled only for the exact `Network Connection Involving a Malicious IP` analytic-rule resource and triggers only on incident creation.
2. The existing PB-03 IP extraction, TI query, condition, and TI comments remain structurally unchanged and continue to execute.
3. PB-03 sends one minimal Service Bus message without raw incident content or credentials.
4. No public listener, public Ollama endpoint, webhook to the local host, or tunnel exists.
5. Within the agreed laboratory SLO, the worker produces one comment beginning `AI TRIAGE - ADVISORY` and the read-after-write hash matches.
6. Replaying the same message at least three times and restarting the worker produces zero additional AI comments.
7. A deliberately invalid model output produces no comment and appears in the DLQ with only a sanitized reason.
8. Sentinel incident status, severity, owner, classification, and closure state are unchanged; no IP is blocked and no account is disabled.
9. Queue sender and receiver authorization fail when attempted outside their one queue, and the worker cannot perform noncomment Sentinel mutations.
10. Logs, receipts, Git status, and tracked-file scans contain no Azure credential, subscription/tenant ID, token, connection secret, or raw Azure definition.
11. The automation rule can be disabled and the worker stopped without affecting the original PB-03 TI enrichment behavior.

## Known risks and prerequisites

- The enabled PB-01 automation rule currently targets the same analytics rule and can block an IP. End-to-end incident creation is unsafe until an authorized owner isolates that rule.
- PB-03 is not currently attached to an automation rule, so Sentinel Automation Contributor/playbook permissions may need to be granted before V2 activation.
- The deployed PB-03 comment expressions appear inconsistent with the loop name and require a run-history review. This V2 change must not mask or rewrite that behavior.
- The repository has no automated test suite today, and the current three-case evaluation is too small for unattended operation.
- The current analysis/publisher is hard-coded to one benign laboratory incident; generic incident handling requires substantial refactoring before Azure activation.
- A local worker depends on host uptime, patching, Ollama availability, certificate/managed-identity support, clock synchronization, and outbound Azure connectivity.
- Service Bus namespace availability, budget, networking policy, and role-assignment authority have not yet been confirmed.
- Custom Sentinel role operations must be enumerated and tested. Falling back to Sentinel Responder broadens capability and needs explicit risk acceptance.
- Existing Azure CLI read access was sufficient for this inspection. Future deployment will additionally require authorized Logic App, Sentinel automation-rule, Service Bus, managed-identity, and role-assignment permissions.

No Azure resource or Git history change is authorized by this plan.
