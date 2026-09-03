# PB-03 Service Bus Dispatch Patch

## Scope and safety boundary

`scripts/build_pb03_service_bus_patch.py` creates a validated Logic App deployment document from the untracked PB-03 export at `.runtime/azure-backups/PB03-before-service-bus.json`. It does not import an Azure SDK, invoke Azure CLI, call a deployment endpoint, or modify PB-03.

All generated files remain below `.runtime/azure-deploy/`, which is already excluded by the repository-wide `.runtime/` ignore rule.

## Preserved workflow behavior

Generation fails closed unless the export contains:

- the `Microsoft_Sentinel_incident` trigger;
- top-level `Entities_-_Get_IPs` and `For_each` actions;
- `QUERY-TI-By-IP` and `CONDITION-TI-Match-Found` within `For_each`;
- definition and workflow `$connections` parameters;
- a `SystemAssigned` identity;
- workflow state and location.

The generator deep-copies the trigger, both existing top-level actions, every nested action, `$connections`, identity, state, and location. It validates their semantic equality before writing any artifact.

## Additive dispatch architecture

```text
For_each reaches any terminal outcome
  -> AI_Triage_Dispatch (top-level Scope; once per incident)
       -> compose final incident GUID segment
       -> compose one correlation guid()
       -> compose deterministic 64-character idempotency key
       -> compose minimal dispatch object
       -> HTTP POST using system-assigned managed identity
  -> on dispatch Failed/TimedOut: safe failure-marker Scope
  -> handled marker after success or handled failure
```

`AI_Triage_Dispatch` is outside `For_each` and runs after `Succeeded`, `Failed`, `Skipped`, or `TimedOut`. Therefore, it is evaluated once per workflow run rather than once per IP entity. A dispatch failure follows a bounded failure branch containing only a constant status marker. No incident comment is added, no message body or exception is copied into the marker, and the handled marker isolates dispatch failure from the existing TI enrichment path.

## Minimal message

The composed body contains exactly:

```text
schema_version
event_type
source_playbook
incident_resource_name
incident_number
enqueued_at_utc
correlation_id
idempotency_key
```

The incident resource name is the final segment of the Sentinel incident ARM ID; the full ARM ID is not placed in the body. The incident number remains the trigger's integer `incidentNumber`. One `guid()` output is reused for both the body and broker `CorrelationId`.

No title, description, entity, alert, comment, subscription ID, tenant ID, resource group, workspace, token, or credential enters the message.

## Deterministic key

Logic Apps does not provide the SHA-256 helper used by the local Python producer. The patch removes hyphens from the lowercase incident UUID, verifies that the result is 32 hexadecimal characters, and concatenates that normalized value with itself. The resulting 64 lowercase hexadecimal characters satisfy the existing `DispatchMessage` shape.

This value is an operational deterministic idempotency key, not a cryptographic integrity hash. It must not be treated as an authentication, integrity, or secrecy mechanism. The Python worker continues enforcing the strict dispatch contract and its SQLite duplicate policy.

## HTTP action

The `AI_Send_To_Service_Bus` action posts the Compose object directly—not a quoted JSON string—to:

```text
https://<SERVICE_BUS_NAMESPACE>.servicebus.windows.net/soc-ai-triage/messages
```

Authentication uses `ManagedServiceIdentity` with audience `https://servicebus.azure.net/`. `BrokerProperties` reuses the idempotency key as `MessageId`, the generated GUID as `CorrelationId`, and `application/json` as `ContentType`. No connection string or SAS key exists.

The HTTP action uses an exponential retry policy with a bounded count of three and bounded retry intervals. The failure branch has no retry loop.

## Generated artifacts

```text
.runtime/azure-deploy/PB03-service-bus-patched-definition.json
.runtime/azure-deploy/PB03-service-bus-deployment-body.json
.runtime/azure-deploy/PB03-service-bus-patch-manifest.json
```

The deployment body contains only location, identity, and the workflow properties needed for a future reviewed update. The manifest records canonical SHA-256 values, the existing and added action inventory, preservation checks, dispatch fields, target queue coordinates, and `deployment_performed=false`.

## Offline generation

```powershell
& ".\.venv\Scripts\python.exe" scripts\build_pb03_service_bus_patch.py `
  --namespace "<SERVICE_BUS_NAMESPACE>.servicebus.windows.net" `
  --queue "soc-ai-triage"
```

Generation is not deployment. A later change must independently inspect the complete definition diff, validate the Logic Apps schema, run an Azure what-if or equivalent review where supported, confirm queue-scoped sender RBAC, and obtain explicit authorization before modifying PB-03.
