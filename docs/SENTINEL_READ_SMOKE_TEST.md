# Controlled Sentinel read-only smoke test

This Phase 1D command is an explicit, development-only validation of the
Sentinel read path. It retrieves one existing incident and related metadata,
authorizes the configured analytics rule, constructs the allowlisted runtime
incident, runs sanitization and prompt-injection quarantine, validates the
sanitized JSON Schema, and prints a redacted summary.

It does not create, update, or delete an Azure resource, Sentinel incident, or
Sentinel comment. It has no Ollama integration and writes no output artifact.

## Prerequisites

Install the checked-in Python dependencies and authenticate the Azure CLI as a
development operator whose role permits only the required Sentinel reads. The
Python command uses `AzureCliCredential`; it does not execute an `az` subprocess,
accept a token argument, print a token, or save a token. Production worker
authentication is deliberately deferred to a later phase.

Set these environment variables in the current process or an untracked local
environment mechanism:

- `SOC_AI_SUBSCRIPTION_ID`
- `SOC_AI_RESOURCE_GROUP`
- `SOC_AI_WORKSPACE_NAME`
- `SOC_AI_WORKSPACE_ALIAS`
- `SOC_AI_APPROVED_RULE_ID`

`SOC_AI_APPROVED_RULE_ID` is the final UUID segment of the approved Sentinel
alert-rule resource, not a full ARM ID. The command does not load a `.env` file
and does not require Service Bus, queue, model, Ollama, or output-directory
settings.

## Command

From the repository root, run:

```powershell
& ".\.venv\Scripts\python.exe" src\smoke_test_sentinel_read.py --incident-resource-name <INCIDENT-UUID> --incident-number <POSITIVE-NUMBER> --auth azure-cli
```

`--auth azure-cli` is optional because it is the development command's only
supported and default authentication mode. Supplying it explicitly is
recommended so the development-only choice is visible in operator records.

The incident must already exist. The command performs these four operations
using Microsoft Security Insights API version `2025-09-01`:

1. `GET /incidents/{incident-resource-name}`
2. `POST /incidents/{incident-resource-name}/alerts` (a read endpoint)
3. `POST /incidents/{incident-resource-name}/entities` (a read endpoint)
4. `GET /incidents/{incident-resource-name}/comments`

Comments are used only for a bounded count/duplicate-metadata check. Their
bodies are not included in runtime evidence or printed.

## Output and exit status

Success prints one `[READY]` JSON summary containing only the API version,
incident number, sanitized title, severity, status, alert count, supported
entity counts, comment count, gate results, finding counts, and
`safe_to_process`. It never prints the subscription or tenant ID, incident or
rule UUID, token, authorization header, full ARM path, owner/UPN data, portal
URL, raw alerts, raw entities, comments, or raw Azure responses.

Immediately before printing success, a final recursive redaction check scans
the complete printable result for configured identifiers, bearer-token syntax,
full ARM paths, labeled Azure IDs, and portal URLs. If it fails, the only output
is:

```text
[FAIL] OUTPUT_REDACTION_FAILED
```

Exit status is `0` only when incident binding, exact analytics-rule
authorization, response adaptation, sanitization, quarantine, Schema
validation, and final output redaction all pass. Failures exit nonzero and print
only one sanitized reason code, including:

- `CONFIGURATION_INVALID`
- `AZURE_AUTHENTICATION_FAILED`
- `SENTINEL_ACCESS_DENIED`
- `INCIDENT_NOT_FOUND`
- `INCIDENT_BINDING_FAILED`
- `ANALYTIC_RULE_NOT_AUTHORIZED`
- `SENTINEL_RESPONSE_INVALID`
- `SANITIZATION_REJECTED`
- `OUTPUT_REDACTION_FAILED`

Raw exception text and Azure response bodies are never printed.

## Test boundary

The automated tests inject synthetic credentials and HTTP transports and use
only checked-in synthetic Sentinel fixtures. Running pytest does not authenticate
to Azure or make a network request. A live smoke test must be initiated manually
with the command above; it is intentionally not run as part of Phase 1D tests.
