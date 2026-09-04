# Sentinel read client and strict incident adapter

Phase 1C adds a narrow Microsoft Sentinel retrieval boundary. It performs no
live operation during tests and contains no incident, comment, or Azure resource
mutation method.

## Read-only surface

`SentinelReadClient` uses Microsoft Security Insights API version `2025-09-01`
and exposes only these operations:

| Method | Sentinel route | Meaning |
|---|---|---|
| `get_incident` | `GET /incidents/{incident-resource-name}` | Retrieve the authoritative incident. |
| `list_incident_alerts` | `POST /incidents/{incident-resource-name}/alerts` | Retrieve related alerts. This POST is a read endpoint. |
| `list_incident_entities` | `POST /incidents/{incident-resource-name}/entities` | Retrieve related entities. This POST is a read endpoint. |
| `list_incident_comments` | `GET /incidents/{incident-resource-name}/comments` | Retrieve duplicate-check metadata. Comment bodies are not AI evidence. |

There is no public generic request operation and no PUT, PATCH, DELETE, create,
update, close, publish, or comment-write method. The caller injects a
`TokenCredential`-compatible credential and an HTTP transport. Tokens are
requested only for `https://management.azure.com/.default`.

The client requires HTTPS, disables redirects, validates UUID/resource-name
inputs, applies finite connect/read timeouts, bounds response bytes, requires a
JSON content type and object payload, and performs no internal retry. Failures
are typed and sanitized: 401, 403, and 404 are terminal; 408, 429, 5xx,
connection failures, and timeouts are transient. Exception messages contain a
reason code only, never a token, URL, ARM ID, response body, or Azure identifier.

## Authorization and minimization

The dispatch message remains routing and correlation data only. The adapter
retrieves the incident and checks both its resource-name UUID and incident
number against the dispatch. It then parses `relatedAnalyticRuleIds` as complete
ARM resource IDs, requires the `Microsoft.SecurityInsights/alertRules` resource
type, extracts only the final rule-name segment, and compares it exactly and
case-insensitively with `SOC_AI_APPROVED_RULE_ID`. Missing, empty, malformed,
wrong-type, or nonmatching rule data fails closed. Full ARM IDs are discarded.

Only explicitly allowed incident and alert properties become a
`RuntimeIncident`. Entity handling is limited to IP, Account, Host, and FileHash.
Email-shaped accounts and unsupported entities are ignored. An IP is assigned
to source or destination only when Sentinel supplies an explicit role; otherwise
it remains a generic related IP in `ip_addresses`. The adapter never infers
direction or private/public meaning. Invalid IP entities are excluded with a
hashed, value-free finding.

Incident comments are retrieved only so future duplicate controls can inspect
metadata. This phase records a bounded comment count and does not place comment
content into runtime evidence or model-visible data. The adapter sends its
allowlisted `RuntimeIncident` through the Phase 1B sanitizer before returning a
result. Authorization control data and sanitized AI data are separate typed
fields.

## Configuration and tests

`SOC_AI_SUBSCRIPTION_ID` is required and must be a UUID. It is operational-only
configuration and must never be logged, placed in queue messages, prompts,
receipts, or tracked runtime files. `SOC_AI_APPROVED_RULE_ID` must likewise be
the final alert-rule resource-name UUID, never a full ARM path. The example env
file contains placeholders only.

All Phase 1C tests use injected fake credentials/transports and synthetic JSON
fixtures. They make no Azure, Sentinel, network, or Ollama call. A future live
integration test must be separately authorized and must preserve this client's
read-only surface.
