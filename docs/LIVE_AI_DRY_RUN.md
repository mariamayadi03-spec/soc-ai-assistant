# Live AI Dry Run

This development command exercises the complete read-only Sentinel-to-local-AI path and writes a sanitized advisory preview. It cannot publish a Sentinel comment and exposes no incident-update option.

## Safety boundary

The command reads one Sentinel incident, related alerts, entities, and comment metadata. It authorizes the incident against the configured analytics-rule resource, sanitizes the evidence, retrieves approved local Markdown, calls the two loopback Ollama models, validates the structured analysis, and renders a preview only after every gate passes.

It never modifies Azure, PB-03, an incident, or a comment. Existing comment bodies are neither printed nor stored. A successful run ends with `No Sentinel comment was published.`

## Configuration

Set these variables in the process environment. The program does not read a `.env` file.

Required Sentinel settings:

- `SOC_AI_SUBSCRIPTION_ID`
- `SOC_AI_RESOURCE_GROUP`
- `SOC_AI_WORKSPACE_NAME`
- `SOC_AI_WORKSPACE_ALIAS`
- `SOC_AI_APPROVED_RULE_ID`

Optional local settings and defaults:

- `SOC_AI_CHAT_MODEL=phi4-mini`
- `SOC_AI_EMBEDDING_MODEL=embeddinggemma`
- `SOC_AI_OLLAMA_ENDPOINT=http://127.0.0.1:11434`
- `SOC_AI_OLLAMA_TIMEOUT_SECONDS=180` (integer, minimum 30, maximum 600)
- `SOC_AI_KNOWLEDGE_BASE=knowledge_base`
- `SOC_AI_RUNTIME_DIRECTORY=.runtime`

The Ollama endpoint must resolve to loopback. Knowledge and runtime paths must resolve inside the repository. Configuration failures name only the affected environment variable; values are never printed.

## Command

From the repository root, after deliberately selecting a laboratory incident:

```powershell
& ".\.venv\Scripts\python.exe" src\run_live_ai_dry_run.py --auth azure-cli --incident-resource-name <UUID> --incident-number <NUMBER> --dry-run
```

`--dry-run` is mandatory. There is no `--publish` option. Azure CLI authentication is development-only and requires the signed-in identity to have the previously approved read permissions.

Before a live Sentinel dry run, the local-only adapter diagnostic can verify exact model tags and one minimal embedding without loading Azure configuration, contacting Sentinel, or generating chat output:

```powershell
& ".\.venv\Scripts\python.exe" src\run_live_ai_dry_run.py --check-ollama
```

An untagged configured model matches only the same model with the implicit `:latest` tag. Explicit tags require an exact match; similarly named models are not accepted.

The local structured-output diagnostic exercises Phi-4 Mini with the same generation schema as production, a tiny synthetic non-incident prompt, and no Azure access or publication:

```powershell
& ".\.venv\Scripts\python.exe" src\run_live_ai_dry_run.py --check-structured-output
```

Structured output uses two validation stages. First, an Ollama-compatible generation schema is deterministically derived from `AIAnalysis.model_json_schema()`. It preserves object structure, required fields, references, enumerations, constants, unions, and `additionalProperties`, while removing annotations and grammar constraints known to be unnecessary for generation. This compatible schema is supplied both in Ollama's structured `format` and in the bounded model prompt.

Second, every returned JSON object is validated against the complete, unchanged `AIAnalysis` Pydantic model. This strict post-generation authority continues to enforce all length, range, pattern, extra-property, and semantic field constraints omitted from the generation grammar. Generation remains nonstreaming at temperature zero with a bounded output limit and no plain-text fallback. One repair generation is allowed only for a JSON object that fails strict validation; the repair prompt contains safe field locations and error types, never the invalid response text.

## Sanitized outputs

Successful files are atomically written below `.runtime/live-ai-dry-run/<correlation-hash>/`:

- `analysis_validation.json`
- `sanitized_incident.json`
- `retrieval_manifest.json`
- `validated_analysis.json`
- `advisory_comment_preview.txt`
- `validation_result.json`
- `dry_run_receipt.json`

`analysis_validation.json` is also written before the failure receipt when deterministic analysis validation rejects an otherwise structured model response. It contains one result for each fixed control, a stable reason code, a violation count, and strictly allowlisted structural details. A failed control can be matched to console output such as `[FAIL] ENTITY_GROUNDING - UNAUTHORIZED_ENTITY - violations=1`. The report never contains generated sentences, rejected entity values, prompt or RAG text, raw model JSON, or Azure control-plane identifiers. The generic receipt records only `failed_control_count` and whether the detailed report was created.

Sentinel IP entities without an explicit direction are stored in the sanitized incident's `ip_addresses` field. Entity grounding authorizes IP output against the canonical union of `ip_addresses`, `source_ips`, and `destination_ips`. Whole values are parsed with Python's `ipaddress.ip_address()`, so equivalent IPv6 representations compare canonically while labels, descriptions, URLs, malformed values, and IP substrings embedded in text remain rejected. A generic-only IP must use a related/generic role; source or destination roles are accepted only when Sentinel supplied that direction.

The runtime tree is ignored by Git. Every complete bundle is scanned before its first write. Raw Azure responses, model output, prompts, tokens, Authorization headers, owner/email data, ARM IDs, subscription/tenant IDs, incident/rule UUIDs, and existing comments are rejected. On a pipeline failure, no preview is created; a minimal sanitized failure receipt is attempted only when the runtime destination is already known to be safe.

Exit code `0` means all authorization, sanitization, RAG, structured-output, grounding, safety, rendering, redaction, and artifact-write checks passed. Every other outcome is nonzero and prints only a short reason code.

## Windows test verification

Do not configure a shared fixed pytest `--basetemp` directory. Each Windows verification run uses a unique ignored directory matching `.runtime/pytest/<random-guid>`:

```powershell
$pytestBaseTemp = ".runtime/pytest/$([guid]::NewGuid().ToString())"
& ".\.venv\Scripts\python.exe" -m pytest tests -v --basetemp="$pytestBaseTemp"
```

The cache provider remains disabled by `pytest.ini`, and `.runtime/` is ignored by Git.
