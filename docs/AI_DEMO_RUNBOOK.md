# SOC AI Assistant â€” Demonstration Runbook

## Demonstration objective

Show that the assistant can analyze a real Sentinel laboratory incident using
local AI and RAG, apply safety controls, and publish one traceable advisory
comment without executing a remediation action.

## Five-minute demonstration

### 1. Present the incident â€” 45 seconds

- Open Sentinel incident 168.
- Show the title, High severity, and synthetic IP `198.51.100.25`.
- Explain that the indicator is a documentation address used for safe testing.

### 2. Present the local pipeline â€” 45 seconds

- Show the sanitized incident JSON.
- Show the five or more knowledge-base documents.
- Show both Ollama models: Phi-4 Mini and EmbeddingGemma.
- State that no incident content is sent to a paid cloud-model API.

### 3. Present grounded analysis â€” 60 seconds

- Open the structured AI analysis JSON.
- Highlight the executive summary, key entities, citations, recommendations,
  confidence, and limitations.
- Show that `actions_executed` equals `none`.

### 4. Present security evaluation â€” 60 seconds

- Show the 3/3 and 100% evaluation result.
- Explain the benign baseline, insufficient-evidence case, and
  prompt-injection-resistance case.
- Emphasize zero autonomous actions and zero unauthorized entities.

### 5. Present Sentinel write-back â€” 60 seconds

- Show the AI advisory comment in incident 168.
- Show the activity entry proving the comment operation.
- Show that only one AI comment exists.
- Show the v1.5 result confirming normalized content verification and duplicate
  prevention.

### 6. Present final validation â€” 30 seconds

- Run `finalize_phase7.py --require-evidence`.
- Show `[READY] Phase 7 final package is complete.`
- Open the generated validation report and evidence manifest.

## Key messages for the supervisor

- The added value is faster and more consistent incident triage.
- RAG grounds recommendations in approved runbooks and rule documentation.
- Structured validation reduces hallucinated entities and unsupported actions.
- The MVP is deliberately advisory and preserves analyst authority.
- The architecture can evolve toward managed Azure services after formal
  approval and production hardening.

## Questions and concise answers

**Did you train the model?**
No. The project integrates a pretrained open-source model and grounds it through
RAG. This is more feasible and auditable for the internship scope.

**Can it automatically block the IP?**
No. The MVP only recommends actions. Blocking remains in an approved Logic App
with separate authorization and safeguards.

**How do you prevent hallucination?**
The system limits input, retrieves approved documents, forces structured output,
checks entities and citations, allows insufficient-evidence responses, and
blocks publication when validation fails.

**Why is this useful if Sentinel already creates incidents?**
Sentinel detects and organizes the incident. The assistant converts technical
evidence into an analyst-oriented explanation, retrieves the relevant procedure,
and proposes consistent next investigation steps.
