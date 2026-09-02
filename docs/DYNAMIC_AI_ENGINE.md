# Dynamic local AI triage engine

Phase 1E refactors the local knowledge retrieval, Phi-4 analysis, grounding
validation, and advisory rendering flow into reusable in-memory services. It
adds no Azure or Sentinel writer. The existing incident-specific demonstration
scripts remain unchanged.

## Service flow

```text
SanitizedAIIncident
  -> bounded approved-directory RAG retrieval
  -> prompt-injection quarantine for retrieved chunks
  -> grounded prompt with exact citation allowlist and output schema
  -> local loopback-only Phi-4 structured generation
  -> Pydantic, JSON Schema, grounding, and safety validation
  -> deterministic AI TRIAGE - ADVISORY text and SHA-256
```

`TriageOrchestrator` returns either `ready` or `rejected`. A ready result has a
validated, minimized analysis, rendered comment, comment hash, citation
allowlist, and sanitized finding codes. A rejected result has no publishable
comment. Raw prompts and raw model output are never returned.

## Dependency boundaries

`EmbeddingGenerator`, `ChatModel`, and `KnowledgeDocumentLoader` are injectable
interfaces. Tests use deterministic fakes. `OllamaEmbeddingGenerator` defaults
to `embeddinggemma`, and `OllamaChatModel` defaults to `phi4-mini`. Both accept
only `localhost`, `127.0.0.1`, or `::1`, apply finite timeouts, and perform no
network operation during construction. The chat adapter requests JSON with low
temperature, bounds generated tokens, and permits at most one schema-repair
attempt.

No Phase 1E prompt contains a dispatch message, Azure subscription or tenant
identifier, resource group, workspace, Sentinel resource GUID, comments,
owner data, or raw Azure response. The prompt consists only of fixed safety
instructions, `SanitizedAIIncident`, quarantined RAG chunks, the exact citation
allowlist, and the strict analysis schema.

## RAG trust and filesystem boundaries

`ApprovedMarkdownLoader` is bound to one directory whose final name is
`knowledge_base`. It accepts UTF-8 `.md` files only and rejects:

- paths outside the resolved approved root;
- symlinks;
- unsupported extensions;
- empty, binary, invalid UTF-8, or oversized documents;
- `.git`, `outputs`, `data`, `evidence`, or `tests` subdirectories;
- document, chunk, retrieval, and total-context counts beyond policy.

Document and chunk identifiers are deterministic SHA-256-derived identifiers.
Source paths are relative `knowledge_base/...` paths and headings are retained.
Retrieved content remains untrusted. Phase 1B injection detection replaces an
instruction-bearing chunk with a neutral quarantine marker before prompt
construction. Results retain only the finding identifier, field path, reason
code, and text hash—not the malicious instruction.

RAG is context only. It never authorizes an incident, analytics rule, entity,
or action.

## Analysis schema migration

The V2 model in `analysis_models.py` remains structurally compatible with the
legacy model's entity, MITRE, action, KQL, citation, classification, confidence,
limitations, and `possible_false_positives` structures. The V2 schema makes
these deliberate changes:

- legacy `observed_evidence` becomes `evidence`;
- `timeline` is required;
- top-level `response_requires_approval` is required and must be `true`;
- every response action's `human_approval_required` must be `true`;
- strings and arrays now have explicit bounds;
- additional properties and control characters are rejected.

The checked-in `schemas/ai_output.schema.json` reflects this V2 contract. The
legacy `analyze_incident.py` model is preserved for demonstration compatibility;
its saved artifacts are not accepted as Phase 1E output without migration to
the V2 fields.

## Fail-closed validation

`validate_analysis` requires every gate to pass:

1. strict Pydantic parsing;
2. JSON Schema validation and no additional fields;
3. exact entity grounding;
4. directionless IPs described only as related/generic IPs;
5. at least one exact allowlisted citation;
6. MITRE grounding or an explicitly unconfirmed technique;
7. `actions_executed == "none"`;
8. top-level and per-response analyst approval;
9. no containment or incident-mutation claim;
10. no credential, bearer token, email, ARM ID, UUID, or Azure identifier;
11. no reappearance of quarantined instruction content;
12. bounded serialized output;
13. advisory-only KQL and no destructive shell, PowerShell, Azure CLI, REST, or
    KQL management instruction.

Failures return structured reason codes without rejected values. Only a fully
valid result carries a sanitized analysis and analysis hash.

## Advisory rendering

`render_advisory_comment` accepts only a successful validation result. Output:

- begins exactly `AI TRIAGE - ADVISORY`;
- includes a deterministic analysis-hash-derived trace marker;
- contains the summary, trigger explanation, classification/confidence,
  entities, evidence, timeline, MITRE mapping, investigation, response,
  citations, limitations, and explicit no-action statement;
- labels response work as requiring analyst approval;
- normalizes line endings, removes control characters, and enforces a 20,000
  character limit;
- rejects control-plane identifiers;
- produces a SHA-256 over the normalized text.

Rendering is pure and performs no Sentinel publication or other external write.

## Test isolation

All Phase 1E tests use synthetic incidents, temporary knowledge directories,
fake embeddings, and fake chat backends. Pytest does not contact Azure,
Sentinel, or Ollama. Live model evaluation and Sentinel publication remain
separate, explicitly controlled future activities.
