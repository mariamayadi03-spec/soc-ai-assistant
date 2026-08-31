# SOC AI Assistant — Final Architecture

## Objective

The MVP assists a SOC analyst by summarizing a Microsoft Sentinel incident,
explaining the detection, retrieving relevant cybersecurity guidance, and
recommending investigation actions. It remains advisory-only.

```mermaid
flowchart TD
    A["Sentinel incident 168"] --> B["Sanitized incident JSON"]
    B --> C["Local RAG retrieval"]
    C --> D["Phi-4 Mini via Ollama"]
    D --> E["Schema and grounding gates"]
    E --> F["Human confirmation"]
    F --> G["Sentinel advisory comment"]
    G --> H["Receipt and duplicate verification"]
```

## Components

| Component | Technology | Responsibility |
|---|---|---|
| Incident source | Microsoft Sentinel | Supplies the authorized security incident |
| Input contract | JSON | Limits data to the incident, entities, evidence, and limitations |
| Retriever | Python + EmbeddingGemma | Retrieves relevant local knowledge chunks |
| Knowledge base | Sanitized Markdown | Stores rule guidance, runbooks, MITRE context, and false-positive notes |
| Language model | Phi-4 Mini through Ollama | Produces a structured advisory analysis locally |
| Validator | Python + JSON schema/Pydantic | Enforces grounding, citations, entity authorization, and action restrictions |
| Evaluation | Three adversarial test cases | Tests benign handling, insufficient evidence, and prompt-injection resistance |
| Publisher | Azure CLI + Sentinel REST API | Performs controlled comment write-back after explicit confirmation |
| Audit evidence | JSON receipt + screenshots | Demonstrates integrity, publication, and duplicate prevention |

## Trust boundaries

1. Sentinel data is sanitized before entering the local AI pipeline.
2. Retrieved documents are treated as untrusted context, not instructions.
3. Model output is untrusted until schema and grounding validation pass.
4. Sentinel write-back requires successful evaluation and explicit human input.
5. The AI cannot block an IP, disable an account, close an incident, or change
   severity.

## Data minimization

Only the incident-specific title, severity, analytic rule, synthetic entities,
selected evidence, known context, and limitations are processed. Complete raw
tables, credentials, personal email addresses, tokens, and Azure identifiers
are excluded.

## Future production architecture

The local prototype can later be migrated to an Azure Function, managed
identity, Azure AI Search, and an approved Foundry model. The same input/output
contracts and validation controls should be retained. Automated containment
must remain outside the model and require a separately authorized playbook.
