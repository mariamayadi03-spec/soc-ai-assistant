# SOC AI Assistant

Local AI-assisted SOC incident analysis and controlled Microsoft Sentinel write-back.

## Project Overview

This project implements a proof-of-concept AI assistant for Security Operations Center (SOC) analysts.

The assistant analyzes a Microsoft Sentinel security incident using a local Large Language Model (LLM), retrieves relevant cybersecurity guidance from a controlled local knowledge base, validates the generated analysis, and produces an advisory comment for the Sentinel incident.

The system is deliberately **advisory-only**. The AI does not autonomously block IP addresses, disable accounts, close incidents, change severity, or execute remediation actions.

## Architecture

```text
Microsoft Sentinel
        |
        v
Sanitized Incident JSON
        |
        v
Local RAG Retrieval
        |
        +--> Knowledge Base
        |      - Detection rules
        |      - KQL guidance
        |      - MITRE context
        |      - Runbooks
        |      - False-positive guidance
        |
        v
Ollama / Phi-4 Mini
        |
        v
Structured AI Analysis
        |
        v
Safety & Grounding Validation
        |
        +--> Entity grounding
        +--> Citation validation
        +--> MITRE restraint
        +--> Prompt-injection resistance
        +--> Insufficient-evidence handling
        +--> No autonomous actions
        |
        v
AI Safety Evaluation and Runtime Policy Gates
        |
        v
Sentinel Advisory Comment
        |
        v
Write-back Verification
        |
        +--> SHA-256 integrity
        +--> Duplicate prevention
        +--> Sentinel activity verification
```

## Automated worker

The Phase 4A worker can long poll Azure Service Bus and process one validated Sentinel incident message at a time. Continuous publication remains explicitly gated, advisory-only, duplicate-protected, and incapable of blocking IPs, disabling accounts, changing incident severity or status, or closing incidents.

For a continuous nonpublishing laboratory run:

```powershell
& ".\scripts\start_soc_ai_worker.ps1" -DryRun
```

To validate the self-contained laboratory launcher and dependencies without receiving a queue message:

```powershell
& ".\scripts\start_soc_ai_worker.ps1" -CheckOnly -DryRun
```

See [Service Bus worker operations](docs/SERVICE_BUS_WORKER.md) for the authorization matrix, preflight checks, retry policy, persistent paths, and shutdown behavior.
