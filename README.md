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
AI Safety Evaluation
        |
        v
Explicit Human Approval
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