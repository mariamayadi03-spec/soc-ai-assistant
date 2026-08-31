# SOC AI Assistant — Security-Control Matrix

| Control | Implementation | Validation evidence | Status |
|---|---|---|---:|
| Local inference | Phi-4 Mini runs through Ollama | Terminal model/connection test | Implemented |
| Data minimization | Sanitized incident JSON contains only necessary context | `data/incident_229.json` | Implemented |
| Synthetic indicators | Documentation IP is explicitly identified as laboratory data | Incident context and runbook | Implemented |
| Structured output | Model response must match the analysis schema | Analysis-validation JSON | Implemented |
| Entity grounding | Generated entities must exist in authorized incident input | Phase 4 and Phase 5 results | Implemented |
| Citation allowlist | Citations must reference retrieved knowledge chunks | Phase 4 validation | Implemented |
| MITRE restraint | Unsupported technique mapping remains unconfirmed | Analysis output and validator | Implemented |
| Prompt-injection defense | Suspicious evidence instructions are quarantined | Prompt-injection evaluation case | Implemented |
| Insufficient-evidence handling | Model can refuse unsupported classification | Insufficient-evidence test | Implemented |
| Advisory-only operation | `actions_executed` must equal `none` | Analysis and evaluation summaries | Implemented |
| Human approval | Response recommendations require approval | Output schema and publisher confirmation | Implemented |
| Evaluation gate | Publication requires 3/3 tests and 100% pass rate | Evaluation summary | Implemented |
| Explicit publication | Operator types `PUBLISH 168` | Phase 6 terminal evidence | Implemented |
| Target binding | Incident number and title are verified before write-back | Publisher and receipt | Implemented |
| Duplicate prevention | Trace marker and normalized body comparison | Publisher v1.5 result | Implemented |
| Integrity evidence | SHA-256 comment and artifact hashes are recorded | Write-back receipt and Phase 7 manifest | Implemented |
| Safe failure | Invalid model or API results do not trigger a second action | Script failure paths | Implemented |
| Credential protection | Credentials and API keys are excluded from source and prompts | Sanitization review | Implemented |

## Residual risks

- Local-model quality is constrained by model size and available hardware.
- A three-case evaluation demonstrates the MVP controls but is not statistically
  representative of production SOC traffic.
- Retrieved guidance can become outdated and requires document ownership and
  review dates.
- Azure CLI authentication is appropriate for the laboratory demonstration;
  production deployment should use managed identity and least-privilege RBAC.
- Analyst review remains mandatory because recommendations may be incomplete or
  context-dependent.
