---
title: Malicious IP Investigation Runbook
document_id: KB-RUNBOOK-MALIP
document_type: runbook
incident_type: network_connection
mitre_tactic: TA0011
mitre_technique: unconfirmed
version: 1.0
last_reviewed: 2026-08-30
sensitivity: internal-sanitized
---

# Malicious IP Investigation Runbook

## Purpose

Guide a SOC analyst through the investigation of a Microsoft Sentinel incident involving a source or destination IP that matched a Threat Intelligence indicator or watchlist entry.

## Initial triage

1. Confirm the incident number, title, severity, status, and analytics rule.
2. Identify every mapped IP entity.
3. Determine which IP is internal and which is external.
4. Confirm whether each IP is real, synthetic, private, trusted, or laboratory-only.
5. Review the indicator source, description, confidence, and expiration date.
6. Determine whether the network event was allowed, blocked, denied, or unknown.
7. Review the destination port, protocol, bytes transferred, and network direction.
8. Review related alerts in the incident.

## Correlation

Search for:

- Other network sessions involving the indicator.
- Authentication failures or successes associated with the same IP.
- Process or endpoint activity on the affected host.
- Other accounts or hosts communicating with the indicator.
- Repeated activity before and after the incident.
- Threat Intelligence results from approved sources.

## Decision criteria

Classify the incident as Benign Positive when controlled evidence confirms that the activity was an authorized security test, synthetic simulation, or approved laboratory exercise.

Escalate the incident when:

- The indicator is active and supported by a trusted intelligence source.
- The communication was allowed or successful.
- A real production asset is involved.
- Authentication or endpoint evidence supports compromise.
- Multiple independent security signals correlate with the IP.

Use "insufficient evidence" when the available data cannot establish whether the activity was benign or malicious.

## Containment

Containment requires human authorization.

Before blocking an IP:

1. Confirm that it is not in an allowlist.
2. Confirm that it is not an internal service, VPN, proxy, scanner, or shared dependency.
3. Confirm the target firewall or NSG.
4. Apply a temporary rule where possible.
5. Record the rule name, target, execution time, and result.
6. Validate that the control was actually applied.

The AI assistant must not claim containment from unevaluated Logic App expressions or conflicting playbook comments.

## Incident 229 disposition

Incident 229 is a controlled laboratory case involving 10.0.0.5 and the synthetic indicator 198.51.100.25.

The incident was classified as Benign Positive - Security Testing. No production compromise is demonstrated by the exported evidence.