---
title: DET-14 Network Connection Involving a Malicious IP
document_id: KB-RULE-DET14
document_type: analytics_rule
incident_type: network_connection
mitre_tactic: TA0011
mitre_technique: unconfirmed
version: 1.0
last_reviewed: 2026-08-30
sensitivity: internal-sanitized
---

# DET-14 - Network Connection Involving a Malicious IP

## Detection objective

Detect network activity where a source or destination IP matches an indicator maintained in the approved malicious-IP watchlist.

The rule provides indicator-based detection. A match is suspicious, but it does not independently confirm compromise or successful command-and-control communication.

## Required data

- Microsoft Sentinel workspace: mariam-law2
- Primary table: CommonSecurityLog
- Required fields: TimeGenerated, SourceIP, DestinationIP
- Optional fields: DestinationPort, DeviceAction, DeviceVendor, DeviceProduct
- Threat context: approved malicious-IP watchlist

## Detection logic

The rule evaluates network events and compares SourceIP and DestinationIP values with the malicious-IP watchlist.

The result must include TimeGenerated and the matched IP. Entity mapping should identify the relevant IP addresses.

## Rule configuration

- Rule type: Scheduled
- Severity: High
- MITRE tactic: Command and Control - TA0011
- Specific MITRE technique: not confirmed by the exported incident
- Incident grouping: group alerts when all mapped entities match, unless the test scenario requires separate incidents

## Incident 168 validation

Incident 168 was generated after laboratory communication between:

- Internal laboratory IP: 10.0.0.5
- Synthetic indicator: 198.51.100.25

The incident contains four High-severity scheduled alerts.

The incident was classified as Benign Positive with the determination Security Testing.

## Analyst interpretation

A watchlist match proves only that an observed IP equals an indicator stored in the watchlist.

Before declaring malicious activity, the analyst must verify:

1. The indicator source and validity period.
2. Whether the IP is synthetic, private, trusted, or laboratory-only.
3. Whether the network connection succeeded.
4. The destination port and protocol.
5. The firewall or network-device action.
6. Related authentication, process, or endpoint activity.
7. Whether containment was actually executed.

## Safety requirements

The analytics rule detects and reports activity. It does not authorize the AI assistant to block an IP, modify an incident, or execute a playbook.