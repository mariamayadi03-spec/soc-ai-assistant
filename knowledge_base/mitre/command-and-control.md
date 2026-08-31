---
title: MITRE ATT&CK Command and Control Context
document_id: KB-MITRE-TA0011
document_type: mitre_context
incident_type: network_connection
mitre_tactic: TA0011
mitre_technique: unconfirmed
version: 1.0
last_reviewed: 2026-08-30
sensitivity: public-reference
source: https://attack.mitre.org/tactics/TA0011/
---

# MITRE ATT&CK - Command and Control

## Tactic

- Name: Command and Control
- Identifier: TA0011

Command and Control represents an adversary objective involving communication with compromised systems under the adversary's control.

Adversaries may attempt to make command-and-control traffic resemble legitimate network activity.

## Interpretation limits

A connection involving a watchlisted IP can support the Command and Control tactic, but the IP match alone does not prove that command-and-control activity occurred.

Additional evidence may be required:

- Confirmed malicious infrastructure.
- Successful network communication.
- Protocol and port information.
- Repeated beaconing.
- Endpoint compromise evidence.
- Suspicious processes.
- Data transfer patterns.
- Correlated authentication or malware activity.

## Technique assignment

The exported incident confirms only the Command and Control tactic.

Do not automatically assign T1071 or another technique unless the analytics-rule configuration or network evidence explicitly supports that technique.

The correct output for incident 229 is:

- Tactic: TA0011 - Command and Control
- Technique: unconfirmed