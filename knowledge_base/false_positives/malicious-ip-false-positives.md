---
title: Malicious IP Detection False-Positive Guidance
document_id: KB-FP-MALIP
document_type: false_positive_guidance
incident_type: network_connection
mitre_tactic: TA0011
mitre_technique: unconfirmed
version: 1.0
last_reviewed: 2026-08-30
sensitivity: internal-sanitized
---

# Malicious IP Detection False-Positive Guidance

## Common false-positive causes

- Synthetic laboratory indicators.
- Documentation IP ranges used for testing.
- Authorized penetration tests.
- Internal vulnerability scanners.
- VPN or proxy egress addresses.
- Shared cloud services.
- Outdated Threat Intelligence indicators.
- Incorrectly formatted watchlist entries.
- Indicators retained after expiration.
- Test traffic generated during rule validation.

## Incident 168

The address 198.51.100.25 belongs to the documentation range 198.51.100.0/24 and was deliberately used as a synthetic laboratory indicator.

The address 10.0.0.5 is an internal private laboratory address.

The incident was classified as:

- Classification: Benign Positive
- Determination: Security Testing
- Activity context: expected activity and informational content

## Review procedure

Before classifying a similar incident:

1. Verify whether the activity was scheduled.
2. Confirm the asset and indicator owner.
3. Check the approved-test calendar.
4. Confirm the indicator source and expiration.
5. Review the actual firewall action.
6. Check for correlated endpoint and authentication evidence.
7. Record the reason for the final classification.
8. Add stable laboratory exclusions where appropriate.

## Tuning recommendation

Use a centrally maintained allowlist or testing watchlist for approved laboratory indicators.

Do not hard-code permanent exclusions into every analytics rule.

The exclusion must be narrow enough that real malicious activity cannot be hidden by a broad address-range exception.