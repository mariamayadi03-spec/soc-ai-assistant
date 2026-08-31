---
title: Malicious IP Investigation KQL Queries
document_id: KB-KQL-MALIP
document_type: kql
incident_type: network_connection
mitre_tactic: TA0011
mitre_technique: unconfirmed
version: 1.0
last_reviewed: 2026-08-30
sensitivity: internal-sanitized
---

# Malicious IP Investigation KQL Queries

## Query 1 - Review network activity

```kusto
let Indicator = "198.51.100.25";
let StartTime = datetime(2026-08-06T15:45:00Z);
let EndTime = datetime(2026-08-06T16:45:00Z);
CommonSecurityLog
| where TimeGenerated between (StartTime .. EndTime)
| where SourceIP == Indicator or DestinationIP == Indicator
| project
    TimeGenerated,
    DeviceVendor,
    DeviceProduct,
    SourceIP,
    DestinationIP,
    DestinationPort,
    Protocol,
    DeviceAction,
    SentBytes,
    ReceivedBytes,
    Message
| order by TimeGenerated asc
```

## Query 2 - Review all network events involving either entity

```kusto
let EntityIPs = dynamic(["10.0.0.5", "198.51.100.25"]);
CommonSecurityLog
| where TimeGenerated > ago(30d)
| where SourceIP in (EntityIPs) or DestinationIP in (EntityIPs)
| summarize
    EventCount=count(),
    FirstEvent=min(TimeGenerated),
    LastEvent=max(TimeGenerated),
    DestinationPorts=make_set(DestinationPort, 20),
    Actions=make_set(DeviceAction, 20)
    by SourceIP, DestinationIP
| order by EventCount desc
```

## Query 3 - Search authentication evidence

```kusto
let Indicator = "198.51.100.25";
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID in (4624, 4625)
| where IpAddress == Indicator
| project
    TimeGenerated,
    Computer,
    Account,
    EventID,
    Activity,
    IpAddress,
    LogonTypeName
| order by TimeGenerated desc
```

## Query 4 - Review related alerts

Dynamic alert titles can differ from the static analytics-rule name. Search using a stable substring.

```kusto
SecurityAlert
| where TimeGenerated > ago(30d)
| where AlertName has "Network connection involving malicious IP"
| project
    TimeGenerated,
    AlertName,
    AlertSeverity,
    CompromisedEntity,
    Entities,
    ExtendedProperties,
    SystemAlertId
| order by TimeGenerated desc
```

## Query 5 - Review related incidents

```kusto
SecurityIncident
| where TimeGenerated > ago(30d)
| where Title has "Network connection involving malicious IP"
| project
    TimeGenerated,
    IncidentNumber,
    Title,
    Severity,
    Status,
    Classification,
    ClassificationReason,
    AlertIds
| order by TimeGenerated desc
```

## Analyst rule

Query results are evidence for investigation. An empty result must be reported as missing evidence rather than interpreted as proof that no activity occurred.