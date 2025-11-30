# Detection Engineering Guide

> **Purpose:** Framework for implementing phishing detection across Microsoft security stack  
> **Audience:** SOC Analysts, Detection Engineers, Security Architects

---

## Table of Contents

1. [Log Source Requirements](#log-source-requirements)
2. [Detection Maturity Model](#detection-maturity-model)
3. [Query Implementation Guidelines](#query-implementation-guidelines)
4. [Tuning Recommendations](#tuning-recommendations)
5. [Alert Prioritization](#alert-prioritization)
6. [Integration Patterns](#integration-patterns)

---

## Log Source Requirements

### Critical Log Sources

| Log Source | Table Name | Purpose | Retention |
|-----------|------------|---------|-----------|
| Sign-in Logs | `SigninLogs` | Authentication events | 30+ days |
| Non-Interactive Sign-ins | `AADNonInteractiveUserSignInLogs` | Service/app auth | 30+ days |
| Audit Logs | `AuditLogs` | Directory changes | 30+ days |
| Graph Activity Logs | `MicrosoftGraphActivityLogs` | API activity | 30+ days |
| Office Activity | `OfficeActivity` | M365 operations | 30+ days |
| Email Events | `EmailEvents` | Email telemetry | 30+ days |
| URL Click Events | `UrlClickEvents` | Link tracking | 30+ days |
| Device Network Events | `DeviceNetworkEvents` | Endpoint network | 30+ days |

### Enabling Required Logs

#### Graph Activity Logs
```
Azure Portal → Entra ID → Diagnostic settings → Add diagnostic setting
├── Select: MicrosoftGraphActivityLogs
├── Destination: Log Analytics workspace
└── Save
```

#### Sign-in Logs (Interactive + Non-Interactive)
```
Azure Portal → Entra ID → Diagnostic settings
├── Select: SigninLogs
├── Select: NonInteractiveUserSignInLogs
├── Select: ServicePrincipalSignInLogs
└── Destination: Log Analytics workspace
```

### Log Validation Query

```kusto
// Validate all required log sources are available
union withsource=TableName *
| where TimeGenerated > ago(1h)
| where TableName in (
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AuditLogs",
    "MicrosoftGraphActivityLogs",
    "OfficeActivity",
    "EmailEvents",
    "UrlClickEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents"
)
| summarize 
    RecordCount = count(),
    LatestRecord = max(TimeGenerated)
    by TableName
| extend 
    Status = iff(RecordCount > 0, "✓ Active", "✗ Missing"),
    Lag = datetime_diff('minute', now(), LatestRecord)
| project TableName, Status, RecordCount, Lag, LatestRecord
| order by TableName asc
```

---

## Detection Maturity Model

### Level 1: Basic Detection

**Capabilities:**
- Single-signal detections
- Known IOC matching
- Basic anomaly detection

**Queries:**
```kusto
// L1: Device Code Authentication (Single Signal)
SigninLogs
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
```

### Level 2: Correlated Detection

**Capabilities:**
- Multi-signal correlation
- Behavioral baseline comparison
- Time-window analysis

**Queries:**
```kusto
// L2: Device Code + Impossible Travel
let DeviceCodeAuth = SigninLogs | where AuthenticationProtocol == "deviceCode" | ...;
SigninLogs | join kind=inner DeviceCodeAuth on UserPrincipalName | ...
```

### Level 3: Advanced Detection

**Capabilities:**
- Multi-stage attack chain detection
- ML-assisted anomaly scoring
- Cross-tenant correlation

**Queries:**
```kusto
// L3: Full Attack Chain: Email → Auth → Data Access → Persistence
let EmailClicks = ...; let Auth = ...; let DataAccess = ...; let Persistence = ...;
union EmailClicks, Auth, DataAccess, Persistence | summarize by UserPrincipalName
```

---

## Query Implementation Guidelines

### Performance Optimization

```kusto
// BAD: Full table scan
SigninLogs
| where UserPrincipalName contains "admin"

// GOOD: Time-bounded with efficient filters
SigninLogs
| where TimeGenerated > ago(24h)
| where UserPrincipalName has "admin"
```

### Best Practices

1. **Always use time filters first**
   ```kusto
   | where TimeGenerated > ago(24h)
   ```

2. **Use `has` instead of `contains` for performance**
   ```kusto
   | where UserAgent has "python"  // Fast
   | where UserAgent contains "python"  // Slower
   ```

3. **Use `in` for multiple values**
   ```kusto
   | where ASN in ("AS14061", "AS16276", "AS24940")
   ```

4. **Summarize early to reduce data volume**
   ```kusto
   | summarize count() by UserPrincipalName
   | where count_ > 10
   ```

### Alert Rule Configuration

```yaml
# Example Sentinel Analytics Rule
name: "Device Code Phishing Detection"
description: "Detects device code authentication with suspicious indicators"
severity: High
enabled: true
query: |
  SigninLogs
  | where TimeGenerated > ago(1h)
  | where AuthenticationProtocol == "deviceCode"
  ...
queryFrequency: 1h
queryPeriod: 1h
triggerOperator: gt
triggerThreshold: 0
entityMappings:
  - entityType: Account
    fieldMappings:
      - identifier: FullName
        columnName: UserPrincipalName
  - entityType: IP
    fieldMappings:
      - identifier: Address
        columnName: IPAddress
```

---

## Tuning Recommendations

### False Positive Sources

| Detection | Common FP Source | Tuning |
|-----------|-----------------|--------|
| Device Code Auth | Azure CLI, PowerShell automation | Exclude known service accounts |
| VPS Sign-in | Cloud-based security tools | Whitelist known security vendor IPs |
| Graph API Activity | Backup solutions, compliance tools | Exclude known AppIds |
| Session Replay | Load balancers, VPN reconnections | Increase time threshold |

### Exclusion Patterns

```kusto
// Service account exclusion
| where UserPrincipalName !in ("svc-backup@domain.com", "svc-sync@domain.com")

// Known automation exclusion
| where AppDisplayName !in ("Azure CLI", "Microsoft Azure PowerShell")

// IP exclusion
| where IPAddress !in (known_good_ips)
```

### Threshold Tuning

Start conservative, then tighten:

| Parameter | Initial | After Tuning |
|-----------|---------|--------------|
| Time window | 2 hours | 30 minutes |
| IP count threshold | 3 | 2 |
| Risk score threshold | 3 | 5 |
| Request count | 50 | 20 |

---

## Alert Prioritization

### Severity Matrix

| Indicator Combination | Severity | Response Time |
|----------------------|----------|---------------|
| Device Code + VPS + Graph Recon | Critical | < 15 min |
| AiTM Session Replay | Critical | < 15 min |
| OAuth Consent + Data Access | High | < 1 hour |
| Device Code (single signal) | Medium | < 4 hours |
| VPS Sign-in (single signal) | Low | < 24 hours |

### Risk Scoring

```kusto
// Multi-signal risk scoring
| extend RiskScore = 
    iff(AuthenticationProtocol == "deviceCode", 3, 0) +
    iff(AutonomousSystemNumber in (VPSASNs), 2, 0) +
    iff(RiskLevelDuringSignIn in ("medium", "high"), 2, 0) +
    iff(UserAgent has "python", 2, 0)
| extend Priority = case(
    RiskScore >= 7, "Critical",
    RiskScore >= 5, "High",
    RiskScore >= 3, "Medium",
    "Low"
)
```

---

## Integration Patterns

### SOAR Playbook Integration

```yaml
# Logic App / Sentinel Automation
trigger: AnalyticsRule
actions:
  - GetUserDetails:
      userId: ${UserPrincipalName}
  - CheckRecentActivity:
      timeRange: 24h
  - IfHighRisk:
      condition: RiskScore >= 7
      actions:
        - RevokeUserSessions
        - NotifySOC
        - CreateIncident
```

### Threat Intelligence Integration

```kusto
// Join with TI feed
let TI_IPs = externaldata(IPAddress: string) 
    [@"https://ti-feed.example.com/malicious-ips.csv"];
SigninLogs
| where IPAddress in (TI_IPs)
```

### Workbook Dashboard

Key metrics to track:
- Device code authentications per day
- OAuth consents per week
- VPS-originated sign-ins
- Session replay detections
- Alert-to-incident ratio

---

*Document Version: 1.0 | Last Updated: November 2025*
