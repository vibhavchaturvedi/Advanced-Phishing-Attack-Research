# Detection Query Tuning Guide

> **Purpose:** Reduce false positives while maintaining detection effectiveness  
> **Audience:** Detection Engineers, SOC Analysts

---

## Overview

Effective detection engineering requires balancing sensitivity (catching real attacks) with specificity (avoiding false positives). This guide provides tuning strategies for the phishing detection queries in this repository.

---

## Tuning Methodology

### Phase 1: Baseline Assessment (Week 1)

1. Deploy queries in **audit mode** (no alerting)
2. Review all matches manually
3. Categorize results:
   - True Positive (TP): Real attack/suspicious activity
   - False Positive (FP): Legitimate activity incorrectly flagged
   - Benign True Positive (BTP): Suspicious but authorized activity

### Phase 2: Initial Tuning (Week 2-3)

1. Create exclusions for known FP sources
2. Adjust thresholds based on environment
3. Re-run queries and reassess

### Phase 3: Production Deployment (Week 4+)

1. Enable alerting for tuned queries
2. Establish feedback loop for ongoing tuning
3. Document all exclusions and rationale

---

## Common False Positive Sources

### Device Code Authentication

| FP Source | Description | Tuning Approach |
|-----------|-------------|-----------------|
| Azure CLI | IT admins using `az login` | Exclude by AppDisplayName or service accounts |
| PowerShell | MSAL.PS authentication | Exclude by UserAgent pattern |
| IoT Devices | Smart displays, conference rooms | Exclude specific device accounts |
| CI/CD Pipelines | Automated deployments | Exclude service principals |
| Developer Tools | VS Code Azure extension | Exclude by AppId |

**Exclusion Examples:**

```kusto
// Exclude legitimate device code usage
SigninLogs
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
// Exclusions
| where UserPrincipalName !in ("svc-azure-cli@domain.com", "svc-devops@domain.com")
| where AppDisplayName !in ("Azure CLI", "Azure PowerShell", "Visual Studio Code")
| where UserAgent !has "MSAL.PS"
// Continue with detection logic...
```

### VPS Sign-in Detection

| FP Source | Description | Tuning Approach |
|-----------|-------------|-----------------|
| Remote workers | VPN/cloud workspace users | Whitelist known VPN egress IPs |
| Security tools | Cloud-based security scanners | Whitelist tool IPs/UAs |
| Contractors | Third-party with cloud infrastructure | Establish baseline |
| Travel | Users connecting from hotels/airports | Combine with impossible travel |

**Exclusion Examples:**

```kusto
// VPS sign-in with exclusions
let VPSASNs = dynamic(["AS14061", "AS16276", "AS24940"]);
let KnownGoodIPs = dynamic(["203.0.113.50", "198.51.100.25"]);  // Your VPN egress
let KnownGoodApps = dynamic(["Zscaler Client Connector", "Palo Alto GlobalProtect"]);
SigninLogs
| where AutonomousSystemNumber in (VPSASNs)
| where IPAddress !in (KnownGoodIPs)
| where AppDisplayName !in (KnownGoodApps)
```

### OAuth Consent Alerts

| FP Source | Description | Tuning Approach |
|-----------|-------------|-----------------|
| Approved SaaS | IT-approved applications | Maintain approved app list |
| Developer testing | Internal app development | Exclude dev tenant/accounts |
| Microsoft apps | First-party Microsoft apps | Exclude known MS AppIds |

**Exclusion Examples:**

```kusto
// OAuth consent with approved app list
let ApprovedApps = dynamic([
    "00000002-0000-0ff1-ce00-000000000000",  // Office 365 Exchange Online
    "00000003-0000-0000-c000-000000000000",  // Microsoft Graph
    // Add your approved third-party apps
    "your-approved-app-id-1",
    "your-approved-app-id-2"
]);
AuditLogs
| where OperationName == "Consent to application"
| extend AppId = tostring(TargetResources[0].id)
| where AppId !in (ApprovedApps)
```

### Session Replay Detection

| FP Source | Description | Tuning Approach |
|-----------|-------------|-----------------|
| Load balancers | IP changes during session | Increase time threshold |
| VPN failover | Connection switches | Look for location, not just IP |
| Mobile roaming | Network handoffs | Exclude mobile apps |
| CDN/Proxy | Corporate proxy rotation | Whitelist corporate ranges |

---

## Threshold Tuning

### Risk Score Thresholds

| Environment Type | Initial Threshold | After Tuning |
|-----------------|-------------------|--------------|
| High security | 2-3 | 3-4 |
| Standard enterprise | 4-5 | 5-6 |
| High-volume/noisy | 6-7 | 7-8 |

### Time Window Thresholds

| Detection | Conservative | Aggressive |
|-----------|--------------|------------|
| Impossible travel | 4 hours | 2 hours |
| Session replay | 2 hours | 30 minutes |
| Post-auth data access | 1 hour | 15 minutes |
| Device registration | 12 hours | 4 hours |

### Count Thresholds

| Detection | Low Volume Env | High Volume Env |
|-----------|---------------|-----------------|
| Graph API requests/hour | 50 | 200 |
| Token polling attempts | 5 | 15 |
| Email downloads/hour | 50 | 200 |
| Unique endpoints accessed | 5 | 15 |

---

## Environment-Specific Tuning

### Small Organization (<500 users)

```kusto
// Tighter thresholds, individual review feasible
let AlertThreshold = 3;  // Lower threshold
let TimeWindow = 7d;     // Longer lookback
```

- Lower thresholds (more sensitivity)
- Manual review of all alerts
- Whitelist by individual user where needed

### Large Enterprise (>5000 users)

```kusto
// Higher thresholds to manage volume
let AlertThreshold = 6;  // Higher threshold
let TimeWindow = 24h;    // Shorter lookback for performance
```

- Higher thresholds
- Focus on high-severity combinations
- Automated enrichment required
- Tiered response based on user risk

### Regulated Industry (Finance, Healthcare, Government)

```kusto
// Maximum sensitivity with documented exclusions
let AlertThreshold = 2;  // Very low threshold
// All exclusions must be documented and approved
```

- Minimum thresholds
- Document every exclusion
- Regular exclusion review
- Compliance-aware tuning

---

## Tuning Specific Queries

### Device Code Phishing Detection

**Common Tuning Needs:**

1. **Service Account Exclusion**
```kusto
| where UserPrincipalName !startswith "svc-"
| where UserPrincipalName !endswith "@serviceaccounts.domain.com"
```

2. **Approved Application Exclusion**
```kusto
let ApprovedDeviceCodeApps = dynamic([
    "Azure CLI",
    "Microsoft Azure PowerShell",
    "Visual Studio Code"
]);
| where AppDisplayName !in (ApprovedDeviceCodeApps)
```

3. **Risk Score Adjustment**
```kusto
// Lower weight for common benign patterns
| extend RiskScore = 
    iff(AuthenticationProtocol == "deviceCode", 2, 0) +  // Reduced from 3
    iff(AutonomousSystemNumber in (VPSASNs), 3, 0) +     // Increased
    iff(UserAgent has "python", 3, 0)                     // Increased
```

### AiTM Session Replay Detection

**Common Tuning Needs:**

1. **Time Window Adjustment**
```kusto
// Increase from 30m to 60m for environments with VPN issues
| where TimeDeltaMinutes < 60
```

2. **Location Sensitivity**
```kusto
// Accept same country as less suspicious
| extend SameCountry = Location startswith AuthLocation
| extend RiskScore = iff(SameCountry, RiskScore - 2, RiskScore)
```

3. **Application Filtering**
```kusto
// Focus on high-value apps only
| where AppDisplayName in (
    "Microsoft Office 365 Portal",
    "Microsoft Graph",
    "Outlook Mobile",
    "Microsoft Teams"
)
```

### OAuth Consent Detection

**Common Tuning Needs:**

1. **Publisher Verification**
```kusto
// Lower risk for verified publishers
| join kind=leftouter (
    ServicePrincipals | where verifiedPublisher != ""
) on AppId
| extend RiskScore = iff(isnotempty(verifiedPublisher), RiskScore - 2, RiskScore)
```

2. **Internal App Handling**
```kusto
// Exclude apps from your tenant
| where AppHomeTenantId != "<your-tenant-id>"
```

---

## Exclusion Documentation Template

### Required Fields

```yaml
exclusion_id: EXC-2025-001
created_date: 2025-11-01
created_by: analyst@domain.com
approved_by: manager@domain.com
review_date: 2026-02-01

query_affected: DeviceCode-001

exclusion_type: UserPrincipalName
exclusion_value: svc-azure-automation@domain.com

justification: |
  This service account is used by IT automation for Azure resource 
  management via scheduled scripts. Device code auth is required 
  because the automation runs in a headless environment.

risk_acceptance: |
  Accepted by Security Manager. Compensating control: Service account
  activity is logged and reviewed weekly.

validation: |
  Verified legitimate use by reviewing automation scripts and 
  confirming with IT Operations team.
```

### Exclusion Review Process

1. **Quarterly Review**
   - Verify exclusion is still needed
   - Confirm use case hasn't changed
   - Check for suspicious activity from excluded entity

2. **Annual Audit**
   - Full review of all exclusions
   - Remove stale exclusions
   - Document changes

---

## Continuous Improvement

### Metrics to Track

| Metric | Target | Action if Not Met |
|--------|--------|-------------------|
| False Positive Rate | <20% | Tune thresholds, add exclusions |
| True Positive Rate | >80% | Lower thresholds, remove exclusions |
| Mean Time to Tune | <48h | Improve documentation, training |
| Alert Volume | Manageable | Increase thresholds |

### Feedback Loop

```
Detection Fires → Analyst Reviews → Classification
                                         │
                    ┌────────────────────┼────────────────────┐
                    │                    │                    │
                True Positive      False Positive      Needs More Info
                    │                    │                    │
              Investigate         Add Exclusion         Enrich Query
                    │                    │                    │
              Close Incident      Document & Test      Re-evaluate
```

---

## Sample Tuning Workflow

### Week 1: Deploy in Audit Mode

```kusto
// Add "AuditOnly" flag to track without alerting
| extend AuditOnly = true
| extend AlertSeverity = "Informational"
```

### Week 2: Analyze Results

```kusto
// Review audit results
AuditTable
| where QueryName == "DeviceCode-001"
| summarize 
    TotalAlerts = count(),
    TruePositives = countif(Validated == "TP"),
    FalsePositives = countif(Validated == "FP")
| extend FPRate = round(100.0 * FalsePositives / TotalAlerts, 2)
```

### Week 3: Implement Tuning

Apply exclusions and threshold changes based on analysis.

### Week 4: Production

Enable alerting with tuned queries.

---

*Document Version: 1.0 | Last Updated: November 2025*
