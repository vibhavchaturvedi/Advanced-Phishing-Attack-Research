# Required Log Sources Guide

> **Purpose:** Configuration guide for enabling telemetry required by detection queries  
> **Audience:** Security Engineers, SOC Managers, Azure Administrators

---

## Overview

This guide details the log sources required for effective detection of advanced phishing techniques. Proper configuration is essential—many organizations miss critical detections due to incomplete logging.

---

## Log Source Matrix

| Log Source | Table Name | Critical For | Default Enabled |
|-----------|------------|--------------|-----------------|
| Sign-in Logs | `SigninLogs` | All techniques | Yes (P1/P2) |
| Non-Interactive Sign-ins | `AADNonInteractiveUserSignInLogs` | Device code polling | Yes (P1/P2) |
| Audit Logs | `AuditLogs` | OAuth, persistence | Yes (P1/P2) |
| Microsoft Graph Activity | `MicrosoftGraphActivityLogs` | Post-compromise | **No** |
| Office 365 Activity | `OfficeActivity` | Inbox rules, data access | Requires config |
| Email Events | `EmailEvents` | Initial access | Requires M365 Defender |
| URL Click Events | `UrlClickEvents` | Phishing link tracking | Requires M365 Defender |
| Device Network Events | `DeviceNetworkEvents` | Blob URI, AiTM infra | Requires MDE |
| Device File Events | `DeviceFileEvents` | HTML smuggling | Requires MDE |

---

## Configuration Instructions

### 1. Microsoft Entra ID Diagnostic Settings

**Location:** Azure Portal → Microsoft Entra ID → Monitoring → Diagnostic settings

**Required Settings:**

```
Diagnostic Setting: "EntraID-to-Sentinel"
├── Logs:
│   ├── ☑ SignInLogs
│   ├── ☑ NonInteractiveUserSignInLogs
│   ├── ☑ ServicePrincipalSignInLogs
│   ├── ☑ ManagedIdentitySignInLogs
│   ├── ☑ AuditLogs
│   ├── ☑ ProvisioningLogs
│   ├── ☑ RiskyUsers
│   ├── ☑ UserRiskEvents
│   ├── ☑ RiskyServicePrincipals
│   ├── ☑ ServicePrincipalRiskEvents
│   └── ☑ MicrosoftGraphActivityLogs  ← CRITICAL - Often missed
│
└── Destination:
    └── ☑ Send to Log Analytics workspace
        └── Subscription: [Your subscription]
        └── Log Analytics workspace: [Your Sentinel workspace]
```

**PowerShell Configuration:**

```powershell
# Install required module
Install-Module Az.Monitor -Force

# Connect to Azure
Connect-AzAccount

# Get workspace resource ID
$workspaceId = (Get-AzOperationalInsightsWorkspace -ResourceGroupName "rg-sentinel" -Name "law-sentinel").ResourceId

# Get Entra ID resource ID
$entraId = "/providers/microsoft.aadiam"

# Define log categories
$logs = @(
    @{Category = "SignInLogs"; Enabled = $true}
    @{Category = "NonInteractiveUserSignInLogs"; Enabled = $true}
    @{Category = "ServicePrincipalSignInLogs"; Enabled = $true}
    @{Category = "ManagedIdentitySignInLogs"; Enabled = $true}
    @{Category = "AuditLogs"; Enabled = $true}
    @{Category = "ProvisioningLogs"; Enabled = $true}
    @{Category = "RiskyUsers"; Enabled = $true}
    @{Category = "UserRiskEvents"; Enabled = $true}
    @{Category = "MicrosoftGraphActivityLogs"; Enabled = $true}  # Critical!
)

# Create diagnostic setting
Set-AzDiagnosticSetting -ResourceId $entraId `
    -Name "EntraID-to-Sentinel" `
    -WorkspaceId $workspaceId `
    -Log $logs
```

### 2. Microsoft Graph Activity Logs (Critical)

This is the **most commonly missed** log source, yet it's essential for detecting post-compromise activity.

**Enabling via Azure Portal:**

1. Navigate to: Azure Portal → Microsoft Entra ID
2. Go to: Monitoring → Diagnostic settings
3. Click: + Add diagnostic setting
4. Check: ☑ MicrosoftGraphActivityLogs
5. Select: Send to Log Analytics workspace
6. Save

**Verification Query:**

```kusto
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(1h)
| summarize count() by bin(TimeGenerated, 5m)
```

**Expected Data:**
- RequestUri (Graph API endpoints accessed)
- RequestMethod (GET, POST, etc.)
- ResponseStatusCode
- UserId
- AppId
- IPAddress

### 3. Office 365 Activity Logs

**Location:** Microsoft 365 Defender → Settings → Audit → Audit log search

**Enable Unified Audit Logging:**

```powershell
# Connect to Exchange Online
Connect-ExchangeOnline

# Enable audit logging
Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled $true

# Verify
Get-AdminAuditLogConfig | Select UnifiedAuditLogIngestionEnabled
```

**Sentinel Data Connector:**

1. Microsoft Sentinel → Data connectors
2. Search: "Office 365"
3. Open connector page
4. Enable: ☑ Exchange, ☑ SharePoint, ☑ Teams
5. Apply changes

### 4. Microsoft Defender for Office 365 (Email Events)

**Prerequisites:**
- Microsoft Defender for Office 365 Plan 1 or Plan 2
- Microsoft 365 E5 or equivalent

**Sentinel Integration:**

1. Microsoft Sentinel → Data connectors
2. Search: "Microsoft 365 Defender"
3. Open connector page
4. Connect incidents & alerts
5. Enable raw data streaming:
   - ☑ EmailEvents
   - ☑ EmailUrlInfo
   - ☑ EmailAttachmentInfo
   - ☑ UrlClickEvents

**Verification:**

```kusto
EmailEvents
| where TimeGenerated > ago(1h)
| summarize count() by DeliveryAction
```

### 5. Microsoft Defender for Endpoint (Device Telemetry)

**Prerequisites:**
- Microsoft Defender for Endpoint Plan 2
- Devices onboarded to MDE

**Sentinel Integration:**

1. Microsoft Sentinel → Data connectors
2. Search: "Microsoft 365 Defender"
3. Ensure raw data streaming includes:
   - ☑ DeviceEvents
   - ☑ DeviceNetworkEvents
   - ☑ DeviceFileEvents
   - ☑ DeviceProcessEvents
   - ☑ DeviceLogonEvents

---

## Validation Queries

Run these queries to verify log sources are properly configured:

### Complete Validation Script

```kusto
// Log Source Health Check
let RequiredTables = dynamic([
    "SigninLogs",
    "AADNonInteractiveUserSignInLogs",
    "AuditLogs",
    "MicrosoftGraphActivityLogs",
    "OfficeActivity",
    "EmailEvents",
    "UrlClickEvents",
    "DeviceNetworkEvents",
    "DeviceFileEvents"
]);
union withsource=TableName *
| where TimeGenerated > ago(1h)
| where TableName in (RequiredTables)
| summarize 
    RecordCount = count(),
    LatestRecord = max(TimeGenerated),
    OldestRecord = min(TimeGenerated)
    by TableName
| extend 
    Status = iff(RecordCount > 0, "✓ Active", "✗ Missing"),
    LagMinutes = datetime_diff('minute', now(), LatestRecord),
    RecordsPerMinute = round(RecordCount / 60.0, 2)
| project 
    TableName, 
    Status, 
    RecordCount, 
    RecordsPerMinute,
    LagMinutes, 
    LatestRecord
| order by TableName asc
```

### Individual Table Checks

```kusto
// SigninLogs - Check for device code auth capability
SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationProtocol == "deviceCode"
| summarize Count = count() by AuthenticationProtocol
| extend Status = iff(Count > 0, "Device code logging active", "No device code auth observed")

// MicrosoftGraphActivityLogs - Critical check
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(24h)
| summarize 
    TotalRequests = count(),
    UniqueUsers = dcount(UserId),
    UniqueApps = dcount(AppId)
| extend Status = iff(TotalRequests > 100, "✓ Active", "⚠ Low volume - verify config")

// OfficeActivity - Inbox rule monitoring
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation has "InboxRule"
| summarize Count = count() by Operation
```

---

## Troubleshooting

### Issue: MicrosoftGraphActivityLogs Empty

**Causes:**
1. Diagnostic setting not configured
2. Recently enabled (can take up to 24h)
3. No Graph API activity in tenant

**Resolution:**
1. Verify diagnostic setting includes MicrosoftGraphActivityLogs
2. Wait 24 hours after enabling
3. Generate test traffic: Open Outlook Web App, send email

### Issue: SigninLogs Missing AuthenticationProtocol

**Cause:** Older log schema or missing data

**Resolution:**
1. Verify Entra ID license (P1/P2 required for full telemetry)
2. Check for schema updates

### Issue: DeviceNetworkEvents Empty

**Causes:**
1. MDE not deployed
2. Sentinel connector not configured
3. Devices not onboarded

**Resolution:**
1. Verify MDE deployment status
2. Check M365 Defender data connector
3. Onboard test device and verify events

---

## Retention Recommendations

| Log Type | Minimum Retention | Recommended | Notes |
|----------|------------------|-------------|-------|
| SigninLogs | 30 days | 90 days | Critical for investigation |
| AuditLogs | 30 days | 90 days | Compliance requirements |
| MicrosoftGraphActivityLogs | 30 days | 90 days | Post-compromise analysis |
| OfficeActivity | 30 days | 90 days | BEC investigation |
| Email/URL Events | 30 days | 90 days | Phishing analysis |
| Device Events | 30 days | 90 days | Endpoint investigation |

---

## Cost Considerations

### High-Volume Tables

| Table | Typical Volume | Cost Impact |
|-------|---------------|-------------|
| MicrosoftGraphActivityLogs | High | Medium-High |
| DeviceNetworkEvents | Very High | High |
| SigninLogs | Medium | Low-Medium |

### Cost Optimization

1. **Basic Logs tier** for high-volume, low-query tables
2. **Data Collection Rules** to filter unnecessary events
3. **Archive** older data to cold storage

---

*Document Version: 1.0 | Last Updated: November 2025*
