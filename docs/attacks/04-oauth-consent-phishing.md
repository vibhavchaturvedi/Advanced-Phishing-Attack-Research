# OAuth Consent Phishing: Complete Technical Analysis

> **Classification:** TLP:CLEAR  
> **Last Updated:** November 2025  
> **MITRE ATT&CK:** T1550.001, T1098.003, T1528

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Technical Background](#technical-background)
3. [Attack Methodology](#attack-methodology)
4. [Detection Engineering](#detection-engineering)
5. [Hunting Queries](#hunting-queries)
6. [Mitigation Strategies](#mitigation-strategies)
7. [References](#references)

---

## Executive Summary

OAuth consent phishing (also called "illicit consent grant" attacks) tricks users into granting permissions to attacker-controlled applications. Once consent is granted, attackers receive persistent access tokens enabling passwordless, MFA-bypassing access to victim resources for extended periods.

### Key Characteristics

| Attribute | Value |
|-----------|-------|
| **Attack Vector** | OAuth authorization prompt |
| **Target Assets** | Access tokens, refresh tokens, user data |
| **MFA Impact** | Complete bypass—consent grants don't require MFA |
| **Persistence** | Refresh tokens valid 90+ days |
| **Detection Difficulty** | Medium |
| **MITRE ATT&CK** | T1550.001, T1098.003 |

### Why This Attack is Critical

1. **Persistent Access:** Refresh tokens provide months of access
2. **No Credential Theft:** Attackers never see user passwords
3. **MFA Irrelevant:** Token-based access bypasses authentication
4. **User Trust:** Legitimate-looking consent prompts
5. **Difficult Revocation:** Users don't know to revoke app access

---

## Technical Background

### OAuth 2.0 Authorization Flow

```
┌──────────────────────────────────────────────────────────────────────────┐
│                   OAUTH AUTHORIZATION CODE FLOW                          │
└──────────────────────────────────────────────────────────────────────────┘

    User                App (Attacker)            Authorization Server
      │                       │                          │
      │ (1) Click link        │                          │
      │ ─────────────────────>│                          │
      │                       │                          │
      │ (2) Redirect to auth  │                          │
      │ <─────────────────────│                          │
      │                       │                          │
      │ (3) Authorization request                        │
      │ ────────────────────────────────────────────────>│
      │                       │                          │
      │ (4) Login + MFA (if not already authenticated)  │
      │ <────────────────────────────────────────────────│
      │                       │                          │
      │ (5) Consent prompt showing permissions          │
      │ <────────────────────────────────────────────────│
      │                       │                          │
      │ (6) User clicks "Accept"                        │
      │ ────────────────────────────────────────────────>│
      │                       │                          │
      │ (7) Authorization code to redirect_uri          │
      │ ─────────────────────>│ <────────────────────────│
      │                       │                          │
      │                       │ (8) Exchange code for tokens
      │                       │ ────────────────────────>│
      │                       │                          │
      │                       │ (9) Access + Refresh tokens
      │                       │ <────────────────────────│
      │                       │                          │
```

### Microsoft Entra ID Permission Types

| Permission Type | Description | Risk Level |
|----------------|-------------|------------|
| **Delegated** | Act on behalf of signed-in user | Varies |
| **Application** | Act without user context | High |

### High-Risk Permission Scopes

| Scope | Access Granted | Risk |
|-------|---------------|------|
| `Mail.ReadWrite` | Read/write all email | Critical |
| `Mail.Send` | Send email as user | Critical |
| `Files.ReadWrite.All` | Read/write all files | Critical |
| `User.ReadWrite.All` | Modify all users | Critical |
| `Directory.ReadWrite.All` | Modify directory | Critical |
| `offline_access` | Obtain refresh tokens | High |
| `openid profile email` | Basic identity | Low |

---

## Attack Methodology

### Attack Chain

```
Phase 1: Application Registration
├── Register multi-tenant application in Entra ID
├── Configure redirect URI (attacker-controlled)
├── Request sensitive permissions
└── May use verified publisher (if compromised)

Phase 2: Lure Creation
├── Craft phishing email with authorization URL
├── Create urgency (security verification, document access)
├── Use legitimate-looking app name and branding
└── Target specific users/organizations

Phase 3: Consent Acquisition
├── User clicks link → Microsoft authorization page
├── User sees consent prompt (legitimate Microsoft page)
├── User clicks "Accept" to grant permissions
└── Authorization code sent to attacker's redirect_uri

Phase 4: Token Acquisition
├── Exchange authorization code for tokens
├── Obtain access token (short-lived)
├── Obtain refresh token (long-lived)
└── Store tokens for persistent access

Phase 5: Data Exfiltration
├── Use access token to call Graph API
├── Read emails, files, contacts
├── Send emails as victim
├── Maintain access via refresh tokens
```

### Malicious Authorization URL Example

```
https://login.microsoftonline.com/common/oauth2/v2.0/authorize?
client_id=<attacker-app-id>
&response_type=code
&redirect_uri=https://attacker.com/callback
&response_mode=query
&scope=openid offline_access Mail.ReadWrite Mail.Send Files.ReadWrite.All
&state=<random>
```

### Deceptive Consent Prompt

Users see Microsoft's legitimate consent page:

```
┌─────────────────────────────────────────────────────────┐
│                                                         │
│              [Attacker App Logo]                        │
│                                                         │
│         "Secure Document Viewer"                        │
│          wants to access your account                   │
│                                                         │
│  This app would like to:                                │
│                                                         │
│  ✓ Read and write your mail                            │
│  ✓ Send mail on your behalf                            │
│  ✓ Read and write your files                           │
│  ✓ Maintain access to data you have given access to   │
│                                                         │
│  ┌──────────────┐    ┌──────────────┐                  │
│  │    Cancel    │    │    Accept    │                  │
│  └──────────────┘    └──────────────┘                  │
│                                                         │
└─────────────────────────────────────────────────────────┘
```

---

## Detection Engineering

### Key Detection Points

| Detection Point | Data Source | Indicator |
|-----------------|-------------|-----------|
| Consent granted | AuditLogs | "Consent to application" |
| High-risk scopes | AuditLogs | Mail.ReadWrite, Files.ReadWrite.All |
| New multi-tenant app | AuditLogs | "Add application" with multi-tenant |
| Token usage | MicrosoftGraphActivityLogs | API calls from new AppId |
| Rapid consent after app creation | AuditLogs | Consent < 24h after registration |

### Risk Scoring Model

```
Risk Score Calculation:

+5  High-risk permissions (Mail.ReadWrite, Files.ReadWrite.All)
+3  Multi-tenant application
+3  Unverified publisher
+2  offline_access scope requested
+2  Consent within 24h of app creation
+1  User is high-value target (executive, admin)

Score >= 7: Critical Alert
Score >= 5: High Alert
Score >= 3: Medium Alert
```

---

## Hunting Queries

### Query 1: High-Risk OAuth Consent Detection

```kusto
// Detect consent grants with dangerous permission scopes
let HighRiskScopes = dynamic([
    "Mail.ReadWrite", "Mail.Send", "Mail.ReadWrite.All",
    "Files.ReadWrite.All", "Sites.ReadWrite.All",
    "User.ReadWrite.All", "Directory.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All"
]);
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Consent to application"
| extend ConsentingUser = tostring(InitiatedBy.user.userPrincipalName)
| extend ConsentIP = tostring(InitiatedBy.user.ipAddress)
| extend TargetApp = tostring(TargetResources[0].displayName)
| extend AppId = tostring(TargetResources[0].id)
| extend Permissions = tostring(TargetResources[0].modifiedProperties)
| extend HasHighRiskScope = Permissions has_any (HighRiskScopes)
| extend HasOfflineAccess = Permissions has "offline_access"
| extend RiskScore = 
    iff(HasHighRiskScope, 5, 0) +
    iff(HasOfflineAccess, 2, 0)
| where RiskScore >= 5
| project
    TimeGenerated,
    ConsentingUser,
    ConsentIP,
    TargetApp,
    AppId,
    Permissions,
    RiskScore,
    CorrelationId
| order by RiskScore desc, TimeGenerated desc
```

### Query 2: New Application + Rapid Consent

```kusto
// Detect consent shortly after application registration
let NewApps = AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName == "Add application"
| extend AppId = tostring(TargetResources[0].id)
| extend AppName = tostring(TargetResources[0].displayName)
| extend Creator = tostring(InitiatedBy.user.userPrincipalName)
| project AppCreated = TimeGenerated, AppId, AppName, Creator;
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName == "Consent to application"
| extend AppId = tostring(TargetResources[0].id)
| extend AppName = tostring(TargetResources[0].displayName)
| extend ConsentUser = tostring(InitiatedBy.user.userPrincipalName)
| join kind=inner NewApps on AppId
| extend HoursSinceCreation = datetime_diff('hour', TimeGenerated, AppCreated)
| where HoursSinceCreation < 48
| project
    ConsentTime = TimeGenerated,
    ConsentUser,
    AppCreated,
    HoursSinceCreation,
    AppId,
    AppName,
    Creator
| order by HoursSinceCreation asc
```

### Query 3: OAuth Application API Activity

```kusto
// Track API activity from applications that received recent consent
let RecentConsents = AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Consent to application"
| extend AppId = tostring(TargetResources[0].id)
| extend ConsentUser = tostring(InitiatedBy.user.userPrincipalName)
| project ConsentTime = TimeGenerated, AppId, ConsentUser;
MicrosoftGraphActivityLogs
| where TimeGenerated > ago(7d)
| join kind=inner RecentConsents on AppId
| where TimeGenerated > ConsentTime
| summarize
    RequestCount = count(),
    UniqueEndpoints = dcount(RequestUri),
    Endpoints = make_set(RequestUri, 20),
    TotalBytes = sum(ResponseSizeBytes),
    FirstAccess = min(TimeGenerated),
    LastAccess = max(TimeGenerated)
    by AppId, ConsentUser, ConsentTime
| where RequestCount > 10
| project
    ConsentUser,
    AppId,
    ConsentTime,
    FirstAccess,
    LastAccess,
    RequestCount,
    UniqueEndpoints,
    TotalBytes,
    Endpoints
| order by RequestCount desc
```

### Query 4: OAuth + Device Code Combined Attack

```kusto
// Detect OAuth consent following device code authentication
let DeviceCodeAuth = SigninLogs
| where TimeGenerated > ago(7d)
| where AuthenticationProtocol == "deviceCode"
| where ResultType == 0
| project AuthTime = TimeGenerated, UserPrincipalName, AuthIP = IPAddress;
AuditLogs
| where TimeGenerated > ago(7d)
| where OperationName == "Consent to application"
| extend ConsentUser = tostring(InitiatedBy.user.userPrincipalName)
| extend AppName = tostring(TargetResources[0].displayName)
| extend AppId = tostring(TargetResources[0].id)
| join kind=inner DeviceCodeAuth on $left.ConsentUser == $right.UserPrincipalName
| where TimeGenerated between (AuthTime .. AuthTime + 1h)
| project
    ConsentTime = TimeGenerated,
    ConsentUser,
    AppName,
    AppId,
    AuthTime,
    AuthIP,
    MinutesBetween = datetime_diff('minute', TimeGenerated, AuthTime)
| order by MinutesBetween asc
```

---

## Mitigation Strategies

### Admin Consent Workflow

Require administrator approval for all third-party app consents:

```
Azure AD Settings:
├── Enterprise applications → Consent and permissions
├── User consent settings: "Do not allow user consent"
├── Admin consent workflow: Enable
└── Designate reviewers for consent requests
```

### Conditional Access for OAuth

Block consent from risky sign-ins:
```
Policy: "Block OAuth Consent from Risky Sessions"
├── Users: All
├── Cloud apps: Microsoft Graph, Office 365
├── Conditions: Sign-in risk = Medium or High
└── Grant: Block
```

### Application Governance

- Review all consented applications quarterly
- Revoke consent for unused applications
- Monitor for over-privileged applications
- Block unverified publishers

### User Training

Educate users to:
- Never consent to unexpected app requests
- Verify app publisher before consenting
- Report suspicious consent prompts to IT
- Understand what permissions mean

---

## References

1. Microsoft. "Protect against consent phishing." Microsoft Learn.
2. MITRE ATT&CK. "T1550.001 - Use Alternate Authentication Material."
3. Microsoft Security Blog. "Detecting and mitigating illicit consent grants."

---

*Document Version: 1.0 | Last Updated: November 2025*
