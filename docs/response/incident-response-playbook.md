# Incident Response Playbook: Token-Based Phishing Attacks

> **Purpose:** Step-by-step response procedures for device code, AiTM, and OAuth phishing  
> **Audience:** SOC Analysts, Incident Responders, Security Engineers

---

## Table of Contents

1. [Triage & Classification](#triage--classification)
2. [Immediate Containment](#immediate-containment)
3. [Investigation Procedures](#investigation-procedures)
4. [Eradication](#eradication)
5. [Recovery](#recovery)
6. [Post-Incident Activities](#post-incident-activities)

---

## Triage & Classification

### Attack Type Identification

| Indicator | Attack Type | Priority |
|-----------|-------------|----------|
| `AuthenticationProtocol == "deviceCode"` | Device Code Phishing | Critical |
| Session from multiple IPs in short time | AiTM / Session Replay | Critical |
| OAuth consent followed by Graph API access | OAuth Consent Phishing | High |
| Sign-in from VPS after email click | Possible Compromise | High |

### Severity Classification

```
CRITICAL (P1) - Response: < 15 minutes
├── Confirmed device code phishing with data access
├── Session replay with ongoing mailbox access
├── Executive/admin account compromised

HIGH (P2) - Response: < 1 hour
├── Suspicious device code auth + VPS origin
├── OAuth consent with high-risk permissions
├── Multiple users showing similar patterns

MEDIUM (P3) - Response: < 4 hours
├── Single device code auth, no subsequent activity
├── OAuth consent with low-risk permissions
├── VPS sign-in without other indicators

LOW (P4) - Response: < 24 hours
├── False positive investigation
├── Hunting query refinement
├── Pattern documentation
```

---

## Immediate Containment

### Phase 1: Stop Active Access (0-15 minutes)

#### Step 1: Revoke All Sessions

**PowerShell:**
```powershell
# Connect to Microsoft Graph
Connect-MgGraph -Scopes "User.ReadWrite.All", "Directory.ReadWrite.All"

# Revoke all sessions for compromised user
$userId = "compromised.user@domain.com"
Revoke-MgUserSignInSession -UserId $userId

# Verify revocation
Get-MgUser -UserId $userId | Select DisplayName, @{N='SignInSessionsValidFromDateTime';E={$_.SignInSessionsValidFromDateTime}}
```

**Azure Portal:**
```
Entra ID → Users → [User] → Revoke sessions
```

#### Step 2: Force Password Reset

```powershell
# Force password change on next login
Update-MgUser -UserId $userId -PasswordProfile @{
    ForceChangePasswordNextSignIn = $true
}
```

#### Step 3: Disable Account (if severe)

```powershell
# Disable account entirely
Update-MgUser -UserId $userId -AccountEnabled $false
```

### Phase 2: Prevent Lateral Movement (15-30 minutes)

#### Step 4: Review and Revoke OAuth Consents

```powershell
# List all OAuth grants for user
$grants = Get-MgUserOAuth2PermissionGrant -UserId $userId -All
$grants | ForEach-Object {
    Write-Host "AppId: $($_.ClientId), Scope: $($_.Scope), ConsentType: $($_.ConsentType)"
}

# Revoke suspicious grant
Remove-MgOAuth2PermissionGrant -OAuth2PermissionGrantId <grant-id>
```

#### Step 5: Remove Suspicious Devices

```powershell
# List registered devices
$devices = Get-MgUserRegisteredDevice -UserId $userId -All
$devices | ForEach-Object {
    Get-MgDevice -DeviceId $_.Id | Select DisplayName, DeviceId, ApproximateLastSignInDateTime, TrustType
}

# Remove suspicious device
Remove-MgDevice -DeviceId <device-id>
```

#### Step 6: Check and Remove Inbox Rules

**PowerShell (Exchange Online):**
```powershell
Connect-ExchangeOnline

# List inbox rules
Get-InboxRule -Mailbox $userId | Select Name, Description, Enabled, ForwardTo, RedirectTo, DeleteMessage

# Remove malicious rule
Remove-InboxRule -Mailbox $userId -Identity "Suspicious Rule Name"
```

---

## Investigation Procedures

### Evidence Collection

#### KQL: Full User Activity Timeline

```kusto
let TargetUser = "compromised.user@domain.com";
let InvestigationStart = ago(14d);
union
(SigninLogs 
| where TimeGenerated > InvestigationStart 
| where UserPrincipalName == TargetUser
| project TimeGenerated, Source="SignIn", Activity=AppDisplayName, Details=strcat(IPAddress, " (", Location, ")"), Result=ResultType),
(AuditLogs 
| where TimeGenerated > InvestigationStart 
| where TargetResources has TargetUser or InitiatedBy has TargetUser
| project TimeGenerated, Source="Audit", Activity=OperationName, Details=tostring(TargetResources), Result=Result),
(OfficeActivity 
| where TimeGenerated > InvestigationStart 
| where UserId == TargetUser
| project TimeGenerated, Source="Office", Activity=Operation, Details=OfficeObjectId, Result=ResultStatus),
(MicrosoftGraphActivityLogs 
| where TimeGenerated > InvestigationStart 
| where UserId == TargetUser
| project TimeGenerated, Source="GraphAPI", Activity=RequestMethod, Details=RequestUri, Result=tostring(ResponseStatusCode))
| order by TimeGenerated asc
```

#### KQL: Identify Compromised Data

```kusto
let TargetUser = "compromised.user@domain.com";
let CompromiseTime = datetime(2025-11-15T10:00:00Z);  // Adjust based on investigation
MicrosoftGraphActivityLogs
| where TimeGenerated > CompromiseTime
| where UserId == TargetUser
| where RequestUri has_any ("/messages", "/mailFolders", "/drive", "/files")
| where RequestMethod == "GET"
| summarize 
    TotalRequests = count(),
    TotalBytes = sum(ResponseSizeBytes),
    Endpoints = make_set(RequestUri, 100)
    by UserId, bin(TimeGenerated, 1h)
| extend DataMB = round(TotalBytes / 1048576.0, 2)
| project TimeGenerated, UserId, TotalRequests, DataMB, Endpoints
| order by TimeGenerated asc
```

#### KQL: Identify Attack Origin

```kusto
let TargetUser = "compromised.user@domain.com";
// Find the initial device code authentication
SigninLogs
| where TimeGenerated > ago(14d)
| where UserPrincipalName == TargetUser
| where AuthenticationProtocol == "deviceCode"
| project 
    TimeGenerated,
    IPAddress,
    Location,
    UserAgent,
    AutonomousSystemNumber,
    AppDisplayName,
    ResultType
| order by TimeGenerated asc
| take 10
```

### Scope Assessment

**Questions to Answer:**
1. How many users are affected?
2. What data was accessed/exfiltrated?
3. Were any accounts used for lateral movement?
4. Are there indicators of persistence?
5. Was the attack targeted or opportunistic?

```kusto
// Find other potential victims (same attack pattern)
let AttackerIP = "<attacker-ip>";
let AttackTime = datetime(2025-11-15T10:00:00Z);
SigninLogs
| where TimeGenerated between (AttackTime - 1h .. AttackTime + 1h)
| where IPAddress == AttackerIP or UserAgent has "python-requests"
| summarize Users = make_set(UserPrincipalName) by IPAddress, UserAgent
```

---

## Eradication

### Remove Attacker Access

#### Checklist:
- [ ] All sessions revoked for affected users
- [ ] Passwords reset for affected users
- [ ] Malicious OAuth apps removed tenant-wide
- [ ] Suspicious devices removed from Entra ID
- [ ] Inbox rules reviewed and cleaned
- [ ] MFA methods reviewed (no attacker-added methods)

### Tenant-Wide OAuth Cleanup

```powershell
# Find all consents to suspicious app
$suspiciousAppId = "<malicious-app-id>"
$allGrants = Get-MgOAuth2PermissionGrant -All | Where-Object { $_.ClientId -eq $suspiciousAppId }

# Revoke all
$allGrants | ForEach-Object {
    Remove-MgOAuth2PermissionGrant -OAuth2PermissionGrantId $_.Id
}

# Block the application
Update-MgServicePrincipal -ServicePrincipalId $suspiciousAppId -AccountEnabled $false
```

---

## Recovery

### Restore User Access

```powershell
# Re-enable account
Update-MgUser -UserId $userId -AccountEnabled $true

# User should:
# 1. Reset password
# 2. Re-register MFA
# 3. Review and approve OAuth apps
# 4. Check email forwarding settings
```

### Monitoring Enhancement

Deploy additional monitoring for 30 days:
```kusto
// Create watchlist for affected users
let WatchlistUsers = dynamic(["user1@domain.com", "user2@domain.com"]);
SigninLogs
| where UserPrincipalName in (WatchlistUsers)
| where ResultType == 0
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName
```

---

## Post-Incident Activities

### Lessons Learned

Document:
- Attack timeline
- Detection gaps
- Response delays
- Recommendations

### Control Improvements

| Gap Identified | Remediation | Timeline |
|---------------|-------------|----------|
| Device code flow enabled | Block via Conditional Access | Immediate |
| User consent allowed | Require admin consent | 1 week |
| No phishing-resistant MFA | Deploy FIDO2 keys | 1 month |

### Reporting

**Internal Report Elements:**
- Executive summary
- Technical timeline
- Impact assessment
- Remediation actions
- Recommendations

**External Notifications:**
- Legal/compliance (if data breach)
- Affected customers (if applicable)
- Regulatory bodies (if required)

---

## Quick Reference Commands

### PowerShell Cheat Sheet

```powershell
# Connect
Connect-MgGraph -Scopes "User.ReadWrite.All", "Directory.ReadWrite.All", "AuditLog.Read.All"
Connect-ExchangeOnline

# Revoke sessions
Revoke-MgUserSignInSession -UserId "user@domain.com"

# List OAuth grants
Get-MgUserOAuth2PermissionGrant -UserId "user@domain.com" -All

# List devices
Get-MgUserRegisteredDevice -UserId "user@domain.com" -All

# List inbox rules
Get-InboxRule -Mailbox "user@domain.com"

# Disable account
Update-MgUser -UserId "user@domain.com" -AccountEnabled $false
```

---

*Document Version: 1.0 | Last Updated: November 2025*
