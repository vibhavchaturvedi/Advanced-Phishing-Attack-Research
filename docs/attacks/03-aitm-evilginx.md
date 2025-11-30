# Adversary-in-the-Middle (AiTM) Phishing: Complete Technical Analysis

> **Classification:** TLP:CLEAR  
> **Last Updated:** November 2025  
> **MITRE ATT&CK:** T1557, T1539, T1550.001

---

## Table of Contents

1. [Executive Summary](#executive-summary)
2. [Technical Background](#technical-background)
3. [Attack Frameworks](#attack-frameworks)
4. [Attack Methodology](#attack-methodology)
5. [Threat Actor Analysis](#threat-actor-analysis)
6. [Detection Engineering](#detection-engineering)
7. [Hunting Queries](#hunting-queries)
8. [Mitigation Strategies](#mitigation-strategies)
9. [References](#references)

---

## Executive Summary

Adversary-in-the-Middle (AiTM) phishing attacks use reverse proxy techniques to intercept authentication sessions in real-time, capturing both credentials AND session tokens/cookies as victims complete multi-factor authentication. This technique renders traditional MFA protections ineffective.

### Key Characteristics

| Attribute | Value |
|-----------|-------|
| **Attack Vector** | Phishing email/link to attacker-controlled proxy |
| **Target Assets** | Credentials, session cookies, access tokens |
| **MFA Impact** | Complete bypass—captures post-MFA session tokens |
| **Detection Difficulty** | Medium-High |
| **Tools** | Evilginx, Modlishka, Muraena, EvilnoVNC |
| **Availability** | Phishing-as-a-Service (PhaaS) platforms |

### Why This Attack is Critical

1. **Real-Time Session Hijacking:** Captures authenticated session tokens
2. **MFA Bypass:** Works against all MFA methods except phishing-resistant options
3. **Widely Available:** Open-source tools and PhaaS services
4. **Difficult to Distinguish:** Proxied site looks identical to legitimate site
5. **Immediate Access:** No need to crack passwords or wait for tokens

---

## Technical Background

### How AiTM Works

```
┌─────────────────────────────────────────────────────────────────────────┐
│                        AiTM ATTACK ARCHITECTURE                         │
└─────────────────────────────────────────────────────────────────────────┘

    Victim                    Attacker Proxy                  Legitimate IdP
      │                            │                               │
      │ (1) Click phishing link    │                               │
      │ ──────────────────────────>│                               │
      │                            │                               │
      │ (2) Proxy requests login   │                               │
      │                            │ ─────────────────────────────>│
      │                            │                               │
      │ (3) IdP returns login page │                               │
      │                            │ <─────────────────────────────│
      │                            │                               │
      │ (4) Proxy forwards page    │ (Attacker URL in address bar) │
      │ <──────────────────────────│                               │
      │                            │                               │
      │ (5) User enters creds      │                               │
      │ ──────────────────────────>│ [CAPTURED BY ATTACKER]        │
      │                            │                               │
      │ (6) Proxy forwards creds   │                               │
      │                            │ ─────────────────────────────>│
      │                            │                               │
      │ (7) IdP requests MFA       │                               │
      │                            │ <─────────────────────────────│
      │                            │                               │
      │ (8) Proxy forwards MFA     │                               │
      │ <──────────────────────────│                               │
      │                            │                               │
      │ (9) User completes MFA     │                               │
      │ ──────────────────────────>│                               │
      │                            │                               │
      │ (10) Proxy forwards MFA    │                               │
      │                            │ ─────────────────────────────>│
      │                            │                               │
      │ (11) IdP returns session   │                               │
      │      token/cookies         │                               │
      │                            │ <─────────────────────────────│
      │                            │  [SESSION TOKEN CAPTURED]     │
      │                            │                               │
      │ (12) Proxy may forward to  │                               │
      │      legitimate site       │                               │
      │ <──────────────────────────│                               │
      │                            │                               │
      ▼                            ▼                               ▼
   Victim thinks                Attacker has:               Session created
   auth succeeded               - Credentials               for victim
                                - Session token             
                                - MFA bypassed              
```

### Session Token Types Captured

| Token Type | Description | Attacker Use |
|------------|-------------|--------------|
| **Session Cookie** | HTTP cookie maintaining session state | Direct session replay |
| **Access Token (JWT)** | Bearer token for API authorization | API access |
| **Refresh Token** | Long-lived token for session renewal | Persistent access |
| **ID Token** | OpenID Connect identity assertion | Identity information |

### Why MFA Doesn't Help

MFA protects the **authentication step**—verifying the user's identity. However:

1. The victim completes MFA normally (to the real IdP)
2. The IdP issues a valid session token
3. The proxy captures this token in transit
4. The attacker uses the token—no MFA required for token use

```
Traditional Phishing:        AiTM Phishing:
─────────────────────        ─────────────────
Steal credentials            Steal credentials
     ↓                            ↓
Attempt login                Proxy login to real IdP
     ↓                            ↓
MFA BLOCKS ACCESS            Victim completes MFA
     ✗ FAILED                     ↓
                             Session token returned
                                  ↓
                             ATTACKER HAS TOKEN
                                  ✓ SUCCESS
```

---

## Attack Frameworks

### Evilginx

The most widely used AiTM framework, now in version 3.x with enhanced capabilities.

**Capabilities:**
- Reverse proxy for any web application
- Automatic session capture
- Phishlet templates for common targets (Microsoft, Google, etc.)
- Custom JavaScript injection
- Real-time credential/token logging

**Architecture:**
```
Evilginx Server
├── NGINX reverse proxy
├── TLS certificate (Let's Encrypt)
├── Phishlet configuration
├── Session database
└── API for management

Phishlet Structure:
├── Target domain mappings
├── Auth URLs to intercept
├── Cookie names to capture
├── JavaScript injection points
└── Redirect configuration
```

**Example Microsoft 365 Phishlet (Simplified):**
```yaml
name: 'o365'
author: '@kgretzky'
min_ver: '3.0.0'

proxy_hosts:
  - { phish_sub: 'login', orig_sub: 'login', domain: 'microsoftonline.com', ... }
  - { phish_sub: 'www', orig_sub: 'www', domain: 'office.com', ... }

auth_tokens:
  - domain: 'login.microsoftonline.com'
    keys: ['ESTSAUTH', 'ESTSAUTHPERSISTENT', 'SignInStateCookie']
  - domain: '.microsoft.com'
    keys: ['buid', 'esctx', 'MUID']

credentials:
  username:
    key: 'login'
    search: '(.*)'
    type: 'post'
  password:
    key: 'passwd'
    search: '(.*)'
    type: 'post'
```

### Other AiTM Frameworks

| Framework | Description | Features |
|-----------|-------------|----------|
| **Modlishka** | Polish-developed reverse proxy | Auto-cert, credential logging |
| **Muraena** | Go-based AiTM proxy | Configurable, active development |
| **EvilnoVNC** | Browser-based proxy via noVNC | Bypasses JavaScript detection |
| **Gophish + EvilginxPoC** | Combined phishing + AiTM | Campaign management |

### Phishing-as-a-Service (PhaaS) Platforms

Commercial and criminal platforms offering AiTM capabilities:

| Platform | Targets | Price | Notes |
|----------|---------|-------|-------|
| **Caffeine** | Microsoft 365 | $250+/month | User-friendly interface |
| **Robin Banks** | Banking | Varies | Financial sector focus |
| **W3LL Panel** | Microsoft 365 | $500+/month | Advanced BEC features |
| **Greatness** | Microsoft 365 | $120+/month | Telegram-based support |

---

## Attack Methodology

### Pre-Attack Setup

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    AiTM ATTACK PREPARATION                              │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│ 1. Infrastructure Setup                                                 │
│    ├── Acquire VPS (DigitalOcean, OVH, Hetzner)                        │
│    ├── Register lookalike domain (microsft-login.com)                   │
│    ├── Obtain TLS certificate (Let's Encrypt)                          │
│    └── Deploy Evilginx or similar framework                            │
│                                                                         │
│ 2. Phishlet Configuration                                               │
│    ├── Configure target domains (login.microsoftonline.com)            │
│    ├── Set auth token capture rules                                     │
│    ├── Configure credential extraction                                  │
│    └── Test against target application                                  │
│                                                                         │
│ 3. Phishing Lure Creation                                               │
│    ├── Design email template                                            │
│    ├── Create urgency/legitimacy                                        │
│    ├── Generate tracking links                                          │
│    └── Prepare redirect landing page                                    │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Attack Execution

**Phase 1: Lure Delivery**

Typical lure themes observed:
- Payment remittance notifications
- Shared document access
- Password expiration warnings
- Voicemail notifications
- LinkedIn verification
- IT security alerts

**Example Email:**
```
Subject: ACTION REQUIRED: Document Shared - "Q4_Budget_Final.xlsx"

Sarah Johnson has shared a document with you.

[View Document]
https://login.microsft-secure.com/files/q4budget

This link will expire in 24 hours.
```

**Phase 2: Proxy Interaction**

1. Victim clicks link → Evilginx proxy
2. Proxy fetches real Microsoft login
3. Login page rendered with attacker URL
4. Victim enters credentials → Captured
5. Proxy forwards to Microsoft
6. Microsoft requests MFA
7. Proxy forwards MFA request
8. Victim completes MFA → MFA captured
9. Microsoft issues session tokens
10. Proxy captures tokens → Attack successful

**Phase 3: Post-Compromise**

Immediate attacker actions:
```
1. Session Replay
   └── Import captured cookies into browser
   └── Access victim's Microsoft 365 directly

2. Email Harvesting
   └── Search for sensitive keywords
   └── Download attachments

3. Persistence
   └── Add inbox rules (forwarding)
   └── Register OAuth application
   └── Modify MFA settings

4. Lateral Movement
   └── Send internal phishing emails
   └── Access shared resources
   └── Harvest credentials from emails
```

---

## Threat Actor Analysis

### Storm-0485

**Profile:**
- Prolific AiTM operator
- Uses Evilginx extensively
- Payment remittance and document lures
- Targets enterprise organizations

**TTPs:**
- Email delivery via compromised accounts
- Lookalike domains with typosquatting
- Session replay within minutes of capture
- Inbox rule creation for persistence

### Star Blizzard (SEABORGIUM)

**Profile:**
- Russian state-sponsored (FSB)
- Targets government, think tanks, defense
- Long-running espionage campaigns
- Highly persistent

**TTPs:**
- Spear-phishing with extensive reconnaissance
- Custom Evilginx deployments
- Long-term mailbox monitoring
- Credential harvesting for later use

### DEV-1101 / Caffeine Operators

**Profile:**
- Phishing-as-a-Service providers
- Enable less sophisticated actors
- High volume of attacks
- Financial motivation

---

## Detection Engineering

### Detection Strategy

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    AiTM DETECTION LAYERS                                │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│ Layer 1: Pre-Attack                                                     │
│ ├── Domain monitoring (lookalike detection)                            │
│ ├── TLS certificate transparency monitoring                            │
│ └── Threat intelligence on known AiTM infrastructure                   │
│                                                                         │
│ Layer 2: Attack Execution                                               │
│ ├── Email link to suspicious domain                                     │
│ ├── Sign-in from VPS/proxy infrastructure                              │
│ └── Anomalous sign-in patterns                                          │
│                                                                         │
│ Layer 3: Session Replay                                                 │
│ ├── Session token used from different IP than authentication           │
│ ├── Impossible travel detection                                         │
│ ├── SessionId reuse across multiple IPs                                │
│ └── Token used from known VPS ASNs                                      │
│                                                                         │
│ Layer 4: Post-Compromise                                                │
│ ├── Inbox rule creation                                                 │
│ ├── OAuth application consent                                           │
│ ├── MFA modification                                                    │
│ └── Mass data access                                                    │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Key Detection Indicators

#### Authentication Indicators

| Indicator | Detection Logic |
|-----------|-----------------|
| VPS sign-in | AutonomousSystemNumber in known VPS ASNs |
| Session replay | Same SessionId from multiple IPs within short timeframe |
| Impossible travel | Location change faster than physically possible |
| Token replay | Access token used from different IP than authentication |

#### Infrastructure Indicators

| Indicator | Detection Logic |
|-----------|-----------------|
| Lookalike domains | Domain similar to microsoft.com, office.com |
| New certificates | Recently issued certificates for suspicious domains |
| Proxy headers | X-Forwarded-For or similar headers in logs |

### Session Replay Detection Logic

```
Detection Logic:

1. Capture all successful authentications
2. Track SessionId ↔ IP address mapping
3. Alert when:
   - Same SessionId appears from different IP
   - Time between different IPs < 2 hours
   - Location delta impossible (>500 miles in <30 min)
```

---

## Hunting Queries

### Query 1: Session Token Replay Detection

```kusto
// Detect session token replay from multiple IP addresses
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| extend SessionId = coalesce(
    tostring(parse_json(AuthenticationDetails)[0].sessionId),
    CorrelationId
)
| where isnotempty(SessionId)
| summarize
    IPAddresses = make_set(IPAddress),
    Locations = make_set(Location),
    UserAgents = make_set(UserAgent),
    ASNs = make_set(AutonomousSystemNumber),
    Apps = make_set(AppDisplayName),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated),
    SignInCount = count()
    by UserPrincipalName, SessionId
| where array_length(IPAddresses) > 1
| extend TimeDeltaMinutes = datetime_diff('minute', LastSeen, FirstSeen)
| where TimeDeltaMinutes < 120  // 2 hours
| extend SuspicionScore = 
    array_length(IPAddresses) * 2 +
    array_length(Locations) * 3 +
    iff(TimeDeltaMinutes < 30, 5, 0)
| where SuspicionScore >= 5
| project
    UserPrincipalName,
    SessionId,
    IPAddresses,
    Locations,
    ASNs,
    TimeDeltaMinutes,
    SuspicionScore,
    FirstSeen,
    LastSeen,
    SignInCount
| order by SuspicionScore desc
```

### Query 2: Authentication from VPS Infrastructure

```kusto
// Detect successful MFA authentication from known VPS providers
let VPSASNs = dynamic([
    "AS14061",   // DigitalOcean
    "AS16276",   // OVH
    "AS24940",   // Hetzner
    "AS14618",   // AWS EC2
    "AS396982",  // Google Cloud
    "AS8075",    // Microsoft Azure
    "AS13335",   // Cloudflare
    "AS20473",   // Vultr
    "AS63949",   // Linode/Akamai
    "AS46606",   // Unified Layer
    "AS36352",   // ColoCrossing
    "AS16509",   // AWS (secondary)
    "AS15169"    // Google (secondary)
]);
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == 0
| where AutonomousSystemNumber in (VPSASNs)
// Filter legitimate automation
| where UserAgent !has_any ("Azure", "Microsoft", "PowerShell", "MSAL", "Python")
| where AppDisplayName !in ("Azure Portal", "Microsoft Azure CLI", "My Apps")
// Focus on MFA-protected authentications (higher value targets)
| extend MFACompleted = AuthenticationRequirement == "multiFactorAuthentication"
| where MFACompleted == true
| project
    TimeGenerated,
    UserPrincipalName,
    IPAddress,
    Location,
    AutonomousSystemNumber,
    AppDisplayName,
    UserAgent,
    ConditionalAccessStatus,
    RiskLevelDuringSignIn
| order by TimeGenerated desc
```

### Query 3: Evilginx Behavioral Pattern

```kusto
// Detect auth followed by immediate access from different location
let AuthWindow = 24h;
let ReplayWindow = 30m;
let AuthEvents = SigninLogs
| where TimeGenerated > ago(AuthWindow)
| where ResultType == 0
| where AuthenticationRequirement == "multiFactorAuthentication"
| project
    AuthTime = TimeGenerated,
    UserPrincipalName,
    AuthIP = IPAddress,
    AuthLocation = Location,
    AuthASN = AutonomousSystemNumber,
    AuthUserAgent = UserAgent;
SigninLogs
| where TimeGenerated > ago(AuthWindow)
| where ResultType == 0
| where AppDisplayName has_any ("Graph", "Outlook", "SharePoint", "OneDrive", "Exchange")
| join kind=inner AuthEvents on UserPrincipalName
| where TimeGenerated > AuthTime
| where TimeGenerated < AuthTime + ReplayWindow
| where IPAddress != AuthIP
| extend TimeDeltaSeconds = datetime_diff('second', TimeGenerated, AuthTime)
| where TimeDeltaSeconds > 30  // Allow some time for legitimate redirects
| project
    UserPrincipalName,
    AuthTime,
    AuthIP,
    AuthLocation,
    AuthASN,
    ReplayTime = TimeGenerated,
    ReplayIP = IPAddress,
    ReplayLocation = Location,
    ReplayASN = AutonomousSystemNumber,
    TimeDeltaSeconds,
    AppDisplayName,
    AuthUserAgent,
    UserAgent
| order by TimeDeltaSeconds asc
```

### Query 4: Rapid MFA Followed by Data Access from Different Source

```kusto
// Comprehensive AiTM pattern: MFA auth → different IP data access
let TimeWindow = 24h;
// Step 1: Get MFA authentications
let MFAAuth = SigninLogs
| where TimeGenerated > ago(TimeWindow)
| where ResultType == 0
| where AuthenticationRequirement == "multiFactorAuthentication"
| extend AuthMethods = tostring(parse_json(MfaDetail).authMethod)
| project
    AuthTime = TimeGenerated,
    UserPrincipalName,
    AuthIP = IPAddress,
    AuthLocation = Location,
    AuthASN = AutonomousSystemNumber,
    MFAMethod = AuthMethods;
// Step 2: Get data access via Graph API
let DataAccess = MicrosoftGraphActivityLogs
| where TimeGenerated > ago(TimeWindow)
| where RequestUri has_any ("/messages", "/mailFolders", "/drive", "/files", "/me/")
| where RequestMethod in ("GET", "POST")
| project
    AccessTime = TimeGenerated,
    UserId,
    AccessIP = IPAddress,
    RequestUri,
    ResponseStatusCode;
// Step 3: Correlate
MFAAuth
| join kind=inner DataAccess on $left.UserPrincipalName == $right.UserId
| where AccessTime > AuthTime
| where AccessTime < AuthTime + 1h
| where AccessIP != AuthIP
| extend TimeDeltaMinutes = datetime_diff('minute', AccessTime, AuthTime)
| summarize
    DataAccessCount = count(),
    UniqueEndpoints = dcount(RequestUri),
    AccessIPs = make_set(AccessIP)
    by UserPrincipalName, AuthTime, AuthIP, AuthLocation, AuthASN, MFAMethod
| where DataAccessCount >= 5  // Threshold for suspicious activity
| project
    UserPrincipalName,
    AuthTime,
    AuthIP,
    AuthLocation,
    AuthASN,
    MFAMethod,
    DataAccessCount,
    UniqueEndpoints,
    AccessIPs
| order by DataAccessCount desc
```

### Query 5: Post-AiTM Inbox Rule Detection

```kusto
// Detect inbox rules created after sign-in from VPS infrastructure
let VPSASNs = dynamic([
    "AS14061", "AS16276", "AS24940", "AS14618", "AS396982",
    "AS8075", "AS13335", "AS20473", "AS63949"
]);
let SuspiciousSignins = SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType == 0
| where AutonomousSystemNumber in (VPSASNs)
| project SigninTime = TimeGenerated, UserPrincipalName, SigninIP = IPAddress;
OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "Enable-InboxRule")
| extend RuleDetails = parse_json(Parameters)
| extend RuleName = tostring(RuleDetails[0].Value)
| join kind=inner SuspiciousSignins on $left.UserId == $right.UserPrincipalName
| where TimeGenerated > SigninTime
| where TimeGenerated < SigninTime + 24h
| where Parameters has_any ("ForwardTo", "RedirectTo", "DeleteMessage", "MoveToFolder", "MarkAsRead")
| project
    RuleCreatedTime = TimeGenerated,
    UserId,
    RuleName,
    Operation,
    Parameters,
    SigninTime,
    SigninIP,
    ClientIP
| order by RuleCreatedTime desc
```

---

## Mitigation Strategies

### Phishing-Resistant MFA (Critical)

The only definitive defense against AiTM is phishing-resistant MFA:

| Method | AiTM Resistant | Why |
|--------|----------------|-----|
| **FIDO2 Security Keys** | ✅ Yes | Origin-bound, cannot be proxied |
| **Windows Hello for Business** | ✅ Yes | Device-bound, certificate-based |
| **Certificate-Based Auth** | ✅ Yes | Requires client certificate |
| **Passkeys** | ✅ Yes | Origin-bound, device attestation |
| SMS OTP | ❌ No | Code can be captured by proxy |
| Authenticator App OTP | ❌ No | Code can be captured by proxy |
| Push Notification | ❌ No | User approves on legitimate request |
| Phone Call | ❌ No | User confirms on legitimate request |

### Conditional Access Policies

**Policy 1: Require Phishing-Resistant MFA**
```
Name: "Require Phishing-Resistant MFA for Sensitive Apps"
Users: All users
Apps: Office 365, Microsoft Graph API
Conditions: None
Grant: Require authentication strength (Phishing-resistant MFA)
```

**Policy 2: Block Legacy Authentication**
```
Name: "Block Legacy Authentication"
Users: All users  
Apps: All cloud apps
Conditions: Client apps = Other clients, Exchange ActiveSync
Grant: Block access
```

**Policy 3: Require Compliant Device**
```
Name: "Require Compliant Device"
Users: All users
Apps: Office 365
Conditions: All platforms
Grant: Require device to be marked as compliant
```

### Token Protection (Preview)

Enable token binding to prevent token replay:
- Tokens bound to device cryptographic key
- Cannot be replayed from different device
- Requires managed devices

### Continuous Access Evaluation (CAE)

Enable CAE for near-real-time policy enforcement:
- Reduces token lifetime for critical events
- Immediate revocation on user risk detection
- Location-based policy re-evaluation

### Network-Level Controls

```
Recommendations:
├── Block known VPS IP ranges for authentication (where feasible)
├── Implement geo-fencing for critical apps
├── Deploy CASB for session monitoring
├── Enable TLS inspection for phishing domain detection
└── Monitor certificate transparency logs for lookalike domains
```

---

## References

### Primary Intelligence Sources

1. Microsoft Security Blog. "Defending against evolving identity attack techniques." May 2025.
2. Microsoft Threat Intelligence. "From cookie theft to BEC: Attackers use AiTM phishing sites." July 2022.
3. Sekoia TDR. "Evilginx: The tool that's stealing your session cookies." 2024.
4. Group-IB. "Phishing-as-a-Service: Caffeine Platform Analysis." 2023.

### Technical References

- [Evilginx 3 Documentation](https://github.com/kgretzky/evilginx2)
- [Microsoft: Phishing-resistant MFA](https://learn.microsoft.com/en-us/azure/active-directory/authentication/concept-authentication-phishing-resistant)
- [MITRE ATT&CK T1557](https://attack.mitre.org/techniques/T1557/)

---

*Document Version: 1.0 | Last Updated: November 2025*
