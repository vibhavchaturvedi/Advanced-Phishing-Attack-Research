# Storm-2372 Threat Actor Profile

> **Classification:** TLP:CLEAR  
> **Last Updated:** November 2025  
> **Confidence:** Medium-High

---

## Overview

| Attribute | Value |
|-----------|-------|
| **Designation** | Storm-2372 |
| **Attribution** | Russia (medium confidence) |
| **Type** | Advanced Persistent Threat (APT) |
| **Active Since** | August 2024 |
| **Primary Technique** | Device Code Phishing |
| **Motivation** | Espionage, Intelligence Collection |

---

## Target Profile

### Geographic Targets

- Europe (primary)
- North America
- Middle East
- Africa

### Sector Targets

| Sector | Priority | Notes |
|--------|----------|-------|
| Government | High | Ministries, diplomatic missions |
| Defense | High | Defense contractors, military |
| NGOs | High | Human rights, democracy-focused |
| IT Services | Medium | MSPs, security vendors |
| Telecommunications | Medium | Major carriers |
| Energy | Medium | Critical infrastructure |
| Healthcare | Medium | Research institutions |
| Education | Medium | Universities, research centers |

### Target Selection Criteria

Storm-2372 demonstrates sophisticated targeting:
1. Individuals with access to sensitive communications
2. Personnel involved in policy-making
3. Accounts with access to shared resources
4. IT administrators with privileged access
5. External contractors with partner access

---

## Tactics, Techniques, and Procedures (TTPs)

### MITRE ATT&CK Mapping

| Tactic | Technique | ID | Notes |
|--------|-----------|-----|-------|
| Initial Access | Phishing: Spearphishing Link | T1566.002 | Device code links |
| Credential Access | Steal Application Access Token | T1528 | Primary objective |
| Persistence | Valid Accounts: Cloud | T1078.004 | Token reuse |
| Persistence | Account Manipulation | T1098 | Device registration |
| Collection | Email Collection | T1114 | Graph API access |
| Collection | Data from Information Repositories | T1213 | SharePoint, OneDrive |

### Attack Chain

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     STORM-2372 ATTACK CHAIN                             │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                         │
│ Phase 1: Reconnaissance                                                │
│ ├── OSINT on target organization                                       │
│ ├── LinkedIn research for personnel identification                     │
│ ├── Email harvesting from public sources                               │
│ └── Identification of high-value targets                               │
│                                                                         │
│ Phase 2: Resource Development                                          │
│ ├── Generate device code from Microsoft endpoint                       │
│ ├── Craft convincing lure (Teams meeting, document sharing)           │
│ ├── Prepare messaging infrastructure                                   │
│ └── Configure token collection server                                  │
│                                                                         │
│ Phase 3: Initial Access                                                │
│ ├── Send phishing message via email/Teams/Signal/WhatsApp             │
│ ├── Victim navigates to microsoft.com/devicelogin                     │
│ ├── Victim enters attacker-provided code                               │
│ ├── Victim authenticates (including MFA)                               │
│ └── Attacker receives tokens via polling                               │
│                                                                         │
│ Phase 4: Execution & Collection                                        │
│ ├── Access mailbox via Microsoft Graph API                            │
│ ├── Search for keywords: password, admin, credential, vpn             │
│ ├── Download emails and attachments                                    │
│ ├── Access OneDrive and SharePoint                                     │
│ └── Map organizational contacts                                        │
│                                                                         │
│ Phase 5: Persistence                                                   │
│ ├── Register attacker device for PRT                                   │
│ ├── Create inbox rules for monitoring                                  │
│ └── Maintain access via refresh token renewal                          │
│                                                                         │
│ Phase 6: Lateral Movement                                              │
│ ├── Use compromised account for internal phishing                     │
│ ├── Target contacts and organizational members                         │
│ └── Expand access across organization                                  │
│                                                                         │
└─────────────────────────────────────────────────────────────────────────┘
```

### Social Engineering Lures

#### Theme 1: Microsoft Teams Meetings

```
Subject: Invitation to Microsoft Teams Meeting - [Legitimate Topic]

You have been invited to join a Microsoft Teams meeting.

To join the meeting, please verify your identity:
1. Go to: https://microsoft.com/devicelogin
2. Enter code: ABCD1234

This verification is required for secure access.

Best regards,
[Impersonated Identity]
```

#### Theme 2: Secure Document Access

```
Subject: [Encrypted] Document shared: Budget_Q4_2025.xlsx

A secure document has been shared with you.

To access:
1. Visit: microsoft.com/devicelogin
2. Enter code: WXYZ5678

This document is protected and requires identity verification.
```

#### Theme 3: US Department of State Invitations

```
Subject: Invitation: US-[Country] Bilateral Security Meeting

Dear [Target],

You are cordially invited to participate in the upcoming 
US-[Country] Bilateral Security Dialogue.

To confirm your attendance, please verify:
1. Go to: https://microsoft.com/devicelogin
2. Enter verification code: QRST9012

We look forward to your participation.

Regards,
Office of International Affairs
U.S. Department of State
```

### Post-Compromise Behavior

#### Graph API Keywords Searched

Storm-2372 consistently searches for:
- `password`
- `admin`
- `credential`
- `secret`
- `vpn`
- `mfa` / `2fa`
- `token`
- `certificate`
- `private key`
- `aws` / `azure`

#### Persistence Mechanisms

1. **Device Registration**
   - Register Windows device to victim's tenant
   - Obtain Primary Refresh Token (PRT)
   - Enables long-term access

2. **Inbox Rules**
   - Forward emails matching keywords
   - Mark as read (hide activity)
   - Delete security notifications

3. **OAuth Applications**
   - Register multi-tenant applications
   - Request broad permissions
   - Maintain access independent of user tokens

---

## Infrastructure

### Observed Characteristics

| Attribute | Details |
|-----------|---------|
| **VPS Providers** | DigitalOcean, OVH, Hetzner |
| **Geographic Distribution** | US, Europe, Asia |
| **User Agents** | `python-requests`, `python-urllib3` |
| **Operating Hours** | UTC+3 consistent with Moscow time |

### Known ASNs

```
AS14061 - DigitalOcean (frequently observed)
AS16276 - OVH
AS24940 - Hetzner
AS46606 - Unified Layer
AS36352 - ColoCrossing
```

### IP Rotation

Storm-2372 demonstrates:
- Rapid IP rotation (new IP per campaign)
- Use of residential proxies for some operations
- Tor exit nodes for reconnaissance

---

## Indicators of Compromise

### Network Indicators

> **Note:** IPs rotate frequently; focus on behavioral patterns

```
# User Agents (stable indicators)
python-requests/2.*
python-urllib3/2.*
aiohttp/3.*
```

### Behavioral Indicators

```yaml
indicators:
  - type: authentication
    protocol: deviceCode
    risk_factors:
      - VPS origin IP
      - Python-based user agent
      - Location mismatch with user history
      
  - type: graph_api
    patterns:
      - /me/messages?$search="password"
      - /me/messages?$search="admin"
      - /me/messages?$search="credential"
      
  - type: persistence
    patterns:
      - Device registration within 4h of device code auth
      - Inbox rule creation within 24h
      - OAuth consent with Mail.ReadWrite scope
```

---

## Detection Strategies

### High-Confidence Detections

1. **Device Code + VPS + Python UA**
   - All three indicators together = high confidence
   - Minimal false positive rate

2. **Post-Auth Keyword Searches**
   - Graph API `/messages?$search=` with sensitive keywords
   - Within 24h of device code authentication

3. **Device Registration Timing**
   - New device registered within hours of suspicious auth
   - Device name doesn't match user's naming patterns

### Medium-Confidence Detections

1. **Device Code Authentication Only**
   - May be legitimate (Azure CLI, IoT)
   - Requires additional context

2. **VPS Sign-ins**
   - May be security tools, remote workers
   - Check for legitimate business use

---

## Related Threat Actors

| Actor | Relationship | Notes |
|-------|-------------|-------|
| UTA0304 | TTPs overlap | Same technique, different targeting |
| UTA0307 | TTPs overlap | EU Parliament targeting |
| Midnight Blizzard | Shared infrastructure | APT29 linkage possible |
| Star Blizzard | Campaign coordination | Russia-aligned operations |

---

## Recommendations

### Immediate Actions

1. Block device code flow via Conditional Access
2. Review recent device code authentications
3. Audit OAuth application consents
4. Check for suspicious device registrations

### Long-term Mitigations

1. Deploy phishing-resistant MFA (FIDO2)
2. Implement admin consent workflow
3. Enable Continuous Access Evaluation
4. User awareness training on device code attacks

---

## References

1. Microsoft Threat Intelligence. "Storm-2372 conducts device code phishing campaign." February 2025.
2. Volexity. "Multiple Russian Threat Actors Targeting Microsoft Device Code Authentication." February 2025.
3. CISA. "Russian State-Sponsored Cyber Actors Target Cloud Infrastructure." 2025.

---

*Last Updated: November 2025*
