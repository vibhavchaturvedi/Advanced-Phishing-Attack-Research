# Advanced Phishing Attack Research Repository

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-v17-red)](https://attack.mitre.org/)
[![Last Updated](https://img.shields.io/badge/Last%20Updated-November%202025-blue)]()

> **Comprehensive technical research on emerging phishing techniques that bypass Multi-Factor Authentication (MFA) and traditional security controls**

## 🎯 Executive Summary

This repository contains in-depth technical analysis, detection methodologies, and hunting queries for the most sophisticated phishing attacks observed in the wild during 2024-2025. These techniques represent a fundamental shift in the threat landscape—attackers no longer need to steal passwords; they exploit trusted authentication flows to harvest tokens directly.

### Key Findings

| Attack Technique | MFA Bypass | Detection Difficulty | Prevalence (2025) |
|-----------------|------------|---------------------|-------------------|
| Device Code Phishing | ✅ Complete | High | Increasing rapidly |
| Blob URI Phishing | N/A (Pre-auth) | Very High | Emerging |
| AiTM / Evilginx | ✅ Complete | Medium-High | Widespread |
| OAuth Consent Phishing | ✅ Complete | Medium | Established |
| Device Join Phishing | ✅ Complete | High | Emerging |

### Threat Actors Covered

- **Storm-2372** (Russia) — Device Code Phishing campaigns targeting government, defense, energy
- **Star Blizzard / Midnight Blizzard** (APT29) — AiTM and OAuth abuse targeting think tanks
- **Storm-0485** — Prolific Evilginx operator with payment/document lures
- **ShinyHunters / UNC6040** — OAuth device flow exploitation via vishing
- **DEV-1101** — Phishing-as-a-Service provider of AiTM kits

---

## 📁 Repository Structure

```
├── README.md                          # This file
├── LICENSE                            # MIT License
├── CONTRIBUTING.md                    # Contribution guidelines
│
├── docs/
│   ├── attacks/
│   │   ├── 01-device-code-phishing.md      # Complete device code flow analysis
│   │   ├── 02-blob-uri-phishing.md         # Blob URI / HTML smuggling deep dive
│   │   ├── 03-aitm-evilginx.md             # Adversary-in-the-Middle techniques
│   │   ├── 04-oauth-consent-phishing.md    # OAuth application abuse
│   │   └── 05-device-join-phishing.md      # Device registration attacks
│   │
│   ├── detection/
│   │   ├── detection-engineering.md        # Detection strategy framework
│   │   ├── log-sources.md                  # Required telemetry sources
│   │   └── tuning-guide.md                 # Query tuning and false positive reduction
│   │
│   ├── response/
│   │   ├── incident-response-playbook.md   # IR procedures
│   │   ├── containment-actions.md          # Immediate containment steps
│   │   └── recovery-procedures.md          # Account recovery guide
│   │
│   └── threat-actors/
│       ├── storm-2372.md                   # Storm-2372 profile
│       └── threat-actor-index.md           # Complete threat actor index
│
├── queries/
│   ├── sentinel/
│   │   ├── device-code-detection.kql       # Device code phishing queries
│   │   ├── blob-uri-detection.kql          # Blob URI detection queries
│   │   ├── aitm-detection.kql              # AiTM/session replay queries
│   │   ├── oauth-abuse-detection.kql       # OAuth consent abuse queries
│   │   └── hunting-queries.kql             # Advanced hunting queries
│   │
│   └── defender/
│       └── advanced-hunting.kql            # Defender XDR queries
│
├── iocs/
│   ├── infrastructure.csv                  # Known malicious infrastructure
│   ├── user-agents.txt                     # Suspicious user agent strings
│   └── asn-watchlist.csv                   # VPS/Proxy ASN list
│
└── tools/
    └── token-analyzer.ps1                  # Token inspection utility
```

---

## 🔬 Attack Techniques Overview

### 1. Device Code Phishing

**MITRE ATT&CK:** T1528, T1550.001

Device Code Phishing exploits the OAuth 2.0 Device Authorization Grant (RFC 8628), originally designed for input-constrained devices like smart TVs. Attackers generate legitimate device codes and socially engineer victims into authenticating on their behalf.

**Why It's Dangerous:**
- Victims authenticate on legitimate Microsoft infrastructure
- MFA is completed normally—then tokens are stolen
- No malicious URLs to detect
- Tokens valid for up to 90 days

[📖 Full Technical Analysis →](docs/attacks/01-device-code-phishing.md)

---

### 2. Blob URI Phishing

**MITRE ATT&CK:** T1566.002, T1027.006

Blob URI phishing renders credential-harvesting pages directly in the victim's browser memory using JavaScript-generated blob: URLs. Since the phishing page never exists on a server, traditional URL scanning is completely ineffective.

**Why It's Dangerous:**
- Phishing page exists only in browser memory
- Cannot be scanned by SEGs or URL filters
- Uses legitimate intermediary domains (OneDrive, SharePoint)
- AI/ML models lack training data on this pattern

[📖 Full Technical Analysis →](docs/attacks/02-blob-uri-phishing.md)

---

### 3. Adversary-in-the-Middle (AiTM)

**MITRE ATT&CK:** T1557, T1539

AiTM attacks use reverse proxy frameworks (Evilginx, Modlishka) to intercept authentication sessions in real-time, capturing credentials AND session tokens as MFA completes.

**Why It's Dangerous:**
- Real-time session hijacking
- Captures both credentials and session cookies
- Works against all non-phishing-resistant MFA
- Widely available through PhaaS platforms

[📖 Full Technical Analysis →](docs/attacks/03-aitm-evilginx.md)

---

### 4. OAuth Consent Phishing

**MITRE ATT&CK:** T1550.001, T1098.003

Attackers register malicious OAuth applications requesting sensitive permissions, then trick users into granting consent through carefully crafted authorization prompts.

**Why It's Dangerous:**
- Persistent access via refresh tokens
- No credentials required after consent
- Difficult for users to distinguish legitimate apps
- Often combined with device code flow

[📖 Full Technical Analysis →](docs/attacks/04-oauth-consent-phishing.md)

---

## 🛡️ Detection Strategy

### Multi-Layer Detection Approach

```
┌─────────────────────────────────────────────────────────────────┐
│                    DETECTION LAYERS                              │
├─────────────────────────────────────────────────────────────────┤
│  Layer 1: Email Security                                        │
│  ├── SEG analysis of phishing lures                             │
│  ├── Link rewriting and detonation                              │
│  └── Sender reputation and DMARC validation                     │
├─────────────────────────────────────────────────────────────────┤
│  Layer 2: Identity Telemetry                                    │
│  ├── Device code authentication monitoring                      │
│  ├── OAuth consent event tracking                               │
│  ├── Impossible travel and location anomalies                   │
│  └── Session token replay detection                             │
├─────────────────────────────────────────────────────────────────┤
│  Layer 3: Endpoint Detection                                    │
│  ├── Browser process monitoring                                 │
│  ├── HTML file creation from browsers                           │
│  ├── Blob storage access patterns                               │
│  └── Credential submission to unusual endpoints                 │
├─────────────────────────────────────────────────────────────────┤
│  Layer 4: Post-Compromise Indicators                            │
│  ├── Inbox rule creation/modification                           │
│  ├── Mass email download via Graph API                          │
│  ├── New device registration                                    │
│  └── Sensitive keyword searches in mailboxes                    │
└─────────────────────────────────────────────────────────────────┘
```

### Required Log Sources

| Log Source | Purpose | Critical For |
|-----------|---------|--------------|
| SigninLogs | Authentication events | All techniques |
| AADNonInteractiveUserSignInLogs | Service/app sign-ins | Device code polling |
| AuditLogs | Directory changes | OAuth consent, device registration |
| MicrosoftGraphActivityLogs | API activity | Post-compromise detection |
| OfficeActivity | M365 operations | Inbox rules, data access |
| EmailEvents / UrlClickEvents | Email security | Initial access correlation |
| DeviceNetworkEvents | Endpoint network | Blob URI, AiTM infrastructure |
| DeviceFileEvents | Endpoint file ops | HTML smuggling |

[📖 Full Detection Engineering Guide →](docs/detection/detection-engineering.md)

---

## 🚀 Quick Start

### Deploy Detection Queries to Microsoft Sentinel

1. **Clone the repository:**
   ```bash
   git clone https://github.com/your-org/advanced-phishing-research.git
   cd advanced-phishing-research
   ```

2. **Import queries via Azure CLI:**
   ```bash
   # Import all Sentinel queries
   for query in queries/sentinel/*.kql; do
     az sentinel scheduled-rule create \
       --resource-group <rg> \
       --workspace-name <workspace> \
       --rule-name "$(basename $query .kql)" \
       --query "$(cat $query)"
   done
   ```

3. **Or import via Sentinel UI:**
   - Navigate to Microsoft Sentinel → Analytics → Create → Scheduled query rule
   - Copy query content from the `.kql` files
   - Configure alert settings per the tuning guide

### Validate Log Sources

```kusto
// Check required log sources are available
union withsource=TableName *
| where TimeGenerated > ago(1h)
| where TableName in (
    "SigninLogs", 
    "AADNonInteractiveUserSignInLogs",
    "AuditLogs",
    "MicrosoftGraphActivityLogs",
    "OfficeActivity",
    "EmailEvents",
    "DeviceNetworkEvents"
)
| summarize RecordCount = count() by TableName
| order by TableName asc
```

---

## 📊 MITRE ATT&CK Mapping

### Technique Coverage Matrix

| Technique ID | Name | Device Code | Blob URI | AiTM | OAuth |
|-------------|------|:-----------:|:--------:|:----:|:-----:|
| T1566.002 | Spearphishing Link | ✅ | ✅ | ✅ | ✅ |
| T1528 | Steal Application Access Token | ✅ | | | ✅ |
| T1550.001 | Application Access Token | ✅ | | ✅ | ✅ |
| T1557 | Adversary-in-the-Middle | | | ✅ | |
| T1539 | Steal Web Session Cookie | | | ✅ | |
| T1027.006 | HTML Smuggling | | ✅ | | |
| T1078.004 | Valid Accounts: Cloud | ✅ | | ✅ | ✅ |
| T1098.003 | Account Manipulation | | | | ✅ |
| T1114.002 | Email Collection | ✅ | | ✅ | ✅ |

---

## 🔧 Preventive Controls

### Recommended Mitigations

| Control | Implementation | Effectiveness |
|---------|---------------|---------------|
| **Block Device Code Flow** | Conditional Access policy blocking `deviceCode` grant | High |
| **Restrict OAuth Consent** | Admin consent workflow for all third-party apps | High |
| **Phishing-Resistant MFA** | FIDO2 keys, Windows Hello for Business | Critical |
| **Token Protection** | Bind tokens to devices via Conditional Access | High |
| **Continuous Access Evaluation** | Enable CAE for real-time token revocation | Medium-High |
| **Conditional Access: Compliant Device** | Require managed/compliant device for access | High |

### Conditional Access Policy Examples

```json
// Block Device Code Flow (except IoT service accounts)
{
  "displayName": "Block Device Code Authentication",
  "conditions": {
    "clientAppTypes": ["other"],
    "applications": {
      "includeApplications": ["All"]
    }
  },
  "grantControls": {
    "operator": "OR",
    "builtInControls": ["block"]
  }
}
```

---

## 📚 References

### Primary Intelligence Sources

1. Microsoft Threat Intelligence — [Storm-2372 Device Code Phishing](https://www.microsoft.com/security/blog/)
2. Volexity — [Multiple Russian Threat Actors Targeting Device Code Authentication](https://www.volexity.com/blog/2025/02/13/multiple-russian-threat-actors-targeting-microsoft-device-code-authentication/)
3. Cofense Intelligence — [Blob URI Phishing Technique](https://cofense.com/blog/using-blob-urls-to-bypass-segs-and-evade-analysis)
4. Microsoft Security Blog — [Defending Against Evolving Identity Attack Techniques](https://www.microsoft.com/en-us/security/blog/2025/05/29/defending-against-evolving-identity-attack-techniques/)
5. Trustwave SpiderLabs — [HTML Smuggling via Blob URLs](https://www.trustwave.com/resources/blogs/spiderlabs-blog/html-smuggling-how-blob-urls-are-abused-to-deliver-phishing-content/)

### Standards & Specifications

- [RFC 8628 — OAuth 2.0 Device Authorization Grant](https://datatracker.ietf.org/doc/html/rfc8628)
- [MITRE ATT&CK v17](https://attack.mitre.org/)
- [Microsoft Identity Platform Documentation](https://learn.microsoft.com/en-us/azure/active-directory/develop/)

---

## 🤝 Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

### Ways to Contribute

- Submit new detection queries
- Report false positives with tuning recommendations
- Add threat actor intelligence
- Improve documentation
- Share IOCs from incidents (sanitized)

---

## ⚖️ License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

---

## ⚠️ Disclaimer

This research is provided for defensive purposes only. The techniques described should only be used for authorized security testing, detection engineering, and incident response. Unauthorized access to computer systems is illegal.

---

## 📬 Contact

- **Issues:** Use GitHub Issues for bugs and feature requests
- **Security:** For responsible disclosure, contact security@your-org.com

---

*Last updated: November 2025*
