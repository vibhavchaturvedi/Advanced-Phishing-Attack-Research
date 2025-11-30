# Threat Actor Index: Token-Based Phishing Operations

> **Last Updated:** November 2025  
> **Scope:** Actors utilizing device code, AiTM, and OAuth phishing techniques

---

## Overview

This index catalogs threat actors known to employ advanced phishing techniques that bypass multi-factor authentication through token theft, session hijacking, and OAuth abuse.

---

## Threat Actor Matrix

| Actor | Origin | Techniques | Primary Targets | Activity Status |
|-------|--------|------------|-----------------|-----------------|
| [Storm-2372](#storm-2372) | Russia | Device Code | Government, Defense | Active |
| [Star Blizzard](#star-blizzard) | Russia | AiTM, OAuth | Think Tanks, NGOs | Active |
| [Midnight Blizzard](#midnight-blizzard) | Russia | AiTM, OAuth | Government, Tech | Active |
| [Storm-0485](#storm-0485) | Unknown | AiTM (Evilginx) | Enterprises | Active |
| [ShinyHunters](#shinyhunters) | Unknown | Device Code + Vishing | Technology | Active |
| [DEV-1101](#dev-1101) | Unknown | AiTM PhaaS | Various | Active |
| [UTA0304/UTA0307](#uta0304uta0307) | Russia | Device Code | Government, NGOs | Active |

---

## Detailed Profiles

### Storm-2372

| Attribute | Value |
|-----------|-------|
| **Origin** | Russia (medium confidence) |
| **First Observed** | August 2024 |
| **Primary Technique** | Device Code Phishing |
| **Motivation** | Espionage |

**Summary:**
Storm-2372 is a Russian-aligned threat actor specializing in device code phishing attacks. They target government officials, NGO workers, and defense contractors across Europe, North America, and the Middle East.

**Key TTPs:**
- Microsoft Teams meeting invitation lures
- WhatsApp/Signal messaging for delivery
- Graph API reconnaissance post-compromise
- Device registration for PRT acquisition

**[Full Profile →](storm-2372.md)**

---

### Star Blizzard

| Attribute | Value |
|-----------|-------|
| **Aliases** | SEABORGIUM, Callisto, COLDRIVER, TA446 |
| **Origin** | Russia (FSB) |
| **First Observed** | 2015 |
| **Primary Techniques** | Spearphishing, AiTM, OAuth Abuse |
| **Motivation** | Espionage, Information Operations |

**Summary:**
Star Blizzard is a Russian state-sponsored actor associated with the FSB. They conduct long-running espionage campaigns against Western think tanks, government officials, and journalists with expertise in Russian affairs.

**Key TTPs:**
- Extensive pre-attack reconnaissance
- Impersonation of known contacts
- Custom Evilginx deployments
- Long-term mailbox monitoring
- OAuth application abuse for persistence

**Targets:**
- Think tanks and policy organizations
- Journalists covering Russia/Ukraine
- Government officials (US, UK, EU)
- Defense and intelligence communities

---

### Midnight Blizzard

| Attribute | Value |
|-----------|-------|
| **Aliases** | APT29, Cozy Bear, The Dukes, NOBELIUM |
| **Origin** | Russia (SVR) |
| **First Observed** | 2008 |
| **Primary Techniques** | Supply Chain, OAuth, AiTM |
| **Motivation** | Espionage |

**Summary:**
Midnight Blizzard (APT29) is Russia's most sophisticated cyber espionage group, attributed to the Foreign Intelligence Service (SVR). Responsible for the SolarWinds compromise and numerous high-profile intrusions.

**Key TTPs:**
- Supply chain compromises
- OAuth application abuse
- Password spraying with operational security
- Cloud-focused intrusions
- Advanced anti-forensics

**Notable Operations:**
- SolarWinds (2020)
- Microsoft corporate breach (2024)
- TeamViewer compromise (2024)

---

### Storm-0485

| Attribute | Value |
|-----------|-------|
| **Origin** | Unknown (likely cybercriminal) |
| **First Observed** | 2023 |
| **Primary Technique** | AiTM (Evilginx) |
| **Motivation** | Financial (BEC) |

**Summary:**
Storm-0485 is a prolific AiTM phishing operator conducting high-volume campaigns primarily for business email compromise (BEC) and financial fraud.

**Key TTPs:**
- Evilginx-based AiTM infrastructure
- Payment remittance lures
- Document sharing themes
- Rapid session replay post-capture
- Inbox rule creation for persistence

**Lure Themes:**
- Payment notifications
- Invoice sharing
- Document review requests
- Voicemail notifications

---

### ShinyHunters

| Attribute | Value |
|-----------|-------|
| **Aliases** | UNC6040, UNC6240 |
| **Origin** | Unknown (likely multinational) |
| **First Observed** | 2020 |
| **Primary Techniques** | Device Code + Vishing |
| **Motivation** | Data Theft, Extortion |

**Summary:**
ShinyHunters gained notoriety for numerous high-profile data breaches. In 2024-2025, they adopted sophisticated OAuth device code phishing combined with voice phishing (vishing) to compromise enterprise organizations.

**Key TTPs:**
- Cold calling targets posing as IT support
- Guiding victims through device code auth
- Immediate data exfiltration post-access
- Extortion and data sale

**Notable Victims (2024-2025):**
- Snowflake customer breaches
- Google (partial breach)
- Qantas Airways
- Multiple SaaS providers

---

### DEV-1101

| Attribute | Value |
|-----------|-------|
| **Type** | Phishing-as-a-Service Provider |
| **Origin** | Unknown |
| **First Observed** | 2022 |
| **Primary Offering** | AiTM Phishing Kit |
| **Business Model** | Subscription ($300-500/month) |

**Summary:**
DEV-1101 operates a Phishing-as-a-Service (PhaaS) platform providing AiTM capabilities to less sophisticated actors. Their kit enables session cookie theft and MFA bypass.

**Platform Features:**
- Pre-built phishing templates
- Automatic certificate management
- Session capture and management
- Credential logging
- Victim tracking dashboard

**Impact:**
DEV-1101's platform has democratized AiTM attacks, enabling a significant increase in session hijacking incidents across the threat landscape.

---

### UTA0304/UTA0307

| Attribute | Value |
|-----------|-------|
| **Tracking** | Volexity designations |
| **Origin** | Russia (assessed) |
| **First Observed** | January 2025 |
| **Primary Technique** | Device Code Phishing |
| **Motivation** | Espionage |

**Summary:**
Tracked by Volexity, UTA0304 and UTA0307 are Russian-aligned actors conducting device code phishing campaigns concurrent with Storm-2372. They may represent different operational cells of the same organization.

**UTA0304 Characteristics:**
- Visual Studio theme lures
- NGO targeting
- European focus

**UTA0307 Characteristics:**
- EU Parliament impersonation
- Government targeting
- Diplomatic focus

---

## Technique Comparison

### Device Code Phishing Actors

| Actor | Lure Sophistication | Post-Compromise | Persistence |
|-------|--------------------|--------------------|-------------|
| Storm-2372 | High | Graph API recon | Device reg, Inbox rules |
| ShinyHunters | Medium (+ vishing) | Immediate exfil | Limited |
| UTA0304/0307 | High | Graph API recon | Device reg |

### AiTM Operators

| Actor | Framework | Scale | Target Selection |
|-------|-----------|-------|------------------|
| Star Blizzard | Custom | Targeted | Highly selective |
| Storm-0485 | Evilginx | High volume | Opportunistic |
| DEV-1101 customers | DEV-1101 kit | Varies | Varies |

### OAuth Abuse

| Actor | App Type | Permissions | Duration |
|-------|----------|-------------|----------|
| Midnight Blizzard | Custom multi-tenant | Extensive | Long-term |
| Star Blizzard | Custom apps | Mail, Files | Long-term |
| ShinyHunters | Legitimate abuse | Varies | Short-term |

---

## Infrastructure Patterns

### VPS Preferences by Actor

| Actor | Primary VPS | Secondary | Notes |
|-------|-------------|-----------|-------|
| Storm-2372 | DigitalOcean | OVH, Hetzner | Rapid rotation |
| Star Blizzard | Various | Residential | OpSec focused |
| Storm-0485 | Budget VPS | Cloud functions | Cost-conscious |
| Midnight Blizzard | Major cloud | Premium hosting | Well-resourced |

### User Agent Patterns

```
Storm-2372:    python-requests/2.*, python-urllib3/*
Star Blizzard: Custom/rotating
Storm-0485:    Standard browser UA
ShinyHunters:  Varies with tooling
```

---

## Detection Priority Matrix

| Actor | Detection Priority | Reason |
|-------|-------------------|--------|
| Storm-2372 | Critical | Active targeting, clear IOCs |
| Midnight Blizzard | Critical | Sophistication, high impact |
| Star Blizzard | High | Persistent campaigns |
| Storm-0485 | High | Volume of attacks |
| ShinyHunters | High | Recent activity surge |
| DEV-1101 users | Medium | Varied sophistication |

---

## Recommended Actions

### Immediate (All Organizations)

1. Block device code flow where not business-critical
2. Deploy AiTM-resistant MFA (FIDO2)
3. Implement OAuth admin consent workflow
4. Monitor for Graph API reconnaissance patterns

### For High-Risk Sectors

Additional measures for government, defense, NGOs:

1. Enhanced monitoring for device code auth
2. VPS IP blocking for authentication
3. Executive account protection
4. Security awareness training on these specific techniques

---

## References

1. Microsoft Threat Intelligence Center (MSTIC)
2. Volexity Threat Research
3. Mandiant Threat Intelligence
4. CISA Advisories
5. FBI Private Industry Notifications

---

*This document is updated as new intelligence becomes available.*
