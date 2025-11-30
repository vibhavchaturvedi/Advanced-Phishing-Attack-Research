# Contributing to Advanced Phishing Research

Thank you for your interest in contributing to this research repository! This document provides guidelines for contributions.

---

## Table of Contents

1. [Code of Conduct](#code-of-conduct)
2. [Ways to Contribute](#ways-to-contribute)
3. [Contribution Process](#contribution-process)
4. [Query Contribution Guidelines](#query-contribution-guidelines)
5. [Documentation Standards](#documentation-standards)
6. [IOC Submission Guidelines](#ioc-submission-guidelines)
7. [Review Process](#review-process)

---

## Code of Conduct

### Our Standards

- **Defensive Focus:** All contributions must be for defensive security purposes
- **Respect:** Treat all contributors with respect and professionalism
- **Accuracy:** Ensure technical accuracy and cite sources
- **Responsibility:** Do not include active malicious infrastructure details
- **Privacy:** Sanitize any incident-related data before sharing

### Unacceptable Content

- Offensive tool development or exploitation code
- Active malicious infrastructure (IPs, domains without context)
- Personally identifiable information (PII)
- Classified or proprietary information
- Content promoting unauthorized access

---

## Ways to Contribute

### 1. Detection Queries

- New KQL queries for Microsoft Sentinel
- Improved versions of existing queries
- Queries for other SIEM platforms (Splunk, Elastic, etc.)
- Query performance optimizations

### 2. Documentation

- Attack technique documentation
- Threat actor profiles
- Detection methodology guides
- Incident response procedures

### 3. IOCs

- ASN patterns (not individual IPs unless contextually significant)
- User agent patterns
- Behavioral indicators
- Domain patterns (typosquatting, etc.)

### 4. Tools

- Analysis scripts
- Automation utilities
- Visualization tools

### 5. Bug Reports & Improvements

- Query logic errors
- Documentation corrections
- Broken links
- Outdated information

---

## Contribution Process

### Step 1: Fork the Repository

```bash
git clone https://github.com/your-username/advanced-phishing-research.git
cd advanced-phishing-research
```

### Step 2: Create a Branch

```bash
git checkout -b feature/your-feature-name
# or
git checkout -b fix/your-fix-name
```

### Step 3: Make Changes

Follow the guidelines below for your contribution type.

### Step 4: Test Your Changes

- Validate KQL queries in a test environment
- Check markdown rendering
- Verify links work

### Step 5: Submit Pull Request

- Provide clear description of changes
- Reference any related issues
- Include testing notes if applicable

---

## Query Contribution Guidelines

### Query Format

All KQL queries should follow this format:

```kusto
// ----------------------------------------------------------------------------
// Query: [Category]-[Number]
// Name: [Descriptive Name]
// Description: [What the query detects]
// Severity: [Critical/High/Medium/Low]
// MITRE ATT&CK: [Technique IDs]
// Prerequisites: [Required log sources]
// Author: [Your name/handle]
// Last Updated: [Date]
// ----------------------------------------------------------------------------

// Query explanation comments

let Variable = ...;

MainTable
| where TimeGenerated > ago(24h)
| ...
```

### Query Requirements

1. **Time-bounded:** Always include time filter first
2. **Commented:** Explain complex logic
3. **Parameterized:** Use variables for thresholds
4. **Tested:** Verify query runs without errors
5. **Documented:** Include prerequisites and tuning notes

### Example Submission

```kusto
// ----------------------------------------------------------------------------
// Query: CustomDetection-001
// Name: Suspicious Graph API Access Pattern
// Description: Detects unusual Graph API access patterns post-authentication
// Severity: Medium
// MITRE ATT&CK: T1114, T1213
// Prerequisites: MicrosoftGraphActivityLogs
// Author: contributor-name
// Last Updated: November 2025
// ----------------------------------------------------------------------------

// Thresholds - adjust based on environment
let RequestThreshold = 100;
let TimeWindow = 1h;

MicrosoftGraphActivityLogs
| where TimeGenerated > ago(24h)
| where RequestUri has "/me/messages"
| summarize RequestCount = count() by UserId, bin(TimeGenerated, TimeWindow)
| where RequestCount > RequestThreshold
```

---

## Documentation Standards

### Markdown Format

- Use ATX-style headers (`#`, `##`, `###`)
- Include table of contents for long documents
- Use fenced code blocks with language hints
- Include diagrams where helpful (ASCII or Mermaid)

### Required Sections for Attack Documentation

1. Executive Summary
2. Technical Background
3. Attack Methodology
4. Detection Strategies
5. Hunting Queries
6. Mitigation Strategies
7. References

### Required Sections for Threat Actor Profiles

1. Overview (attribution, first observed, motivation)
2. Target Profile
3. TTPs (with MITRE mapping)
4. Infrastructure Patterns
5. IOCs (behavioral preferred)
6. Detection Recommendations
7. References

---

## IOC Submission Guidelines

### Preferred IOC Types

| Type | Priority | Notes |
|------|----------|-------|
| ASN patterns | High | Stable, useful for monitoring |
| User agent patterns | High | Good behavioral indicator |
| Domain patterns | Medium | Typosquatting, naming conventions |
| Behavioral patterns | High | Most valuable for detection |
| Individual IPs | Low | Rotate too quickly |

### IOC Format

For CSV submissions:

```csv
type,value,actor,technique,first_seen,last_seen,confidence,notes
asn,AS14061,Storm-2372,Device Code,2024-08,2025-11,high,DigitalOcean
```

### What NOT to Submit

- Active phishing infrastructure without context
- IPs without supporting information
- Unverified or speculative IOCs
- PII or victim information

---

## Review Process

### Automated Checks

- Markdown linting
- Link validation
- KQL syntax check (where possible)

### Manual Review

1. Technical accuracy verification
2. Defensive purpose confirmation
3. Source/attribution check
4. Quality assessment

### Timeline

- Initial review: 1-2 weeks
- Feedback provided via PR comments
- Merge after approval from maintainer

---

## Questions?

- Open an issue for general questions
- Tag issues appropriately (`question`, `bug`, `enhancement`)
- For sensitive security matters, contact maintainers directly

---

## Recognition

Contributors will be acknowledged in:
- CONTRIBUTORS.md file
- Relevant documentation sections
- Release notes

Thank you for helping improve defensive security capabilities!
