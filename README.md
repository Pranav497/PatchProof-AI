# PatchProof AI

**From vulnerability detection to evidence-backed, verified remediation.**

PatchProof AI is an AI-assisted security remediation tool designed to help Python developers identify vulnerable dependencies and fix them with confidence.

Instead of simply reporting security vulnerabilities, PatchProof AI aims to guide developers through the complete remediation process — from dependency analysis and vulnerability detection to fix recommendations, patch generation, and independent verification.

### The Problem

Developers often discover vulnerable dependencies through security scanners, but identifying the correct upgrade, understanding its impact, applying the fix, and confirming that the vulnerability has actually been resolved can be challenging.

### Our Solution

PatchProof AI aims to simplify this process through:

- **Dependency Analysis:** Parses Python dependency files such as `requirements.txt`.
- **Vulnerability Detection:** Uses the OSV.dev vulnerability database to identify known vulnerabilities.
- **Deterministic Version Matching:** Checks installed package versions against advisory-affected ranges.
- **AI Investigation:** Helps explain vulnerabilities and investigate evidence-backed remediation options.
- **Fix Recommendations:** Identifies available fixed versions and potential upgrade paths.
- **Patch Generation:** Generates reviewable code or dependency changes for human approval.
- **Repair Verification:** Rechecks dependencies and runs configured checks before reporting remediation status.

### Our Core Differentiator — Repair Confidence Gate

PatchProof AI does not automatically assume that a generated patch is a successful fix.

Each remediation is tracked through explicit statuses:

- **Proposed:** A potential fix has been identified.
- **Verified:** Configured verification checks have passed.
- **Failed:** One or more verification checks have failed.
- **Unverified:** There is insufficient evidence to confirm the fix.

### Technology Stack

- Python
- Streamlit
- OSV.dev API
- PyPI
- Requests
- Packaging
- Pytest
- AI-assisted investigation

### Project Status

Currently under active development as part of the ATOM AI Hackathon by AIbrix × The Skillians.

Our goal is to build a practical, transparent, and evidence-driven security remediation workflow for Python developers.

**PatchProof AI — Don't just patch vulnerabilities. Prove the fix.**
