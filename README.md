# 🛡️ PatchProof AI

### From Vulnerability Detection to Evidence-Backed, Verified Remediation

PatchProof AI is an AI-assisted security remediation tool designed to help Python developers identify vulnerable dependencies, investigate security advisories, find suitable upgrade candidates, and generate reviewable security fixes.

Instead of simply reporting vulnerabilities, PatchProof AI aims to guide developers through a transparent remediation workflow with evidence-backed recommendations and human approval.

**Project Status:** 🚧 Under Active Development  
**Hackathon:** ATOM AI Hackathon — AIbrix × The Skillians  
**Primary Language:** Python

---

## 🎯 Problem Statement

Modern Python applications depend on third-party libraries. These dependencies can contain known security vulnerabilities.

Developers often face several challenges:

- Identifying vulnerable package versions.
- Understanding security advisories.
- Finding appropriate fixed versions.
- Avoiding dependency compatibility problems.
- Applying fixes without breaking existing applications.
- Verifying that remediation actually worked.

Existing vulnerability scanners primarily focus on detection. PatchProof AI aims to extend this process toward evidence-backed remediation and independent verification.

## 💡 Our Solution

PatchProof AI aims to provide an end-to-end workflow:

1. **Dependency Analysis:** Read Python project dependencies.
2. **Vulnerability Detection:** Query OSV.dev for known vulnerabilities.
3. **Version Evaluation:** Compare installed versions against affected version ranges.
4. **Advisory Deduplication:** Group duplicate advisory records using shared identifiers and aliases.
5. **Compatibility Analysis:** Evaluate potential upgrade versions against project requirements.
6. **AI Investigation:** Investigate confirmed security findings using advisory evidence.
7. **Patch Generation:** Prepare reviewable dependency updates.
8. **Human Approval:** Allow developers to review proposed changes before applying them.
9. **Independent Verification:** Recheck dependencies after remediation.
10. **Security Reporting:** Generate understandable reports containing findings and verification evidence.

---

## ⚙️ Current Implemented Features

The following capabilities have been implemented and tested:

| Feature | Status |
|---|---|
| Requirements file parsing | ✅ Implemented |
| Dependency information extraction | ✅ Implemented |
| OSV.dev API integration | ✅ Implemented |
| Live vulnerability lookup | ✅ Implemented |
| Python package version comparison | ✅ Implemented |
| OSV affected-range evaluation | ✅ Implemented |
| Fixed-version extraction | ✅ Implemented |
| Advisory deduplication using aliases | ✅ Implemented |
| Automated unit tests | ✅ Implemented |

### 1. Dependency Parser

Reads Python dependency files and extracts:

- Package name
- Version specifier
- Exact pinned version
- Package extras
- Environment markers
- Direct package URL

Invalid dependency lines are recorded separately.

### 2. OSV.dev Integration

Uses the OSV.dev vulnerability database to retrieve known security advisories.

API endpoint:

`https://api.osv.dev/v1/query`

The integration handles API timeouts, HTTP errors, and invalid JSON responses.

### 3. Deterministic Vulnerability Engine

Uses Python's `packaging` library to compare package versions.

Supported OSV ecosystem range events currently include:

- `introduced`
- `fixed`
- `last_affected`

The engine classifies findings as:

- `affected`
- `unaffected`
- `unknown`
- `not_applicable` (advisory-level evaluation)

Unsupported or malformed range information is treated conservatively rather than automatically classified as safe.

### 4. Advisory Deduplication

OSV may return multiple advisory records describing the same underlying vulnerability.

PatchProof AI groups records using shared identifiers and aliases, such as:

- GHSA identifiers
- CVE identifiers
- PYSEC identifiers

Original advisory records are preserved so their individual evidence and fixed-version information remain available.

---

## 🏗️ Project Architecture

```text
PatchProof-AI/
│
├── app/
│
├── src/
│   ├── __init__.py
│   ├── dependency_parser.py
│   ├── osv_client.py
│   └── vulnerability_engine.py
│
├── tests/
│   ├── __init__.py
│   ├── test_dependency_parser.py
│   ├── test_osv_client.py
│   └── test_vulnerability_engine.py
│
├── data/
│   └── sample_requirements.txt
│
├── README.md
├── requirements.txt
└── .gitignore
```

Additional modules will be introduced as development progresses.

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core development |
| Requests | API communication |
| Packaging | Dependency and version analysis |
| OSV.dev | Open-source vulnerability intelligence |
| Pytest | Automated testing |
| Git & GitHub | Version control |
| Streamlit | Planned user interface |
| AI/LLM | Planned security investigation and remediation assistance |

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or newer
- Git
- Internet connection for OSV.dev API access

### 1. Clone the repository

```bash
git clone https://github.com/Pranav497/PatchProof-AI.git

cd PatchProof-AI
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run automated tests

```bash
python -m pytest -v
```

---

## 🧪 Example: Vulnerability Scan

The current vulnerability engine can scan an individual package.

```powershell
python -c "from src.vulnerability_engine import scan_package; import json; print(json.dumps(scan_package('requests', '2.19.0'), indent=2))"
```

Example output (illustrative):

```json
{
  "package": "requests",
  "installed_version": "2.19.0",
  "status": "affected",
  "advisories": [
    {
      "ids": [
        "CVE-2024-47081",
        "GHSA-9hjg-9r4m-mvj7",
        "PYSEC-2026-1872"
      ],
      "status": "affected"
    }
  ],
  "error": null
}
```

Actual advisory results depend on the current OSV.dev database.

---

## 🧪 Testing

The project currently has **28 automated tests passing**.

Test coverage includes:

- Dependency parsing.
- Invalid dependency handling.
- OSV API success and failure scenarios.
- Version comparison.
- Affected version ranges.
- Open-ended affected ranges.
- Fixed-version extraction.
- Package and ecosystem matching.
- Advisory deduplication.
- Shared alias relationships.

Run the test suite:

```bash
python -m pytest -v
```

---

## 🔐 Security Design Principles

PatchProof AI is being designed around the following principles:

- **Evidence First:** Security decisions should be supported by advisory data.
- **Deterministic Core:** Version matching should use explicit rules rather than LLM guesses.
- **Human Approval:** Proposed dependency changes should be reviewable before application.
- **Fail Safely:** Unknown or unsupported security information should not be treated as safe.
- **Independent Verification:** Generated patches should not automatically be considered successful.
- **Transparency:** Reports should explain what was checked and what remains unverified.

---

## Compatibility Analysis and Safe Upgrade Recommendations

PatchProof AI now evaluates upgrade candidates using three checks:

1. **Security validation:** Re-evaluates candidate versions against retrieved OSV advisories.
2. **Dependency constraint validation:** Checks whether the candidate satisfies the project's version requirements.
3. **Python runtime compatibility:** Checks the package's PyPI `Requires-Python` metadata against the project's Python version.

### Recommendation Pipeline

A candidate is recommended only when all three checks return a successful result.

The pipeline:
- Extracts fixed versions from affected advisories.
- Evaluates candidates in ascending version order.
- Rejects candidates that violate project constraints.
- Rejects candidates that remain affected or have unknown security status.
- Rejects candidates with incompatible or unknown Python compatibility.
- Returns a structured recommendation with supporting check results.

### Example

For `requests==2.19.0`, Python `3.13`, and the constraint `>=2.0,<3.0`, the live test recommended `2.33.0`.

Results:
- Security status: Unaffected by retrieved, supported OSV ranges.
- Requirement status: Compatible.
- Python status: Compatible.
- Overall status: Recommended.

**Important limitation:** These checks do not guarantee complete application compatibility, transitive dependency resolution, or freedom from all vulnerabilities.

## 🗺️ Development Roadmap

| Phase | Planned Work |
|---|---|
| Day 1 | Project setup and dependency parser |
| Day 2 | OSV.dev API integration |
| Day 3 | Vulnerability engine and advisory deduplication |
| Day 4 | Dependency compatibility engine |
| Day 5 | AI security investigator |
| Day 6 | Patch generation and human approval |
| Day 7 | Repair Confidence Gate and verification |
| Day 8 | Interactive Streamlit interface |
| Day 9 | Evaluation, testing and robustness |
| Day 10 | Final demo, documentation and presentation |

---

## 🎯 Long-Term Vision

The goal is to develop PatchProof AI into a reliable security remediation assistant that helps developers move beyond vulnerability detection toward safer, explainable, and verifiable dependency updates.

The central idea is simple:

**Detect → Investigate → Recommend → Review → Repair → Verify**

A proposed fix should never be presented as a verified fix without independent evidence.

---

## 👨‍💻 Author

**Pranav Pawar**

B.Tech Computer Science Engineering  
Pimpri Chinchwad University, Pune

GitHub: [Pranav497](https://github.com/Pranav497)

Project Repository: [PatchProof AI](https://github.com/Pranav497/PatchProof-AI)

---

*Built as part of the ATOM AI Hackathon by AIbrix × The Skillians.*

#AI #CyberSecurity #Python #ArtificialIntelligence #DevSecOps #OpenSource
