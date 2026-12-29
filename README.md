# PatchProof AI 🛡️

### Detect. Investigate. Remediate. Verify.

**PatchProof AI** is an evidence-driven Python dependency security tool that detects vulnerable dependencies, investigates security advisories, recommends compatible upgrades, generates remediation patches, and independently verifies repair outcomes.

It combines deterministic security analysis with local AI-assisted investigation.

> **Core principle:** AI explains security evidence. Deterministic backend logic controls security decisions.

---

## 🎯 Problem Statement

Python applications rely on third-party dependencies that may contain known security vulnerabilities.

Developers often struggle to:

- Identify vulnerable dependency versions.
- Understand CVE, GHSA, and other security advisories.
- Find appropriate fixed versions.
- Select upgrades compatible with project requirements and Python runtime.
- Apply dependency updates safely.
- Confirm whether a remediation resolved the identified vulnerability.

PatchProof AI brings these activities together in one evidence-driven workflow.

---

## ⭐ Project Highlights

- **84 automated tests passing** in the latest test run.
- OSV.dev integration for vulnerability intelligence.
- Local AI investigation using Qwen2.5 1.5B through Ollama.
- Evidence-backed upgrade recommendations.
- Python runtime and dependency constraint compatibility checks.
- Human-approved patch application with backup safeguards.
- Independent post-remediation verification.
- Interactive Streamlit dashboard with six workspaces.

---

## 💡 Key Features

### 1. Dependency Parser
- Parses Python `requirements.txt` files.
- Extracts package names and version specifiers.
- Handles package extras, environment markers, and direct URLs.
- Identifies exact pinned dependencies.
- Handles invalid requirement lines.

### 2. Vulnerability Detection
- Integrates with the OSV.dev vulnerability database.
- Retrieves package vulnerability information.
- Evaluates supported OSV version-range events.
- Supports `introduced`, `fixed`, and `last_affected` events.
- Distinguishes affected, unaffected, unknown, and not-applicable results.

### 3. Advisory Intelligence
- Deduplicates related vulnerability records.
- Connects CVE, GHSA, and PYSEC identifiers through advisory aliases.
- Preserves original advisory evidence.
- Extracts fixed versions from retrieved advisory records.

### 4. Compatibility Engine
- Extracts fixed-version candidates.
- Checks project dependency constraints.
- Evaluates candidates against available advisory evidence.
- Checks Python runtime compatibility using PyPI metadata.
- Recommends upgrade candidates only when implemented checks pass.

### 5. Local AI Investigator
- Uses Ollama with the Qwen2.5 1.5B model.
- Generates human-readable vulnerability explanations.
- Preserves advisory group relationships.
- Validates AI-generated advisory identifiers.
- Populates fixed versions exclusively from trusted OSV evidence.
- Handles invalid JSON, connection failures, and timeouts.

**Security boundary:** The AI model does not independently determine vulnerability status, select trusted fixed versions, or verify remediation success.

### 6. Remediation Center
- Generates dependency update previews.
- Produces unified diffs before modifying files.
- Preserves unrelated requirements and inline comments.
- Rejects ambiguous or duplicate matching dependency entries.
- Requires explicit human approval before applying a patch.
- Creates a backup before modifying the original file.
- Checks whether the original file changed after preview.
- Verifies the written content after patch application.
- Attempts rollback if patch writing fails.

### 7. Independent Verification
- Compares expected and actual dependency versions.
- Performs a fresh vulnerability scan using OSV-backed analysis.
- Returns `verified`, `failed`, or `unverified`.
- Treats scan errors and unknown vulnerability results as unverified.
- Does not treat a matching version alone as proof of security.

### 8. Streamlit Security Dashboard

The application provides six main workspaces:

| Workspace | Purpose |
|---|---|
| Overview | Security dashboard and latest scan snapshot |
| Dependency Scanner | Upload and scan project dependencies |
| Vulnerability Intelligence | Explore advisory evidence |
| AI Investigator | Generate evidence-based explanations |
| Remediation Center | Preview and apply approved dependency patches |
| Verification Center | Independently verify remediation outcomes |

---

## ⚙️ System Architecture

```text
                  Python Project
                        |
                        v
                Dependency Parser
                        |
                        v
                   OSV.dev API
                        |
                        v
              Vulnerability Engine
                        |
                        v
              Advisory Deduplication
                        |
                        v
              Compatibility Engine
                 /            \
                v              v
        Version Constraints  Python Runtime
                 \            /
                        |
                        v
              Safe Upgrade Candidate
                        |
             +----------+----------+
             |                     |
             v                     v
       Patch Generator       AI Investigator
             |                     |
             v                     v
       Patch Preview          Local Ollama
             |                     |
             v                     v
       Human Approval       Evidence Validation
             |
             v
        Backup Creation
             |
             v
       Patch Application
             |
             v
      Independent Verification
             |
             v
       OSV-backed Rescan
             |
             v
       Verification Result
```

AI-generated explanations are separated from deterministic security decisions. Fixed versions and vulnerability verification rely on backend evidence rather than model-generated claims.

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Streamlit | Interactive dashboard |
| Requests | HTTP API integration |
| Packaging | Dependency parsing and version comparison |
| OSV.dev | Vulnerability intelligence |
| PyPI JSON API | Python package compatibility metadata |
| Ollama | Local language model execution |
| Qwen2.5 1.5B | AI-assisted investigation |
| Pytest | Automated testing |
| Git and GitHub | Version control |

---

## 📁 Project Structure

```text
PatchProof-AI/
│
├── app/
│   └── dashboard.py
│
├── src/
│   ├── __init__.py
│   ├── dependency_parser.py
│   ├── osv_client.py
│   ├── vulnerability_engine.py
│   ├── compatibility_engine.py
│   ├── python_compatibility.py
│   ├── ai_investigator.py
│   ├── patch_generator.py
│   ├── patch_applier.py
│   └── verification_engine.py
│
├── tests/
│   ├── test_ai_investigator.py
│   ├── test_compatibility_engine.py
│   ├── test_dependency_parser.py
│   ├── test_integration_workflow.py
│   ├── test_osv_client.py
│   ├── test_patch_applier.py
│   ├── test_patch_generator.py
│   ├── test_python_compatibility.py
│   ├── test_verification_engine.py
│   └── test_vulnerability_engine.py
│
├── data/
│   └── sample_requirements.txt
│
├── README.md
├── requirements.txt
└── .gitignore
```

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10 or later
- Git
- Ollama (for local AI investigation)
- Qwen2.5 1.5B model

### 1. Clone the repository

```bash
git clone https://github.com/Pranav497/PatchProof-AI.git
cd PatchProof-AI
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

Activate on Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure the local AI model

Install Ollama from:

https://ollama.com/

Download the model:

```bash
ollama pull qwen2.5:1.5b
```

Confirm the model is available:

```bash
ollama list
```

Ensure Ollama is running locally before using AI Investigator.

### 5. Run the application

```bash
python -m streamlit run app/dashboard.py
```

### 6. Run automated tests

```bash
python -m pytest -v
```

---

## 🧪 Testing

**Latest automated test result: 84 passed, 0 failed.**

The test suite covers:

- Dependency parsing and validation.
- OSV API integration and error handling.
- Vulnerability version-range evaluation.
- Advisory deduplication.
- Fixed-version extraction.
- Upgrade candidate selection.
- Project version constraints.
- Python runtime compatibility.
- AI evidence construction and response validation.
- Advisory identifier validation.
- OSV-backed fixed-version handling.
- Patch generation and diff creation.
- Human approval requirements.
- Backup creation and patch application.
- Windows line-ending preservation.
- Patch tampering detection.
- Rollback after write failure.
- Independent repair verification.
- Verification error and exception handling.
- End-to-end vulnerability remediation workflow.

Tests use mocked responses where appropriate to validate application behavior without depending on live external services.

---

## 🛡️ Security Design Principles

1. **Evidence-first analysis:** Security decisions use retrieved vulnerability evidence and deterministic backend logic.
2. **AI as an assistant:** AI generates explanations rather than making authoritative security decisions.
3. **Human approval:** File modifications require explicit approval.
4. **Backup before modification:** The original dependency file is backed up before patch application.
5. **Independent verification:** A separate verification process checks the resulting dependency version and vulnerability status.
6. **Fail safely:** Unknown results and scan failures are not treated as successful verification.

---

## ⚠️ Current Limitations

- Dependency parsing currently focuses on `requirements.txt`.
- The scanner currently analyses exact pinned dependencies (`package==version`).
- OSV version-range handling supports selected ecosystem event formats, not every possible format.
- Security conclusions are limited to the retrieved and supported OSV evidence.
- PyPI `Requires-Python` compatibility does not guarantee complete application or transitive dependency compatibility.
- AI output validation checks response structure and evidence references but cannot prove every generated explanation is factually correct.
- A verified result means no affected supported OSV ranges were found in the retrieved scan. It does not prove that a package is completely secure.
- The current verification engine checks the supplied package version; it does not independently inspect the installed Python environment or validate the entire application's runtime behavior.

---

## 🗺️ Development Progress

| Stage | Work | Status |
|---|---|---|
| Day 1 | Dependency parser and automated tests | Completed |
| Day 2 | OSV.dev API integration | Completed |
| Day 3 | Vulnerability analysis and advisory deduplication | Completed |
| Day 4 | Compatibility engine and upgrade recommendations | Completed |
| Day 5 | Local AI investigator | Completed |
| Day 6 | Patch generation and application safeguards | Completed |
| Day 7 | Repair verification workflow | Completed |
| Day 8 | Streamlit dashboard and robustness improvements | Completed |
| Day 9 | Dashboard validation, integration evaluation, visual improvements and 84 passing tests | Completed |
| Day 10 | Final demonstration, documentation polish and submission preparation | In Progress |

---

## 👨‍💻 Developer

**Pranav Pawar**

B.Tech Computer Science | AI/ML and Software Development

- GitHub: https://github.com/Pranav497
- Repository: https://github.com/Pranav497/PatchProof-AI

---

## 🌱 Project Vision

PatchProof AI aims to go beyond simply identifying vulnerable dependencies.

It aims to provide evidence-backed answers to three important questions:

1. Why is this dependency vulnerable?
2. Why is this upgrade a suitable candidate?
3. What evidence supports the conclusion that the remediation worked?

**PatchProof AI — Detect. Investigate. Remediate. Verify.**
