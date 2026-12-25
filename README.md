# PatchProof AI 🛡️

### From Vulnerability Detection to Evidence-Based Remediation

PatchProof AI is an AI-assisted Python dependency security tool designed to detect vulnerable dependencies, analyze security advisories, recommend compatible upgrades, and eventually generate verifiable remediation patches.

It combines **deterministic security analysis** with **local AI-assisted investigation** to make dependency security analysis more understandable, explainable, and reliable.

The core principle is simple:

> AI can explain security evidence, but deterministic logic must control security decisions.

---

## 🎯 Problem Statement

Python projects depend on third-party libraries that may contain known security vulnerabilities.

Developers often face several challenges:

- Identifying vulnerable dependency versions.
- Understanding security advisories and CVE/GHSA references.
- Finding fixed versions.
- Checking whether an upgrade is compatible with project requirements.
- Understanding whether a recommended version supports their Python runtime.
- Verifying whether a proposed remediation actually resolves the identified issue.

PatchProof AI aims to bring these steps into one evidence-driven workflow.

---

## 💡 Our Approach

PatchProof AI follows a structured dependency security workflow:

1. Parse project dependencies.
2. Query vulnerability information from OSV.dev.
3. Analyze affected version ranges using deterministic logic.
4. Group duplicate advisories using vulnerability identifiers and aliases.
5. Extract available fixed versions.
6. Check project version constraints.
7. Check Python runtime compatibility using PyPI metadata.
8. Recommend a safe upgrade candidate.
9. Use a local AI model to explain the available advisory evidence.
10. Validate AI-generated advisory IDs and fixed versions against the original evidence.

Future stages will introduce patch generation, human approval, and independent post-remediation verification.

---

## ⚙️ Current Implemented Features

### 1. Dependency Parser
- Parses Python dependencies from `requirements.txt`.
- Extracts package names and version specifiers.
- Identifies exact pinned versions.
- Extracts package extras, environment markers, and direct URLs.
- Handles invalid requirement lines.

### 2. OSV Vulnerability Integration
- Integrates with the OSV.dev vulnerability API.
- Queries vulnerabilities using package name, ecosystem, and installed version.
- Handles API timeouts and request errors.
- Returns structured vulnerability information.

### 3. Deterministic Vulnerability Analysis
- Evaluates installed versions against supported OSV ecosystem version ranges.
- Supports `introduced`, `fixed`, and `last_affected` events.
- Uses Python's `packaging` library for version comparison.
- Distinguishes between affected, unaffected, unknown, and not-applicable results.

### 4. Advisory Deduplication
- Groups vulnerability records using IDs and aliases.
- Connects related CVE, GHSA, and PYSEC identifiers.
- Preserves original advisory records for evidence and analysis.

### 5. Compatibility Engine
- Extracts fixed-version candidates from vulnerability records.
- Checks candidates against project version constraints.
- Evaluates candidate versions against retrieved OSV advisory evidence.
- Checks Python runtime compatibility using PyPI package metadata.
- Recommends an upgrade only when the implemented checks pass.

### 6. Local AI Investigator
- Integrates Ollama with the Qwen2.5 1.5B model.
- Generates human-readable explanations from structured vulnerability evidence.
- Preserves advisory group information.
- Validates generated advisory IDs against original evidence.
- Validates fixed versions against the corresponding advisory group.
- Rejects missing groups, invented identifiers, and unsupported fixed versions.
- Handles invalid JSON, connection errors, and timeouts.

**Important:** The AI investigator assists with explanations. It does not independently determine vulnerability status, select upgrade candidates, execute commands, or verify that a remediation has succeeded.

---

## 🏗️ System Architecture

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
                        v
                AI Investigator
                        |
                  Ollama Local
                 Qwen2.5 1.5B
                        |
                        v
              Evidence Validation
                        |
                        v
               Structured Analysis
```

*The architecture represents implemented functionality through Day 5. Remediation and verification stages are planned.*

---

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Requests | HTTP API integration |
| Packaging | Dependency parsing and version comparison |
| OSV.dev | Open-source vulnerability intelligence |
| PyPI JSON API | Python package compatibility metadata |
| Ollama | Local LLM execution |
| Qwen2.5 1.5B | AI-assisted vulnerability investigation |
| Pytest | Automated testing |
| Git & GitHub | Version control |

---

## 📂 Project Structure

```text
PatchProof-AI/
│
├── app/
│
├── src/
│   ├── __init__.py
│   ├── dependency_parser.py
│   ├── osv_client.py
│   ├── vulnerability_engine.py
│   ├── compatibility_engine.py
│   ├── python_compatibility.py
│   └── ai_investigator.py
│
├── tests/
│   ├── test_dependency_parser.py
│   ├── test_osv_client.py
│   ├── test_vulnerability_engine.py
│   ├── test_compatibility_engine.py
│   ├── test_python_compatibility.py
│   └── test_ai_investigator.py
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

### 1. Clone the Repository

```bash
git clone https://github.com/Pranav497/PatchProof-AI.git
```

```bash
cd PatchProof-AI
```

### 2. Create a Virtual Environment

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Set Up the Local AI Model

Install Ollama from:

https://ollama.com/

Download the model:

```bash
ollama pull qwen2.5:1.5b
```

Check the downloaded model:

```bash
ollama list
```

Ollama should be running locally before using the AI investigation functionality.

### 5. Run Automated Tests

```bash
python -m pytest -v
```

---

## 🧪 Testing

The project currently has **57 automated tests passing**.

Testing covers:

- Dependency parsing.
- OSV API integration.
- API error handling.
- Vulnerability version-range evaluation.
- Advisory deduplication.
- Fixed-version extraction.
- Upgrade candidate selection.
- Project version constraint checks.
- Python runtime compatibility.
- AI evidence payload construction.
- AI response schema validation.
- Advisory ID and fixed-version validation.
- AI connection and timeout handling.

Tests use mocked responses where appropriate to validate application behavior without depending on live external services.

---

## 🔐 Security Design Principles

PatchProof AI follows several important design principles:

**1. Deterministic Security Decisions**

Vulnerability classification and compatibility decisions are handled by deterministic Python logic rather than trusting LLM-generated conclusions.

**2. Evidence-Based AI**

The AI investigator receives structured advisory evidence instead of unrestricted vulnerability data.

**3. Output Validation**

AI-generated advisory identifiers and fixed versions must match the supplied evidence.

**4. Local AI Processing**

Ollama allows the investigation model to run locally without requiring a paid external LLM API.

**5. Human Approval**

Future remediation functionality will require human review before proposed dependency changes are applied.

**6. Independent Verification**

Future verification functionality will independently recheck the dependency state rather than treating a generated patch as proof of success.

---

## 🗺️ Development Roadmap

| Stage | Planned functionality | Status |
|---|---|---|
| Day 1 | Dependency parser | Completed |
| Day 2 | OSV.dev integration | Completed |
| Day 3 | Vulnerability analysis and deduplication | Completed |
| Day 4 | Compatibility engine and safe upgrade recommendations | Completed |
| Day 5 | Local AI investigator | Completed |
| Day 6 | Patch generation and human approval | In progress |
| Day 7 | Repair Confidence Gate and verification | Planned |
| Day 8 | Streamlit user interface | Planned |
| Day 9 | Robustness testing and evaluation | Planned |
| Day 10 | Final demonstration and documentation | Planned |

---

## ⚠️ Current Limitations

- Dependency parsing currently focuses on `requirements.txt`.
- OSV version-range support covers selected ecosystem events, not every possible OSV range format.
- Security conclusions are limited to the retrieved and supported OSV evidence.
- PyPI `Requires-Python` compatibility does not guarantee full application or transitive dependency compatibility.
- AI output validation checks structure and evidence references, but does not prove every generated explanation is factually correct.
- Patch generation and independent remediation verification are not yet implemented.

An `unaffected` result means the version was outside the supported affected ranges found in the retrieved OSV evidence. It does not mean the package is completely secure.

---

## 👨‍💻 Developer

**Pranav Pawar**

B.Tech Computer Science Student | AI/ML & Software Development Enthusiast

- GitHub: https://github.com/Pranav497
- Project Repository: https://github.com/Pranav497/PatchProof-AI

---

## 🌱 Project Vision

The long-term vision of PatchProof AI is to move beyond vulnerability detection and build an evidence-driven dependency remediation system.

The goal is not simply to suggest an upgrade, but to answer three important questions:

1. Why is this dependency vulnerable?
2. Why is this upgrade a suitable candidate?
3. What evidence proves that the remediation worked?

**PatchProof AI — Detect. Investigate. Remediate. Verify.**
