# PatchProof AI

**A Python dependency vulnerability detection and remediation tool.**

[Live Demo](https://patchproof-ai-pranav.streamlit.app/) · [GitHub Repository](https://github.com/Pranav497/PatchProof-AI)

---

## What is PatchProof AI?

When a Python developer discovers that a dependency has a known vulnerability, identifying the issue is only the first step. They still need to understand the advisory, find a suitable fixed version, update the dependency, and check whether the issue has actually been resolved.

I built PatchProof AI to bring these steps into one workflow.

It scans pinned Python dependencies against the OSV.dev vulnerability database, presents the relevant security evidence, evaluates possible upgrades, generates remediation patches, and checks the result with a fresh vulnerability scan.

The goal is simple: make dependency security easier to investigate and safer to act on.

## The problem I wanted to solve

Most dependency scanners are useful for identifying vulnerable packages, but developers still need to make several decisions after receiving an alert:

- Which security advisory affects this version?
- Is there a fixed version available?
- Is that version compatible with the project?
- What exactly will change in the requirements file?
- Has the vulnerability been resolved after the update?

PatchProof AI focuses on connecting these steps instead of stopping at vulnerability detection.

## How it works

The application is organized around six workspaces.

| Workspace | What it does |
|---|---|
| Overview | Summarizes the dependency security status. |
| Dependency Scanner | Parses requirements files and scans pinned packages. |
| Vulnerability Intelligence | Displays OSV advisories and their security evidence. |
| AI Investigator | Explains structured vulnerability findings using a local Qwen model. |
| Remediation Center | Evaluates upgrade candidates and prepares patch previews. |
| Verification Center | Performs a fresh scan to check the remediation result. |

The workflow is:<img width="1700" height="2952" alt="image" src="https://github.com/user-attachments/assets/9d05cf28-fdab-47ec-8966-8064aef3fac1" />


```text
Requirements File
       |
       v
Dependency Parser
       |
       v
Vulnerability Scanner
       |
       v
OSV.dev Advisory Data
       |
       v
Vulnerability Investigation
       |
       +------> AI Explanation
       |
       v
Compatibility Evaluation
       |
       v
Patch Preview
       |
       v
User Approval
       |
       v
Patch Application
       |
       v
Fresh Vulnerability Scan
       |
       v
Verification Result
```

## A practical example

Consider a project with the following dependencies:

```text
requests==2.31.0
flask==2.2.0
numpy==1.26.0
```

If a dependency is affected by a known vulnerability, PatchProof AI retrieves the associated advisory information from OSV.dev.

Instead of showing only a warning, the application helps the developer move through the remediation process:

1. Identify the affected package.
2. Review its vulnerability advisory.
3. Check available fixed-version evidence.
4. Evaluate an upgrade candidate against compatibility information.
5. Preview the proposed requirements-file change.
6. Approve the change before applying it.
7. Run a fresh vulnerability scan.

For the Requests example, the application can evaluate an upgrade candidate such as `2.33.0` using the available advisory and compatibility evidence.

The recommended version is a candidate for the demonstrated workflow, not a guarantee that every project should use that version.

## What makes the implementation different?

### 1. Security decisions are not delegated to AI

One of the main design decisions in this project was to keep security-critical operations deterministic.

The vulnerability engine uses OSV.dev data to determine vulnerability status. The compatibility engine evaluates upgrade candidates. The patch and verification modules handle remediation and checking.

The AI component is used to explain structured findings, not to decide whether a package is vulnerable or whether a patch should be applied.

### 2. Remediation requires approval

PatchProof AI does not silently modify a project's dependency file.

The remediation process includes:

- Generating a patch preview.
- Checking that the file has not unexpectedly changed.
- Requiring explicit approval.
- Creating a backup before applying changes.
- Reading back the updated file.
- Attempting rollback if writing fails.

This keeps the developer in control of dependency changes.

### 3. Verification is a separate step

Applying an upgrade does not automatically mean the vulnerability is fixed.

The Verification Center checks the supplied updated package version and performs a fresh OSV scan. It then presents the result.

This is important because remediation and verification are two different operations.

## Technical implementation

| Component | Implementation |
|---|---|
| Frontend | Streamlit |
| Backend | Python |
| Vulnerability database | OSV.dev API |
| AI model | Qwen2.5 1.5B |
| Local model runtime | Ollama |
| Package metadata | PyPI JSON API |
| Version handling | Python Packaging |
| Testing | Pytest |
| Deployment | Streamlit Community Cloud |
| Version control | Git and GitHub |

### Main backend modules

The application separates its core responsibilities into individual modules:

- `dependency_parser.py` — reads and extracts dependencies from requirements files.
- `osv_client.py` — communicates with the OSV.dev API.
- `vulnerability_engine.py` — analyzes package versions against vulnerability records.
- `compatibility_engine.py` — evaluates upgrade candidates using advisory and compatibility information.
- `patch_generator.py` — prepares remediation patch previews.
- `patch_applier.py` — applies approved changes with safeguards.
- `verification_engine.py` — checks the supplied updated version through a fresh scan.
- `ai_investigator.py` — uses local AI to explain structured vulnerability evidence.

## AI implementation

The AI Investigator uses Qwen2.5 1.5B through Ollama.

The backend provides structured vulnerability information to the model so it can generate explanations, summaries, and investigation findings.

I deliberately kept the AI layer separate from the security decision-making logic. This reduces dependence on generated text for security-critical decisions.

**Deployment note:** The live Streamlit deployment does not have access to Ollama running on my personal computer. AI-assisted investigation is therefore available when running the project locally with Ollama, while the hosted version provides the scanning and vulnerability intelligence workflows.

## Running locally

Clone the repository:

```bash
git clone https://github.com/Pranav497/PatchProof-AI.git
cd PatchProof-AI
```

Create and activate a virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the application:

```bash
python -m streamlit run app/dashboard.py
```

To enable local AI investigation, install Ollama and download the model:

```bash
ollama pull qwen2.5:1.5b
```

Make sure the Ollama service is running before using the AI Investigator.

## Testing

I used Pytest to test the application's core backend functionality.

Run the tests:

```bash
python -m pytest -v
```

**Latest recorded result: 84 tests passed.**

The test suite covers dependency parsing, API handling, vulnerability analysis, compatibility checks, patch generation, patch safeguards, verification, and AI investigation handling.

## Current limitations

This is a hackathon MVP, and there are areas that still need improvement.

- The current scanner primarily supports exact pinned dependencies such as `requests==2.31.0`.
- Range-based and unpinned dependencies are not fully covered.
- Local AI investigation requires Ollama and the Qwen model.
- The cloud deployment cannot access the Ollama service running on my local machine.
- Upgrade recommendations depend on available advisory evidence and project compatibility.
- Verification checks the supplied package version against a fresh OSV scan; it does not independently inspect the entire installed Python environment.
- A clean scan does not guarantee that a package has no undiscovered vulnerabilities.

## Project links

- **Live application:** https://patchproof-ai-pranav.streamlit.app/
- **Source code:** https://github.com/Pranav497/PatchProof-AI

---

## About the project

Built independently as part of the **ATOM AI Hackathon by The Skillians and AIbrix**.

The project helped me explore how vulnerability intelligence, deterministic backend logic, local language models, and controlled file operations can work together in a practical developer-security tool.

**PatchProof AI — from finding a vulnerable dependency to verifying its remediation.**
