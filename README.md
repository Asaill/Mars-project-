# MARS — LLM-Powered Malware Analysis and Explanation Agent

MARS is an academic cybersecurity project that turns CAPE sandbox JSON reports into evidence-based, human-readable malware analysis. It combines deterministic rules, MITRE ATT&CK technique mapping, and an optional language model to help analysts understand observed behavior, classify threats, and identify defensive actions.

MARS does not execute malware. The public repository contains source code, documentation, rule definitions, synthetic examples, evaluation tooling, and tests—not malware binaries, raw sandbox reports, credentials, or private study responses.

## Features

- Ingest CAPE-format reports via the web application and API.
- Normalize and filter sandbox events, including process, file, registry and network behavior.
- Use YARA rules and evidence-based mappings to support malware analysis.
- Check model-generated claims against observed evidence and fall back to deterministic rules when needed.
- Present threat type, confidence, supported MITRE ATT&CK techniques, indicators and defensive recommendations.
- Export analysis reports as Markdown and retain analysis history.
- Support optional model integration, login, CAPE connectivity, caching and Docker-based deployment.

## Technology stack

| Layer | Technology |
| --- | --- |
| Backend / REST API | Python 3.11+, FastAPI, Uvicorn, Pydantic |
| LLM integration | LiteLLM; optional local Ollama models |
| Malware-analysis rules | YARA (yara-python), JSON rule tables, MITRE ATT&CK |
| Frontend | React 18.3.1, JavaScript, custom CSS |
| Storage and caching | SQLite (local), PostgreSQL and Redis (optional) |
| Templates | Jinja2 |
| Testing | pytest, HTTPX, coverage |
| Deployment | Docker Compose, Nginx (optional) |

The frontend uses locally bundled React and custom styles. A Tailwind CSS dependency is not required or included in this source snapshot.

## Architecture

The analysis pipeline is organized into six agents:

| Agent | Responsibility |
| --- | --- |
| 1. Sandbox intake | Accept and retrieve CAPE reports. |
| 2. Preprocessor | Normalize events, filter noise, extract behavioral evidence and apply YARA rules. |
| 3. Prompt builder | Construct structured, evidence-aware prompts. |
| 4. LLM analyst | Request a structured response from an optional language model, with retry and rule-based fallback. |
| 5. Report generator | Validate model claims against evidence and assemble the analysis report. |
| 6. Feedback and metrics | Support review, feedback and analysis metrics. |

See [Architecture](docs/architecture.md), [Evidence checking](docs/evidence_check.md), and [Threat model](docs/threat_model.md) for further details.

## Getting started

### Prerequisites

- Python 3.11 or newer
- Git (to clone the repository)
- Optional: Docker and Docker Compose for the container deployment
- Optional: Ollama for a local language model

### 1. Create a virtual environment and install dependencies

Windows (PowerShell):

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Linux / macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

The dependency versions are pinned in the original requirements files for reproducibility.

### 2. Start the application

Windows (PowerShell):

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8765
```

Linux / macOS:

```bash
python -m uvicorn app.server:app --host 127.0.0.1 --port 8765
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765) in a browser.

The default local configuration supports rule-based analysis and SQLite; no API key, external model, or live sandbox is required for synthetic-report demonstrations.

### 3. Try a synthetic demo

1. Open **New analysis**.
2. Upload a JSON example from the `examples/` directory, such as `examples/demo_ransomware.json`.
3. Keep the analysis method set to **Without a model (rules only)**.
4. Select **Analyze** and review the report, evidence, ATT&CK techniques, and recommended actions.
5. Optionally download the report as Markdown.

The examples are synthetic and do not contain executable malware. Raw stored reports are deliberately omitted from this public snapshot, so use the upload option rather than relying on preset stored hashes.

### 4. Optional local configuration

For custom configuration, create a private `.env` from the supplied `.env.example` template. The template has blank, commented settings only. Uncomment and set only the values you need locally.

Windows:

```powershell
Copy-Item .env.example .env
.\.venv\Scripts\python.exe -m uvicorn app.server:app --host 127.0.0.1 --port 8765 --env-file .env
```

Linux / macOS:

```bash
cp .env.example .env
python -m uvicorn app.server:app --host 127.0.0.1 --port 8765 --env-file .env
```

Never commit `.env`, provider credentials, private keys, or authentication secrets. The Git and Docker ignore files exclude sensitive local configuration.

For optional Ollama integration, CAPE connectivity, and Docker deployment, see [Installation](docs/installation.md) and [Configuration](docs/configuration.md). Configure any required Docker database password in your local environment before starting Compose.

## Testing and evaluation

Windows:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tools/check_consistency.py
.\.venv\Scripts\python.exe tools/run_evaluation.py --set demo
```

Linux / macOS:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
python tools/check_consistency.py
python tools/run_evaluation.py --set demo
```

The public test suite uses temporary synthetic CAPE replay fixtures and simulated model/sandbox services. It does not need malware binaries, model credentials, or the private research reports. Tests requiring the original labelled research reports deliberately skip when those reports are absent.

**Public snapshot test validation:** Python 3.12.16, pytest 9.2.0, and the pinned development dependencies (including SciPy 1.18.1): **240 passed, 2 skipped, 0 failed**. The two skipped tests require the original research datasets; this run does not reproduce or validate the reported research evaluation metrics.

See [Tests](docs/tests.md) and [Evaluation methodology](docs/evaluation.md) for more information.

## Repository structure

```text
MARS/
├── agent_one/       # Sandbox intake
├── agent_two/       # Preprocessing and YARA
├── agent_three/     # Prompt construction
├── agent_four/      # LLM integration
├── agent_five/      # Evidence validation and reporting
├── agent_six/       # Feedback and metrics
├── app/             # FastAPI application and React frontend
├── database/        # Storage and cache layer
├── data/            # Selected non-secret evaluation metadata and evidence labels
├── docker/          # Container configuration
├── docs/            # Architecture, installation, methodology and user manual
├── examples/        # Synthetic CAPE-format JSON examples
├── tests/           # Automated tests and simulated services
├── tools/           # Evaluation and maintenance utilities
├── .env.example     # Blank configuration template
├── .gitignore       # Excludes secrets and local/generated artifacts
├── compose.yaml
├── requirements.txt
└── requirements-dev.txt
```

## Academic reproducibility and responsible use

MARS was developed for academic study and defensive malware analysis. Use it only with authorized reports and infrastructure. Do not submit malware samples, sensitive information, or third-party confidential data to public repositories or external model services.

The public source snapshot intentionally excludes raw CAPE reports, development report archives, generated results, malware binaries, the large demo bundle and private study records. Evaluation documentation describes the original local research workflow; dataset-dependent analyses can be reproduced only with authorized access to the original data. Publicly included metadata and synthetic examples support inspection and basic demonstrations.

For a fuller explanation, see the [User Manual](docs/user_manual.md), [API Reference](docs/api.md), and [Sample Handling](docs/sample_handling.md).

## Third-party components

MITRE ATT&CK and CAPE are referenced as part of the analysis workflow. The bundled frontend retains its upstream library license notices under `app/static/vendor/`. No standalone project license is asserted; the project owner may select a license separately.
