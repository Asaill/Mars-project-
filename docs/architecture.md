# Architecture

## The six agents

MARS is a pipeline of six stages. Each stage is a Python package with one job, one input and one output, and the server calls them in a fixed order (`app/server.py`, `run_pipeline`).

| # | Agent | Package | Input | Output |
|---|---|---|---|---|
| 1 | Sandbox intake | `agent_one` | an uploaded file or a SHA-256 | the raw CAPE report, with its source (stored, uploaded or live CAPE) |
| 2 | Preprocessor | `agent_two` | the raw report | the evidence summary: filtered call counts, behaviour patterns, files, registry keys, commands, network evidence, signatures, YARA hits |
| 3 | Prompt builder | `agent_three` | the summary | the system prompt and the user prompt, within the token budget |
| 4 | LLM analyst | `agent_four` | the prompts | the model's answer as checked JSON; or the rule-based answer when no model is chosen or the model gives no valid answer |
| 5 | Report generator | `agent_five` | the summary and the answer | the report: threat type, ATT&CK techniques with evidence, plain summary, actions; and the list of unsupported statements |
| 6 | Evaluation | `agent_six` | the measurements of stages 1 to 5 | one metrics row, one flag row per unsupported statement, feedback and reviews |

### Why "agents"

The word is used in the sense of the project proposal: a component with one responsibility that hands a defined result to the next one. The agents do not plan, negotiate or call each other; the order is fixed and only Agent 4 uses a language model. In the terms of the literature this is a sequential multi-stage pipeline with one LLM stage, and not an autonomous multi-agent system. The structure still gives what the proposal wanted from it: each stage can be tested, timed and replaced on its own, and every stage of every analysis is recorded under one analysis ID.

## Where the decisions are made

The model is not trusted with facts. Three tables decide what may be reported, and the model only words the explanation:

- `agent_five/techniques.json`: the 43 ATT&CK techniques that can be reported and the evidence each one needs (generated description: `docs/technique_mapping.md`).
- `agent_five/threat_rules.json`: the scored evidence for each of the 8 threat types (`docs/threat_type_rules.md`).
- `agent_two/patterns.json` and `agent_two/filters.json`: the 57 behaviour patterns with their limits, and what is removed as noise (`docs/noise_filter.md`).

An answer of the model passes through the evidence check before anything is shown. A threat type, technique, indicator, behaviour or family name that the evidence does not support is flagged; the report then shows the rule-based summary and type instead, and the original answer is kept for the team.

## Data flow of one analysis

```mermaid
flowchart LR
    U[Analyst] -->|file or hash| API[FastAPI server]
    API -->|202 + analysis ID| U
    API --> J[Background job]
    J --> A1[1 Intake]
    A1 -->|stored report| R[(data/reports)]
    A1 -.->|optional| C[CAPE sandbox]
    A1 --> A2[2 Preprocessor]
    A2 --> A3[3 Prompt builder]
    A3 --> A4[4 LLM analyst]
    A4 -.->|optional| O[Ollama model]
    A4 --> A5[5 Report generator]
    A5 --> A6[6 Evaluation]
    A6 --> DB[(runs, metrics, feedback, flags)]
    A6 -.-> K[(Redis cache)]
    U -->|status, then report| API
```

Dotted parts are optional: without a CAPE server MARS works on stored and uploaded reports; without a model it uses the rules; without Redis nothing is cached.

## Components when deployed with Docker Compose

| Container | Image | Role |
|---|---|---|
| `web` | nginx | serves the page and passes `/api` to the backend |
| `backend` | Python 3.12 | the FastAPI server with the six agents |
| `db` | PostgreSQL 16 | the four tables; data is kept in a named volume |
| `cache` | Redis 7 | results of finished analyses for 24 hours |

The model runs in Ollama on the host, outside the containers, so that it can use the host's graphics processor.

## Changes from the Capstone 1 design

| Change | Reason |
|---|---|
| A local model (Qwen2.5 3B through Ollama) in place of a commercial one | Capstone 1 assumed GPT-4o through a paid API. There was no budget for it, and report text should not go to an outside service while experimenting |
| Tables decide the facts; the model only words the explanation | In the first build the small model invented technique IDs and gave labels that the trace did not support |
| Replay of stored and uploaded reports beside live CAPE | A CAPE server needs a Linux host with virtualisation, a Windows guest and an isolated network, which the development computers could not run beside the rest of the system |
| WinMET reports added for development | The preprocessing and the rules had to be built on real traces before the sandbox was ready |
| Family names hidden from the model and ignored by the rules | A model that sees a family name answers with the type of that family without reading the behaviour |
| Six agents in one service | The agents run one after another and never in parallel, so separate services would only add network calls between the steps |
| Severity, and threat types matched to the evaluation categories | An analyst has to decide what to open first; the type list has the five evaluated categories with Trojan, Benign and Unknown beside them |
| Login with two roles | The first build hid the team pages but did not protect them |

## Source layout

```
agent_one ... agent_six   the six stages
app/                      server, settings, login, background jobs, typed bodies, the page (static/)
  static/index.html         the page; it loads the style sheets and js/main.js
  static/styles/            tokens.css (colours, sizes, both themes), base.css, layout.css, components.css, views.css
  static/js/                main.js (state and menu), api.js, router.js, analysis.js, ui.js, icons.js, format.js, theme.js
  static/js/views/          one file for each page: dashboard, new_analysis, report, history, team, flags, settings, sign_in
  static/vendor/            React, the two fonts and the licences; nothing is loaded from the internet
database/                 schema.sql, database access, cache
tools/                    evaluation, tables, checks, account tool
tests/                    the test suite and the simulated CAPE server
examples/                 five synthetic reports and the script that builds them
data/                     stored reports, development reports, sample plans
docs/                     these documents
docker/, compose.yaml     container files
```
