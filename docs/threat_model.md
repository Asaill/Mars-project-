# Threat model

## What is protected

| Asset | Why it matters |
|---|---|
| The host that runs MARS | it must not be infected by the material it analyses |
| The correctness of a report | an analyst acts on it: a wrong "Benign" or an invented indicator causes harm |
| Stored reports, prompts and comments | they describe an organisation's incidents |
| The accounts | the team role can see prompts and raw model answers |

## Who might attack, and how

| # | Threat | Path | What MARS does | What is left |
|---|---|---|---|---|
| 1 | A sample infects the analysis host | an uploaded file is run or unpacked | MARS never runs, opens or unpacks an upload; it stays in memory and only its hash is taken (docs/sample_handling.md). Execution happens only in the CAPE sandbox | the security of the sandbox host and its network is outside MARS |
| 2 | Text written by the malware author steers the model (prompt injection) | file names, command lines, strings in the report | all report text is inside one data block that the system prompt declares untrusted; `<` is escaped so the block cannot be closed; the answer is checked against the evidence and replaced when it is not supported | a model can still be made to write a misleading sentence that contains no checkable item; the summary is then wrong in tone, not in facts. The hostile text itself can appear in the report when the model reports it as a file name or a command of the sample. Measured with `tools/injection_test.py` and qwen2.5:3b on 11 reports and six hostile texts (`results/injection-20261220-220233-qwen3b`): the model's own answer obeyed in 18 of 66 runs, the report in 0 of 66 (95% CI 0.0 to 5.5%); the shown threat type never changed; in 4 reports a part of the hostile text was quoted in the summary or in the model's advice. Six texts written by us are not a red-team study |
| 3 | The model invents facts (hallucination) | any answer | the evidence check flags indicators, techniques, behaviours, family names and threat types without support; flagged answers are replaced and queued for review | statements that contain none of these (for example a wrong sentence about intent) are not detected |
| 4 | The model repeats a label instead of analysing | family names in the report | family names are removed from the prompt (`HIDE_FAMILY_NAMES`); the rules ignore family signatures | a model may still recognise a family from its file names |
| 5 | A malformed or huge upload exhausts the server | upload | size limit checked before and after reading; JSON structure checked; analyses run in a bounded pool of `WORKERS` threads | no rate limit per user |
| 6 | Someone reads or changes other people's reports | network access to the server | login with two roles checked by the server; signed, HttpOnly, SameSite=Strict cookie; PBKDF2 password hashes; lockout after five wrong passwords | no per-user separation of reports: every signed-in user sees all analyses. TLS must be provided by a reverse proxy |
| 7 | Stored text attacks the reader's browser (stored XSS) | file names and strings shown in the page | the page renders all text through React, which escapes it; file names are cleaned; Markdown downloads indent untrusted text as literal blocks | - |
| 8 | Secrets leak | settings, logs, repository | secrets are read from the environment only (the `.env` file, readable by its owner); `/api/config` shows "set" or "not set"; the reply of a failed model call goes to the server log only, never into an error message; `.gitignore` and `.dockerignore` exclude `.env`, and `tools/check_consistency.py` fails if a key is written into `.env.example` | whoever can read the server log can read parts of model replies |
| 9 | Report data leaves the organisation | a hosted model | the default and the evaluated model run locally in Ollama; a hosted model is used only if someone configures one | with a hosted model the evidence summary is sent to that provider |

## Assumptions

- The CAPE sandbox is installed and isolated by its operator. MARS talks to it over its REST API only.
- The machine that runs MARS is trusted, and so are the people with the team role.
- Without `MARS_USERS` the server is used by one person on one computer and listens on 127.0.0.1.

## Out of scope

Evasion of the sandbox by the malware, attacks on Ollama or PostgreSQL themselves, and denial of service from the network.
