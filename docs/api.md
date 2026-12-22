# API

The interface in the browser uses the same addresses that are listed here. The server also publishes them, with every field, at `/docs` (Swagger UI) and `/openapi.json`. Request and response bodies are typed (`app/schemas.py`).

## Roles

| Role | May do |
|---|---|
| analyst | start analyses, read reports, download them, leave feedback |
| team | everything an analyst may do; also read prompts, raw model answers, measurements, settings and flags, and mark flags as reviewed |

The role is checked by the server on every request (`app/auth.py`). The page only hides tabs that the role cannot use.

Login is switched on by listing accounts in `MARS_USERS` (see `tools/make_user.py`). A session is a signed cookie (`HttpOnly`, `SameSite=Strict`) that is valid for `SESSION_HOURS`. Passwords are stored as PBKDF2-SHA256 hashes with 200,000 rounds and a random salt. Five wrong passwords lock a user name for one minute.

When `MARS_USERS` is empty, login is off and every request is treated as the user `local` with the team role. This mode is meant for one person on one computer; the server should then listen on 127.0.0.1 only.

## Addresses

| Method and address | Role | What it does |
|---|---|---|
| `POST /api/login` | none | Body `{"username", "password"}`. Sets the session cookie. |
| `POST /api/logout` | none | Removes the session cookie. |
| `GET /api/me` | any | The signed-in user and role. |
| `GET /api/health` | none | `{"status", "database", "cache"}` for the container health check. Shows no data. |
| `POST /api/analyze` | any | Starts an analysis. Form fields: `file` (a CAPE report as `.json`, or a sample) or `sha256`; `model` (optional method id). Answers `202` with `{"analysis_id", "state", "status_url"}`. With `?wait=true` it answers `200` with the finished run instead (for scripts and tests). |
| `GET /api/analyses/{analysis_id}` | any | State of a started analysis: `queued`, `running`, `done` or `failed`; the number and name of the stage that is running; the six stage names; seconds so far; `run_id` when done; `error` when failed. |
| `GET /api/runs` | any | The newest 200 analyses: id, time, hash, file name, threat type, severity, method. |
| `GET /api/runs/{run_id}` | any | One stored analysis. For an analyst the fields `prompt`, `system_prompt`, `prompt_info`, `model_output` and `pipeline` are left out and `evaluation` holds only the method, the fallback note and the total time. |
| `GET /api/runs/{run_id}/download` | any | The report as a Markdown file. |
| `POST /api/feedback/{run_id}` | any | Body `{"rating": "up" or "down", "comment": up to 1000 characters}`. |
| `GET /api/models` | any | The methods that can be chosen: the rules, the models that the local Ollama server offers, and the configured model. |
| `GET /api/settings` | any | Sandbox mode, default method, prompt version, ATT&CK version, upload limit, stored report hashes. |
| `POST /api/runs/{run_id}/review` | team | Marks the flags of a run as reviewed, with the reviewer's name. |
| `GET /api/admin` | team | Averages per method, ratings per threat type, comments, flagged runs. |
| `GET /api/config` | team | Every setting with its current value. Secrets are shown as "set" or "not set". |

The addresses `/analyze`, `/report/{id}` and `/feedback/{id}` of the first version still work.

## Errors

Every error is a JSON object `{"detail": "..."}` with a sentence that says what to do.

| Status | When |
|---|---|
| 400 | the input is not usable: no file and no hash, both, an empty file, an invalid hash, JSON that is not a CAPE report, an unknown method |
| 401 | no valid session (login is on) |
| 403 | the role may not use this address |
| 404 | no report exists for the hash; unknown run or analysis |
| 413 | the upload is larger than `MAX_UPLOAD_MB` |
| 429 | too many wrong passwords |
| 502 / 504 | the CAPE server cannot be reached or did not finish in time |
| 503 | the database cannot be reached |

## Example

```bash
curl -s -F sha256=<64 hex digits> http://127.0.0.1:8765/api/analyze
# {"analysis_id":"9c1e...","state":"queued","status_url":"/api/analyses/9c1e..."}
curl -s http://127.0.0.1:8765/api/analyses/9c1e...
# {"state":"done","stage":6,"stage_name":"Finished","run_id":12,...}
curl -s http://127.0.0.1:8765/api/runs/12
```
