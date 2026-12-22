# Installation

> **Public repository note:** Raw CAPE reports, development report archives, generated results, and private study records are not distributed in this snapshot. Use the synthetic examples in `examples/` for a local demo; workflows requiring the original research datasets need authorized local access.

Two ways to run MARS are supported. The first needs only Python and is enough for a demonstration. The second starts the four containers.

## A. Local, with Python

Needs Python 3.11 or newer.

**Linux or macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.server:app --port 8765
```

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.server:app --port 8765
```

Open http://127.0.0.1:8765. In this mode MARS uses a SQLite file (`mars.db`), the stored reports in `data/reports`, the rules, no cache and no login. Nothing else has to be installed and no internet access is needed: the page loads React and its two fonts from `app/static/vendor`.

To change settings, copy `.env.example` to `.env`, edit it, and start the server with `--env-file .env`. All settings are listed in `docs/configuration.md`.

### Secrets

Secrets are the password hashes in `MARS_USERS`, the cookie key `MARS_SECRET`, `CAPE_TOKEN`, `DB_PASSWORD` and the key of a hosted model (`OPENAI_API_KEY`). They are written in `.env` and nowhere else:

- `.env` is listed in `.gitignore`, so git never adds it, and in `.dockerignore`, so it is never copied into an image. Compose passes its values to the backend container as environment variables.
- Make the file readable by its owner only: `chmod 600 .env`.
- `.env.example` is the file that is shared. It names every setting and holds no real value; `python tools/check_consistency.py` fails if a key is written into it or if `.env` is missing from one of the two ignore files.
- A value set in the shell wins over the value in `.env`, so a key can also be given for one start only: `OPENAI_API_KEY=... python -m uvicorn app.server:app`.
- The page never receives a secret: `/api/config` answers "set" or "not set" for the secret settings, and the key of a hosted model is not a MARS setting at all, so no address returns it. The run records in `results/` store settings without secrets.

## B. Docker Compose

Needs Docker with Compose 2.24 or newer.

```bash
cp .env.example .env          # then set DB_PASSWORD in .env
docker compose up --build -d
docker compose ps             # all four services should be "healthy"
```

Open http://127.0.0.1:8088 (another port: `MARS_PORT` in `.env`). Analyses are stored in PostgreSQL in the volume `mars_pgdata`, so they are still there after `docker compose down` and `docker compose up -d`. `docker compose down -v` deletes them.

## The local model (optional)

1. Install Ollama from https://ollama.com and start it.
2. `ollama pull qwen2.5:3b` (about 2 GB).
3. Set `LLM_MODEL=ollama/qwen2.5:3b` in `.env` and restart MARS.
4. `python tools/check_llm.py` sends one stored report to the model and prints the answer.

The method can also be chosen for each analysis in the page; every model that Ollama offers is listed there.

## Login (optional)

```bash
python tools/make_user.py joud analyst      # asks for a password, prints one entry
python tools/make_user.py ethar team
python -c "import secrets; print(secrets.token_hex(32))"
```

Put the entries, separated by commas, into `MARS_USERS` and the random text into `MARS_SECRET`, then restart. Without `MARS_USERS` login is off; use that only on your own computer.

## The CAPE sandbox (optional)

Set `CAPE_URL` (and `CAPE_TOKEN` if the server asks for one) to the address of a CAPE v2 server. MARS then looks up the newest finished task for a hash, and sends an uploaded sample to the sandbox when no report exists. Installing CAPE itself is described in the CAPE documentation; it needs its own isolated host. The client code is tested against a simulated server (`tests/fake_cape.py`).

## Checking the installation

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q                    # the test suite
python tools/check_consistency.py      # tables, prompts, documents and settings agree
python tools/run_evaluation.py --set demo
```
