"""MARS server: the routes, and the order of the six stages. The stages live in agent_one to agent_six."""

import json
import logging
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import requests
from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from starlette.formparsers import MultiPartParser

from agent_five import report as report_agent
from agent_five.categories import family_category
from agent_five.techniques import ATTACK_VERSION
from agent_four import llm
from agent_four.models import default_model, list_models
from agent_one import cape_client
from agent_one.intake import intake, limit
from agent_six import feedback as feedback_agent
from agent_six import flags as flags_agent
from agent_six import metrics
from agent_three import prompt as prompt_agent
from agent_two.preprocess import preprocess
from app import auth, config, jobs, schemas
from database import cache
from database.db import StorageError, db, execute, run_columns, save_measurements

app = FastAPI(title="MARS", description="Explains CAPE sandbox reports. See docs/api.md for the roles.")
STATIC = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC), name="static")
log = logging.getLogger("uvicorn.error")

# Starlette writes an upload to a temporary file once it is larger than this. MARS must never put a
# sample on disk, so the threshold is raised to the upload limit: uploads then stay in memory.
MultiPartParser.spool_max_size = limit() + 1
TEAM_FIELDS = ("pipeline", "prompt", "system_prompt", "prompt_info", "model_output")
ANALYST_EVALUATION = ("model", "requested_model", "fell_back", "note", "total_seconds")


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


@app.exception_handler(StorageError)
async def storage_error(request, exc):
    log.error("Database operation failed (%s)", type(exc.__cause__).__name__)
    return JSONResponse({"detail": "Database unavailable. Check storage and retry."}, status_code=503)


@app.middleware("http")
async def limits_and_headers(request: Request, call_next):
    """Refuse an oversized upload from its Content-Length, before any of it is read; mark the page files as "check before use"."""
    size = request.headers.get("content-length", "")
    if size.isdigit() and int(size) > limit() + 1024 * 1024:
        return JSONResponse({"detail": f"The file is too large (limit {config.get('MAX_UPLOAD_MB')} MB)."}, status_code=413)
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        # The browser asks every time whether the page files changed, so an update is never hidden by an old copy.
        response.headers["Cache-Control"] = "no-cache"
    return response


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(STATIC / "index.html")


@app.get("/api/health", response_model=schemas.Health)
def health():
    """For the container health check. Needs no login and shows no data."""
    try:
        with db() as c:
            execute(c, "select 1").fetchone()
        ok = True
    except StorageError:
        ok = False
    return {"status": "ok" if ok else "degraded", "database": ok, "cache": "on" if config.get("REDIS_URL") else "off"}


# Login

@app.post("/api/login", response_model=schemas.User)
def login(body: schemas.LoginIn, request: Request, response: Response):
    if not auth.enabled():
        raise HTTPException(400, "Login is switched off on this server.")
    token = auth.login(body.username.strip(), body.password)
    response.set_cookie(
        auth.COOKIE, token, max_age=3600 * config.get("SESSION_HOURS"), httponly=True, samesite="strict",
        secure=request.url.scheme == "https",
    )  # fmt: skip
    return {"user": body.username.strip(), "role": auth.users()[body.username.strip()][0], "login": True}


@app.post("/api/logout", response_model=schemas.Saved)
def logout(response: Response):
    response.delete_cookie(auth.COOKIE)
    return {"saved": True}


@app.get("/api/me", response_model=schemas.User)
def me(user=Depends(auth.current_user)):
    return user


# Analysis

def run_pipeline(trace, name, data, sha, chosen, username):
    """The six stages for one sample. Returns the stored result; raises HTTPException on failure."""
    pipeline, start = [], time.perf_counter()

    def step(number, fn):
        title = f"{number}. {jobs.STAGES[number - 1]}"
        jobs.update(trace, stage=number, stage_name=jobs.STAGES[number - 1])
        t = time.perf_counter()
        value = fn()
        elapsed = round(time.perf_counter() - t, 6)
        if len(pipeline) >= number:  # a stage that runs twice (the repair round) adds to its entry
            pipeline[number - 1]["seconds"] = round(pipeline[number - 1]["seconds"] + elapsed, 6)
        else:
            pipeline.append({"agent": title, "seconds": elapsed, "analysis_id": trace})
        log.info("%s %s %.6fs", trace, title, elapsed)
        return value

    try:
        info = step(1, lambda: intake(name, data, sha, chosen))
        if "saved" in info:
            saved = info["saved"]
            log.info("%s %s run %s", trace, saved["cache"], saved["id"])
            return saved
        raw, key = info.pop("raw"), info.pop("key")
        summary = step(2, lambda: preprocess(raw))
    except requests.RequestException:
        log.warning("%s CAPE unavailable", trace)
        raise HTTPException(502, "CAPE unavailable. Check the server and try again.")
    except (RuntimeError, TimeoutError) as exc:
        log.warning("%s CAPE task failed", trace)
        raise HTTPException(504 if isinstance(exc, TimeoutError) else 502, str(exc))
    except (KeyError, TypeError, IndexError, AttributeError, RecursionError, json.JSONDecodeError, UnicodeError):
        raise HTTPException(400, "Invalid CAPE JSON. Check the behavior, process and summary fields.")
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))

    system = prompt_agent.system_prompt()
    user_prompt, prompt_info = step(3, lambda: prompt_agent.build(summary, chosen))
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user_prompt}]
    out, meta = step(4, lambda: llm.ask_llm(summary, chosen, messages))
    used = meta["model"] != "offline-rules"
    report, flags = step(5, lambda: report_agent.make_report(summary, out))

    # Repair round: the model sees its unsupported statements once. The answer with fewer flags is kept.
    repair = None
    if used and flags and config.get("LLM_REPAIR"):
        second, reply = step(4, lambda: llm.repair(summary, chosen, messages, meta["raw_reply"], flags, meta))
        repair = {"attempted": True, "flags_before": len(flags), "flags_after": None, "kept": "first answer", "first_answer": out}
        if second:
            report2, flags2 = step(5, lambda: report_agent.make_report(summary, second))
            repair["flags_after"] = len(flags2)
            if len(flags2) < len(flags):
                repair["kept"] = "corrected answer"
                out, report, flags = second, report2, flags2
                meta["raw_reply"] = reply

    # Attach metadata only after the model, rules and evidence checks finish.
    report["family_label"] = family_category(raw)
    report["synthetic"] = raw.get("synthetic") is True

    result = {
        **info,
        "analysis_id": trace,
        "at": now(),
        "user": username,
        "summary": summary,
        "prompt": user_prompt,
        "system_prompt": system,
        "prompt_version": prompt_agent.version(),
        "prompt_info": prompt_info,
        "model_output": out if used else None,
        "report": report,
        "pipeline": pipeline,
        "evaluation": step(6, lambda: metrics.evaluation_record(meta, flags, trace, used, chosen, start, repair)),
        "cache": "MISS" if config.get("REDIS_URL") else "OFF",
    }
    with db() as c:
        fields = run_columns(result)
        row = execute(
            c,
            f"insert into runs(at,sha,data,{','.join(fields)}) values({','.join('?' * (3 + len(fields)))}) returning id",
            (result["at"], result["sha256"], json.dumps(result), *fields.values()),
        ).fetchone()
        result["id"] = row[0]
        save_measurements(c, result["id"], result)
    if not result["evaluation"]["fell_back"]:
        cache.put(key, result)
    log.info("%s saved run %s", trace, result["id"])
    return result


def view(result, user):
    """What a role may see of a run. The analyst gets the report; the team also gets how it was made."""
    if user["role"] == "team":
        return result
    out = {k: v for k, v in result.items() if k not in TEAM_FIELDS}
    out["evaluation"] = {k: result["evaluation"].get(k) for k in ANALYST_EVALUATION}
    return out


@app.post("/analyze", include_in_schema=False)
@app.post(
    "/api/analyze",
    status_code=202,
    response_model=schemas.Accepted | schemas.Run,
    responses={200: {"model": schemas.Run, "description": "With wait=true: the finished analysis"}},
)
def analyze(
    response: Response,
    file: UploadFile | None = File(None),
    sha256: str = Form(""),
    model: str = Form(""),
    wait: bool = Query(False, description="Answer only when the analysis is finished (for scripts and tests)"),
    user=Depends(auth.current_user),
):
    """Start an analysis of one uploaded file or one SHA-256. Answers at once with an analysis ID;
    GET /api/analyses/{analysis_id} then reports the stage and, at the end, the run number."""
    chosen = model.strip() or default_model()
    if chosen not in ("rules", default_model()) and chosen not in {m["id"] for m in list_models()}:
        raise HTTPException(400, "Unknown analysis method.")
    sha = sha256.strip().lower()
    name = data = None
    if file is not None:
        if sha:
            raise HTTPException(400, "Choose either a file or a hash.")
        name, data = file.filename, file.file.read(limit() + 1)  # the upload is read from memory, never from disk
        if not data:
            raise HTTPException(400, "The file is empty.")
        if len(data) > limit():
            raise HTTPException(413, f"The file is too large (limit {config.get('MAX_UPLOAD_MB')} MB).")
    elif not re.fullmatch("[a-f0-9]{64}", sha):
        raise HTTPException(400, "Enter a valid SHA-256 (64 hexadecimal characters).")

    trace = uuid4().hex
    jobs.create(trace, user["user"])
    work = lambda: run_pipeline(trace, name, data, sha, chosen, user["user"])
    if wait:
        response.status_code = 200
        return view(jobs.run(trace, work), user)
    jobs.submit(trace, work)
    return {"analysis_id": trace, "state": "queued", "status_url": f"/api/analyses/{trace}"}


@app.get("/api/analyses/{analysis_id}", response_model=schemas.Status)
def status(analysis_id: str, user=Depends(auth.current_user)):
    job = jobs.get(analysis_id)
    if not job:
        raise HTTPException(404, "No analysis with this ID is known to the running server.")
    return job


def load(run_id):
    with db() as c:
        row = execute(c, "select data,at from runs where id=?", (run_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Run not found.")
    return {**json.loads(row[0]), "id": run_id, "at": row[1]}


@app.get("/api/runs", response_model=list[schemas.RunListItem])
def runs(user=Depends(auth.current_user)):
    with db() as c:
        rows = execute(
            c, "select id,at,sha,threat_type,severity,method,filename from runs order by id desc limit 200"
        ).fetchall()
    return [dict(id=i, at=a, sha256=s, threat=t, severity=v, method=m, filename=f) for i, a, s, t, v, m, f in rows]


@app.get("/report/{run_id}", include_in_schema=False)
@app.get("/api/runs/{run_id}", response_model=schemas.Run)
def run(run_id: int, user=Depends(auth.current_user)):
    return view(load(run_id), user)


@app.get("/api/runs/{run_id}/download", response_class=PlainTextResponse)
def download(run_id: int, user=Depends(auth.current_user)):
    return PlainTextResponse(
        report_agent.to_markdown(load(run_id)),
        headers={"Content-Disposition": f"attachment; filename=mars-{run_id}.md"},
    )


@app.post("/feedback/{run_id}", include_in_schema=False)
@app.post("/api/feedback/{run_id}", response_model=schemas.Saved)
def feedback(run_id: int, f: schemas.FeedbackIn, user=Depends(auth.current_user)):
    if f.rating not in ("up", "down"):
        raise HTTPException(400, "Rating must be 'up' or 'down'.")
    if len(f.comment) > 1000:
        raise HTTPException(400, "Comment is too long (max 1000 characters).")
    load(run_id)
    feedback_agent.save_feedback(run_id, f.rating, f.comment, now(), user["user"])
    return {"saved": True}


# Team only

@app.post("/api/runs/{run_id}/review", response_model=schemas.Reviewed)
def review(run_id: int, user=Depends(auth.team_only)):
    load(run_id)
    if not flags_agent.count(run_id):
        raise HTTPException(400, "This run has no flags.")
    return {"reviewed": True, "flags": flags_agent.mark_reviewed(run_id, now(), user["user"])}


@app.get("/api/admin")
def admin(user=Depends(auth.team_only)):
    """Averages per method, ratings, comments and flagged runs."""
    return metrics.admin_summary()


@app.get("/api/config", response_model=list[schemas.Setting])
def configuration(user=Depends(auth.team_only)):
    """Every setting with its current value. Secrets are not shown."""
    hidden = {"CAPE_TOKEN", "MARS_SECRET", "MARS_USERS", "DATABASE_URL", "REDIS_URL"}
    rows = []
    for row in config.describe():
        value = config.get(row["name"])
        shown = ("set" if value else "not set") if row["name"] in hidden else str(value).replace(str(config.ROOT), "<project folder>")
        rows.append({**row, "value": shown})
    return rows


# Shown to every signed-in user

@app.get("/api/settings", response_model=schemas.Settings)
def settings(user=Depends(auth.current_user)):
    return {
        "mode": "Live CAPE" if config.get("CAPE_URL") else "Replay",
        "model": default_model(),
        "prompt_version": prompt_agent.version(),
        "attack_version": ATTACK_VERSION,
        "login": auth.enabled(),
        "max_upload_mb": config.get("MAX_UPLOAD_MB"),
        "samples": sorted(p.stem for p in cape_client.REPORTS.glob("*.json") if re.fullmatch("[a-f0-9]{64}", p.stem)),
    }


@app.get("/api/models", response_model=schemas.Methods)
def models(user=Depends(auth.current_user)):
    return {"list": list_models(), "default": default_model()}
