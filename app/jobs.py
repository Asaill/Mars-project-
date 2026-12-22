"""Background analyses: POST /analyze answers at once, and the status address reports the stage.

Jobs live in the memory of the server process. They are a view of work in progress; the finished
result is stored in the database, so nothing is lost when the list is cleared.
"""

import logging
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor

from app import config

log = logging.getLogger("uvicorn.error")

STAGES = ["Sandbox intake", "Preprocessor", "Prompt builder", "LLM analyst", "Report generator", "Evaluation"]
KEEP = 200
_jobs = OrderedDict()
_lock = threading.Lock()
_pool = None


def pool():
    global _pool
    if _pool is None:
        _pool = ThreadPoolExecutor(max_workers=max(1, config.get("WORKERS")), thread_name_prefix="mars-job")
    return _pool


def create(analysis_id, owner=""):
    job = {
        "analysis_id": analysis_id,
        "state": "queued",
        "stage": 0,
        "stage_name": "Waiting to start",
        "stages": STAGES,
        "run_id": None,
        "error": None,
        "owner": owner,
        "started": time.time(),
        "seconds": 0.0,
    }
    with _lock:
        _jobs[analysis_id] = job
        while len(_jobs) > KEEP:
            _jobs.popitem(last=False)
    return job


def update(analysis_id, **fields):
    with _lock:
        job = _jobs.get(analysis_id)
        if job:
            job.update(fields, seconds=round(time.time() - job["started"], 3))


def get(analysis_id):
    with _lock:
        job = _jobs.get(analysis_id)
        return dict(job) if job else None


def run(analysis_id, work):
    """Run work() now, record how it ended and pass the result or the error on. work returns the saved run."""
    update(analysis_id, state="running")
    try:
        result = work()
    except Exception as error:  # the pipeline turns every expected failure into an HTTPException
        status = getattr(error, "status_code", 500)
        detail = getattr(error, "detail", "The analysis failed. See the server log.")
        update(analysis_id, state="failed", error={"status": status, "detail": str(detail)})
        raise
    update(analysis_id, state="done", stage=len(STAGES), stage_name="Finished", run_id=result["id"])
    return result


def submit(analysis_id, work):
    """Run work() in the pool. The outcome is read from the job, so the error is not raised again."""

    def task():
        try:
            run(analysis_id, work)
        except Exception as error:
            if not hasattr(error, "status_code"):
                log.exception("Analysis %s failed", analysis_id)

    pool().submit(task)
