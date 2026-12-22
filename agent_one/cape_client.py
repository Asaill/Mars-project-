"""Agent 1: stored reports (replay) and the CAPE server.

The CAPE calls follow the REST API of CAPE v2 (/apiv2/tasks/...). They are tested against a
simulated server (tests/fake_cape.py); they have not been run against a live sandbox.
"""

import json
import logging
import re
import time
from pathlib import Path

import requests

from app import config

log = logging.getLogger("uvicorn.error")
REPORTS = Path(__file__).resolve().parent.parent / "data" / "reports"
FINISHED = "reported"


def headers():
    token = config.get("CAPE_TOKEN")
    return {"Authorization": f"Token {token}"} if token else {}


def get_json(path, timeout=30):
    r = requests.get(config.get("CAPE_URL").rstrip("/") + path, headers=headers(), timeout=timeout)
    r.raise_for_status()
    return r.json()


def download_report(task):
    report = get_json(f"/apiv2/tasks/get/report/{task}/", timeout=120)
    if not isinstance(report, dict) or report.get("error") is True:
        raise RuntimeError("CAPE returned no report for the task.")
    log.info("CAPE task %s: report downloaded (%s top-level sections)", task, len(report))
    return report


def fetch_report(sha):
    """A stored report, or the newest finished CAPE task for this hash."""
    if not re.fullmatch(r"[a-f0-9]{64}", sha):
        raise ValueError("Enter a valid SHA-256 (64 hexadecimal characters).")
    path = REPORTS / f"{sha}.json"
    if path.exists():
        return json.loads(path.read_bytes()), "replay", None
    if config.get("CAPE_URL"):
        tasks = get_json(f"/apiv2/tasks/search/sha256/{sha}/").get("data") or []
        finished = [t for t in tasks if isinstance(t, dict) and t.get("status") == FINISHED]
        log.info("CAPE search %s: %s task(s), %s finished", sha[:12], len(tasks), len(finished))
        if finished:
            newest = max(finished, key=lambda t: (str(t.get("completed_on") or ""), t.get("id", 0)))
            return download_report(newest["id"]), "cape", newest["id"]
    raise LookupError("No CAPE report exists for this hash. Upload the CAPE JSON or add it to data/reports.")


def create_task(name, data):
    r = requests.post(
        config.get("CAPE_URL").rstrip("/") + "/apiv2/tasks/create/file/",
        files={"file": (name, data)},
        headers=headers(),
        timeout=60,
    )
    r.raise_for_status()
    ids = (r.json().get("data") or {}).get("task_ids") or []
    if not ids:
        raise RuntimeError("CAPE did not accept the file.")
    log.info("CAPE submitted task %s", ids[0])
    return ids[0]


def wait_for(task, end):
    interval = max(1, config.get("CAPE_POLL_SECONDS"))
    while time.time() < end:
        status = get_json(f"/apiv2/tasks/status/{task}/").get("data")
        log.info("CAPE task %s: %s", task, status)
        if status == FINISHED:
            return True
        if str(status).startswith("failed"):
            return False
        time.sleep(min(interval, max(0, end - time.time())))
    raise TimeoutError("CAPE analysis timed out.")


def submit_to_cape(name, data, timeout=None):
    """Send a file to CAPE, wait until it is reported and return the report and the task number.

    A task that CAPE marks as failed is submitted again, CAPE_RESUBMIT times at most.
    """
    end = time.time() + (config.get("CAPE_TIMEOUT") if timeout is None else timeout)
    for attempt in range(1 + max(0, config.get("CAPE_RESUBMIT"))):
        task = create_task(name, data)
        if wait_for(task, end):
            return download_report(task), task
        log.warning("CAPE task %s failed (attempt %s)", task, attempt + 1)
    raise RuntimeError("CAPE analysis failed.")
