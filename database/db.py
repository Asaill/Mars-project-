"""Database access: SQLite for the local demo, PostgreSQL when DATABASE_URL is set.

The schema is in schema.sql. A database made by an earlier version (tables runs, feedback and
reviews) is brought up to date the first time it is opened: see migrate().
"""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from app import config

SCHEMA = (Path(__file__).parent / "schema.sql").read_text(encoding="utf-8")
RUN_COLUMNS = {
    "analysis_id": "text", "filename": "text", "source": "text", "method": "text",
    "prompt_version": "text", "threat_type": "text", "severity": "text", "confidence": "integer",
}  # fmt: skip
_ready = set()


class StorageError(Exception):
    pass


def execute(conn, sql, params=()):
    if config.get("DATABASE_URL"):
        sql = sql.replace("?", "%s")
    return conn.execute(sql, params)


def statements(pk):
    """schema.sql without comments, as single statements."""
    text = "\n".join(line.split("--")[0] for line in SCHEMA.format(pk=pk).splitlines())
    return [part.strip() for part in text.split(";") if part.strip()]


def columns(conn, table):
    if config.get("DATABASE_URL"):
        rows = execute(conn, "select column_name from information_schema.columns where table_name=?", (table,))
        return {r[0] for r in rows.fetchall()}
    return {r[1] for r in conn.execute(f"pragma table_info({table})").fetchall()}


def run_columns(result):
    """The fields of a result that are stored in their own columns of runs."""
    report, evaluation = result.get("report", {}), result.get("evaluation", {})
    return {
        "analysis_id": result.get("analysis_id"),
        "filename": result.get("filename"),
        "source": result.get("source"),
        "method": evaluation.get("model"),
        "prompt_version": result.get("prompt_version"),
        "threat_type": report.get("threat_type"),
        "severity": report.get("severity"),
        "confidence": report.get("confidence"),
    }


def metric_row(run_id, result):
    e = result.get("evaluation", {})
    stages = [p.get("seconds") for p in result.get("pipeline", [])] + [None] * 6
    return (
        run_id, e.get("requested_model"), e.get("model"), int(bool(e.get("fell_back"))),
        e.get("total_seconds"), e.get("latency"), e.get("prompt_tokens", 0), e.get("completion_tokens", 0),
        e.get("total_tokens", e.get("tokens", 0)), None if e.get("cost_unknown") else e.get("cost", 0),
        e.get("retries", 0), len(e.get("unsupported_claims", [])), int(bool((e.get("repair") or {}).get("attempted"))),
        result.get("summary", {}).get("stats", {}).get("reduction_percent"), *stages[:6],
    )  # fmt: skip


def save_measurements(conn, run_id, result):
    """The metrics row and the flag rows of one run."""
    execute(conn, "insert into metrics values(" + ",".join("?" * 20) + ")", metric_row(run_id, result))
    for claim in result.get("evaluation", {}).get("unsupported_claims", []):
        execute(conn, "insert into flags(run_id,claim,at) values(?,?,?)", (run_id, str(claim)[:500], result.get("at")))


def migrate(conn):
    """Bring a database of an earlier version up to the four-table schema, keeping its data."""
    have = columns(conn, "runs")
    for name, kind in RUN_COLUMNS.items():
        if name not in have:
            conn.execute(f"alter table runs add column {name} {kind}")
    if "username" not in columns(conn, "feedback"):
        conn.execute("alter table feedback add column username text")
    old = execute(conn, "select id,data from runs where id not in (select run_id from metrics)").fetchall()
    reviewed = {}
    if columns(conn, "reviews"):
        reviewed = dict(execute(conn, "select run_id,at from reviews").fetchall())
    for run_id, data in old:
        result = json.loads(data)
        fields = run_columns(result)
        sets = ",".join(f"{k}=?" for k in fields)
        execute(conn, f"update runs set {sets} where id=?", (*fields.values(), run_id))
        save_measurements(conn, run_id, result)
        if run_id in reviewed:
            execute(conn, "update flags set reviewed_at=?, reviewed_by=? where run_id=?", (reviewed[run_id], "team", run_id))
    if columns(conn, "reviews"):
        conn.execute("drop table reviews")


@contextmanager
def db():
    url = config.get("DATABASE_URL")
    target = url or str(config.get("MARS_DB"))
    try:
        if url:
            import psycopg

            conn = psycopg.connect(url, connect_timeout=5)
            pk = "serial primary key"
        else:
            conn = sqlite3.connect(target)
            pk = "integer primary key"
            conn.execute("pragma foreign_keys=on")
        try:
            with conn:
                empty = not url and not (Path(target).exists() and Path(target).stat().st_size)
                if target not in _ready or empty:
                    for sql in statements(pk):
                        conn.execute(sql)
                    migrate(conn)
                    _ready.add(target)
                yield conn
        finally:
            conn.close()
    except Exception as error:
        raise StorageError from error
