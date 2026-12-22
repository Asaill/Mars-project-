"""Analyst ratings and comments."""

from database.db import db, execute


def save_feedback(run_id, rating, comment, at, username=""):
    with db() as c:
        execute(
            c,
            "insert into feedback(run_id,rating,comment,at,username) values(?,?,?,?,?)",
            (run_id, rating, comment, at, username),
        )
