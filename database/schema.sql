-- MARS database schema: four tables.
-- {pk} becomes "integer primary key" in SQLite and "serial primary key" in PostgreSQL.
-- The file is run at start-up; every statement is safe to run again.

-- One row per analysis. "data" holds the complete result as JSON; the other columns
-- repeat the fields that lists and filters need.
create table if not exists runs(
    id {pk},
    at text not null,
    sha text not null,
    data text not null,
    analysis_id text,
    filename text,
    source text,
    method text,
    prompt_version text,
    threat_type text,
    severity text,
    confidence integer
);
create index if not exists runs_sha on runs(sha);

-- Agent 6: one row of measurements per analysis.
create table if not exists metrics(
    run_id integer primary key references runs(id),
    requested_model text,
    model text,
    fell_back integer,
    total_seconds real,
    model_seconds real,
    prompt_tokens integer,
    completion_tokens integer,
    total_tokens integer,
    cost real,
    retries integer,
    flag_count integer,
    repaired integer,
    reduction_percent real,
    agent1_seconds real,
    agent2_seconds real,
    agent3_seconds real,
    agent4_seconds real,
    agent5_seconds real,
    agent6_seconds real
);

-- Analyst ratings of a report.
create table if not exists feedback(
    id {pk},
    run_id integer references runs(id),
    rating text,
    comment text,
    at text,
    username text
);

-- One row per unsupported statement found by the evidence check, and whether the team reviewed it.
create table if not exists flags(
    id {pk},
    run_id integer references runs(id),
    claim text,
    at text,
    reviewed_at text,
    reviewed_by text
);
create index if not exists flags_run on flags(run_id);
