# Database

MARS stores its results in four tables (`database/schema.sql`). The same schema runs on SQLite (local use, a file) and on PostgreSQL (Docker Compose).

```mermaid
erDiagram
    runs ||--|| metrics : "has one"
    runs ||--o{ feedback : "receives"
    runs ||--o{ flags : "raises"
    runs {
        int id PK
        text at
        text sha
        text data "the complete result as JSON"
        text analysis_id
        text filename
        text source
        text method
        text prompt_version
        text threat_type
        text severity
        int confidence
    }
    metrics {
        int run_id PK, FK
        text requested_model
        text model
        int fell_back
        real total_seconds
        real model_seconds
        int prompt_tokens
        int completion_tokens
        int total_tokens
        real cost
        int retries
        int flag_count
        int repaired
        real reduction_percent
        real agent1_seconds "to agent6_seconds"
    }
    feedback {
        int id PK
        int run_id FK
        text rating "up or down"
        text comment
        text at
        text username
    }
    flags {
        int id PK
        int run_id FK
        text claim "the unsupported statement"
        text at
        text reviewed_at
        text reviewed_by
    }
```

| Table | One row per | Written by |
|---|---|---|
| `runs` | analysis | the server, after Agent 6 |
| `metrics` | analysis | Agent 6: time per stage, tokens, cost, retries, number of flags |
| `feedback` | rating that an analyst gives | `POST /api/feedback/{run_id}` |
| `flags` | unsupported statement found by the evidence check | Agent 6; `reviewed_at` and `reviewed_by` are filled by `POST /api/runs/{run_id}/review` |

`runs.data` keeps the whole result, so a stored report is shown exactly as it was made even after the rules or prompts change. The other columns of `runs` repeat the fields that lists and filters need.

## Moving from the first version

The first version had three tables (`runs` with only `id, at, sha, data`; `feedback`; `reviews`). When such a database is opened, `database/db.py` adds the new columns, fills `metrics` and `flags` from the stored results, copies the review times into `flags` and removes `reviews`. Nothing is lost, and the step runs once. The test `test_database_of_the_earlier_version_is_migrated` covers it.

## Cache

When `REDIS_URL` is set, a finished result is also put in Redis for `CACHE_TTL` seconds. The key contains everything that changes the result: the origin of the report, the hash, the method, the prompt version, the time stamps of the prompt templates and the switches that change the prompt. A result that fell back to the rules is not cached. If Redis cannot be reached, the analysis still runs and is stored in the database.
