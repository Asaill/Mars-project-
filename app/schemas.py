"""Typed request and response bodies of the API (they also appear in /docs)."""

from typing import Any

from pydantic import BaseModel, ConfigDict


class LoginIn(BaseModel):
    username: str
    password: str


class User(BaseModel):
    user: str
    role: str
    login: bool


class FeedbackIn(BaseModel):
    rating: str
    comment: str = ""


class Saved(BaseModel):
    saved: bool = True


class Reviewed(BaseModel):
    reviewed: bool = True
    flags: int


class Accepted(BaseModel):
    analysis_id: str
    state: str
    status_url: str


class JobError(BaseModel):
    status: int
    detail: str


class Status(BaseModel):
    analysis_id: str
    state: str  # queued, running, done or failed
    stage: int  # number of the stage that is running (1-6); 6 with state "done" means finished
    stage_name: str
    stages: list[str]
    seconds: float
    run_id: int | None = None
    error: JobError | None = None


class RunListItem(BaseModel):
    id: int
    at: str
    sha256: str
    threat: str | None
    severity: str | None
    method: str | None = None
    filename: str | None = None


class Run(BaseModel):
    """One stored analysis. Fields marked 'team' are left out for the analyst role."""

    model_config = ConfigDict(extra="allow")
    id: int
    analysis_id: str
    at: str
    sha256: str
    filename: str
    source: str
    cache: str
    prompt_version: str
    report: dict[str, Any]
    summary: dict[str, Any]
    evaluation: dict[str, Any]
    pipeline: list[dict[str, Any]] | None = None  # team
    prompt: str | None = None  # team
    system_prompt: str | None = None  # team
    prompt_info: dict[str, Any] | None = None  # team
    model_output: dict[str, Any] | None = None  # team


class Method(BaseModel):
    id: str
    label: str


class Methods(BaseModel):
    list: list[Method]
    default: str


class Settings(BaseModel):
    mode: str
    model: str
    prompt_version: str
    attack_version: str
    login: bool
    max_upload_mb: int
    samples: list[str]


class Setting(BaseModel):
    name: str
    value: str
    default: str
    meaning: str


class Health(BaseModel):
    status: str
    database: bool
    cache: str
