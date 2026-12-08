"""Typed records passed between modules and over the REST API.

Tabular data (packets, flows, sessions) moves as pandas DataFrames whose columns
are listed in docs/DATA_SPEC.md. The pydantic models below cover records that
cross a process boundary: anchor logs, predictions, alerts and API responses.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

Label = Literal["benign", "A", "B", "C"]
Decision = Literal["benign", "A", "B", "C", "undecided", "unknown"]


class Anchor(BaseModel):
    """One line of a lab anchor log (JSONL). Written by lab clients, never needed at deploy time."""

    ts_start: float = Field(description="Unix time the request started")
    ts_end: float = Field(description="Unix time the response finished")
    src_ip: str = Field(description="Client IP as seen by the gateway")
    actor: str = Field(description="Name of the lab program, e.g. agent-benign")
    label: Label
    event: str = Field(description="llm_call | tool_call | c2_poll | c2_post | upload | thread_create")
    dst_host: str
    request_bytes: int = 0
    response_bytes: int = 0
    run_id: str = ""
    pid: int = 0
    model: str = ""
    lport: int = 0
    rport: int = 0
    subtype: Literal["", "L1", "L2", "L3"] = ""


class SessionPrediction(BaseModel):
    process_name: str = ""
    pid: int = 0
    session_id: str
    client_ip: str
    window_start: float
    window_end: float
    decision: Decision
    top_label: Label
    probabilities: dict[str, float]
    prediction_set: list[str]
    outlier_score: float
    model_version: str
    pcap_file: str = ""


class Alert(BaseModel):
    expected: bool = False
    id: int
    created_at: float
    session_id: str
    client_ip: str
    window_start: float
    window_end: float
    decision: Decision
    severity: Literal["high", "low"]
    reason: str
    model_version: str


class Health(BaseModel):
    status: Literal["ok"]
    version: str


class Status(BaseModel):
    model_loaded: bool
    model_version: str | None
    pcap_dir: str
    pcaps_processed: int
    last_processed_at: float | None
    sessions_total: int
    alerts_total: int


class DetectRequest(BaseModel):
    pcap_path: str


class DetectResponse(BaseModel):
    pcap_path: str
    sessions: int
    alerts: int
    decisions: dict[str, int]


class PcapTiming(BaseModel):
    path: str
    duration_s: float


class Metrics(BaseModel):
    decisions: dict[str, int]
    alerts_expected: int
    alerts_unexpected: int
    redteam_detected: int
    redteam_total: int
    abstain_rate: float
    mean_processing_s: float
    pcap_timings: list[PcapTiming] = []
