"""Typed records passed between modules and over the REST API.

Tabular data (packets, flows, sessions) moves as pandas DataFrames whose columns
are listed in docs/DATA_SPEC.md. The pydantic models below cover records that
cross a process boundary: anchor logs, predictions, alerts and API responses.
"""

from __future__ import annotations

from typing import Literal
from ipaddress import ip_address
import math

from pydantic import BaseModel, Field, field_validator, model_validator

Label = Literal["benign", "A", "B", "C"]
Decision = Literal["benign", "A", "B", "C", "undecided", "unknown"]


class DeviceConnection(BaseModel):
    ts: float
    seen_until: float | None = None
    # Which sampler made the record in a "both" recording; absent from a single logger.
    observer: Literal['legacy', 'lifetime'] | None = None
    pid: int = Field(gt=0)
    process_name: str = Field(min_length=1, max_length=256)
    laddr: str
    lport: int = Field(ge=1, le=65535)
    raddr: str
    rport: Literal[11434, 18080, 443]

    @field_validator('laddr', 'raddr')
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ip_address(value))

    @field_validator('ts')
    @classmethod
    def finite_time(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError('timestamp must be finite')
        return value

    @model_validator(mode='after')
    def valid_lifetime(self):
        if self.seen_until is not None and (not math.isfinite(self.seen_until) or self.seen_until < self.ts):
            raise ValueError('seen_until must be finite and at or after ts')
        return self


class DeviceRun(BaseModel):
    run_id: str = Field(min_length=1, max_length=128)
    pid: int = Field(gt=0)
    role: Literal['A', 'B', 'C', 'L']
    start: float
    end: float

    @field_validator('start', 'end')
    @classmethod
    def finite_time(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError('timestamp must be finite')
        return value


class DeviceBatch(BaseModel):
    os: str = Field(min_length=1, max_length=64)
    device_ip: str
    clock_offset: float
    records: list[DeviceConnection] = Field(max_length=10000)
    runs: list[DeviceRun] = Field(default_factory=list, max_length=10000)

    @field_validator('device_ip')
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ip_address(value))

    @field_validator('clock_offset')
    @classmethod
    def finite_offset(cls, value: float) -> float:
        if not math.isfinite(value):
            raise ValueError('offset must be finite')
        return value


class DeviceInfo(BaseModel):
    device_id: str
    os: str
    ip: str
    last_seen: float
    clock_offset: float
    gateway: bool = False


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
    device_id: str = ""
    lport: int = 0
    rport: int = 0
    subtype: Literal["", "L1", "L2", "L3"] = ""


class SessionPrediction(BaseModel):
    device_id: str = ""
    expected: bool = False
    provider: str = 'Unknown'
    packet_timeline: list[dict] = Field(default_factory=list)
    explanation: list[dict] = Field(default_factory=list)
    iforest_threshold: float | None = None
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
    replay: bool = False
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
