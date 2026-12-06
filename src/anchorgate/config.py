"""Central configuration. Every value can be overridden by an environment variable.

Keep defaults here and document any new setting in docs/ARCHITECTURE.md (Configuration).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


# Labels used everywhere. "benign" = real agent/LLM use. A/B/C = threat classes.
CLASSES = ["benign", "A", "B", "C"]
DECISION_UNDECIDED = "undecided"
DECISION_UNKNOWN = "unknown"
MALICIOUS = {"A", "B", "C"}


@dataclass
class Settings:
    # Server ports treated as TLS service ports when building flows.
    tls_ports: list[int] = field(
        default_factory=lambda: [int(p) for p in _env_list("ANCHORGATE_TLS_PORTS", "443,8443,11434,18080")]
    )
    # SNI patterns that count as "AI channels". Leading "*." matches any subdomain.
    ai_domains: list[str] = field(
        default_factory=lambda: _env_list(
            "ANCHORGATE_AI_DOMAINS",
            "*.mockllm.test,*.mocktools.test,api.openai.com,api.anthropic.com,chatgpt.com,*.openai.com,*.anthropic.com,"
            "generativelanguage.googleapis.com,api-inference.huggingface.co,"
            "router.huggingface.co,openrouter.ai",
        )
    )
    ai_endpoints: list[str] = field(default_factory=lambda: _env_list("ANCHORGATE_AI_ENDPOINTS", "127.0.0.1:11434,::1:11434"))
    session_key: str = field(default_factory=lambda: os.environ.get("ANCHORGATE_SESSION_KEY", "ip"))
    benign_processes: list[str] = field(default_factory=lambda: _env_list("ANCHORGATE_BENIGN_PROCESSES", "codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,ollama.exe"))
    # Session window length in seconds (tumbling windows per client IP).
    window_s: float = float(os.environ.get("ANCHORGATE_WINDOW_S", "60"))
    # Packets in the same direction closer than this (seconds) form one burst.
    burst_gap_s: float = float(os.environ.get("ANCHORGATE_BURST_GAP_S", "0.25"))
    # Conformal miscoverage level (0.1 = sets contain the true class ~90% of the time).
    alpha: float = float(os.environ.get("ANCHORGATE_ALPHA", "0.1"))


def domain_is_ai(sni: str | None, patterns: list[str]) -> bool:
    if not sni:
        return False
    sni = sni.lower().rstrip(".")
    for p in patterns:
        p = p.lower()
        if p.startswith("*."):
            if sni.endswith(p[1:]) or sni == p[2:]:
                return True
        elif sni == p:
            return True
    return False


def endpoint_is_ai(ip: str, port: int, endpoints: list[str]) -> bool:
    return f"{ip}:{port}" in endpoints or f"[{ip}]:{port}" in endpoints
