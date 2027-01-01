"""Central configuration. Every value can be overridden by an environment variable.

Keep defaults here and document any new setting in docs/ARCHITECTURE.md (Configuration).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from ipaddress import IPv4Address


def _env_list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


# Labels used everywhere. "benign" = real agent/LLM use. A/B/C = threat classes.
CLASSES = ["benign", "A", "B", "C"]
DECISION_UNDECIDED = "undecided"
DECISION_UNKNOWN = "unknown"
MALICIOUS = {"A", "B", "C"}
# How captured traffic is matched to the program that sent it. "both" is a recording mode: the loggers keep
# what each of the other two would have recorded, and anything that reads it live uses "legacy".
ATTRIBUTIONS = ("legacy", "lifetime", "both")
DEVICE_PORTS = frozenset({11434, 18080})
DEMO_CLAUDE_CLIENT = "172.30.0.17"
DEMO_CLAUDE_HOSTS = {"172.30.0.21": "api.anthropic.com", "172.30.0.22": "platform.claude.com"}


def extra_device_gateways() -> frozenset[str]:
    """The additional IPv4 gateway addresses that accept device reports on HTTPS."""
    return frozenset(str(IPv4Address(ip)) for ip in _env_list("ANCHORGATE_EXTRA_DEVICE_GATEWAYS", ""))


def device_target(remote: str, port: int, gateway: str, extra_gateways: frozenset[str]) -> bool:
    return remote in extra_gateways if port == 443 else remote == gateway and port in DEVICE_PORTS


def join_mode(attribution: str) -> str:
    """The attribution a reader of the records uses: "legacy" or "lifetime"."""
    if attribution not in ATTRIBUTIONS:
        raise ValueError(f"ANCHORGATE_ATTRIBUTION must be one of {', '.join(ATTRIBUTIONS)}, not {attribution!r}")
    return "legacy" if attribution == "both" else attribution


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
    extra_device_gateways: frozenset[str] = field(default_factory=extra_device_gateways)
    session_key: str = field(default_factory=lambda: os.environ.get("ANCHORGATE_SESSION_KEY", "ip"))
    # "legacy" is the attribution the demo model was trained and demonstrated with.
    attribution: str = field(default_factory=lambda: os.environ.get("ANCHORGATE_ATTRIBUTION", "").strip().lower() or "legacy")
    benign_processes: list[str] = field(default_factory=lambda: _env_list("ANCHORGATE_BENIGN_PROCESSES", "codex,codex.exe,opencode,opencode.exe,claude,claude.exe,node.exe,ollama.exe"))
    # Session window length in seconds (tumbling windows per client IP).
    window_s: float = float(os.environ.get("ANCHORGATE_WINDOW_S", "60"))
    # Packets in the same direction closer than this (seconds) form one burst.
    burst_gap_s: float = float(os.environ.get("ANCHORGATE_BURST_GAP_S", "0.25"))
    # Conformal miscoverage level (0.1 = sets contain the true class ~90% of the time).
    alpha: float = float(os.environ.get("ANCHORGATE_ALPHA", "0.1"))

    def __post_init__(self) -> None:
        join_mode(self.attribution)
        demo_names = [name for ip, name in DEMO_CLAUDE_HOSTS.items() if ip in self.extra_device_gateways]
        if demo_names:
            self.ai_domains = list(dict.fromkeys([*self.ai_domains, *demo_names]))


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
