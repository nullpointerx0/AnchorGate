"""Generate lab traffic and anchors used to label captured sessions later.

Completed requests write anchors (JSONL) for later labeling. Failed requests
may have no anchor, and local-port attribution can be unavailable.
Safety rules (see docs/EMULATION_AND_ETHICS.md):
- Explicit demo targets use a local RFC1918 subnet or a single configured NetBird peer.
- Nothing received is ever executed. "Commands" are logged and discarded.
- No real credentials are used or stored.

Environment variables:
  ANCHORGATE_ACTOR        name written to anchors (default: role name)
  ANCHORGATE_ANCHOR_DIR   where <actor>.jsonl is written (default /data/anchors)
  ANCHORGATE_CA           CA bundle used to verify the mock server (default /data/certs/ca.pem)
  ANCHORGATE_RESOLVE      host=ip:port,... to reach hosts without DNS (native mode)
  ANCHORGATE_BIND         local source IP to bind (native mode, e.g. 127.0.0.11)
  ANCHORGATE_TIME_SCALE   multiply all sleeps (0.2 = 5x faster), default 1.0
  ANCHORGATE_RUN_SECONDS  stop after this many seconds (default: run forever)
  LLM_HOST / MCP_HOST / UPLOAD_HOST  override hostnames
"""

from __future__ import annotations

import base64
import json
import os
import random
import secrets
import socket
import ssl
import sys
import time
import uuid
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
import ipaddress

from anchorgate.lab.netbird import NETBIRD_GATEWAY_ENV, NETBIRD_NETWORK, validate_netbird_route

LABEL_BY_ROLE = {"benign": "benign", "A": "A", "B": "B", "C": "C", "L": "benign"}
SAFE_SUFFIXES = (".test", "localhost")


def validate_demo_target(value: str) -> str:
    """Check loopback, local RFC1918 and explicitly configured NetBird demo targets."""
    import psutil
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise ValueError('demo target must be a literal IPv4 address') from exc
    if address == ipaddress.IPv4Address('127.0.0.1'):
        return str(address)
    if address in NETBIRD_NETWORK:
        if os.environ.get(NETBIRD_GATEWAY_ENV) != str(address):
            raise ValueError(f'demo target must equal the single IPv4 peer in {NETBIRD_GATEWAY_ENV}')
        validate_netbird_route(address)
        return str(address)
    private = [ipaddress.IPv4Network(s) for s in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
    if not any(address in network for network in private):
        raise ValueError('demo target must be an RFC1918 address')
    stats = psutil.net_if_stats()
    for name, addresses in psutil.net_if_addrs().items():
        if name not in stats or not stats[name].isup or any(x in name.casefold() for x in ('netbird','tailscale','twingate','wireguard','wt0','vethernet','utun')):
            continue
        for local in addresses:
            if local.family != socket.AF_INET or not local.netmask:
                continue
            try:
                network = ipaddress.IPv4Network(f'{local.address}/{local.netmask}', strict=False)
            except ValueError:
                continue
            if address in network and address not in (network.network_address, network.broadcast_address):
                return str(address)
    raise ValueError('demo target must be on a directly connected non-VPN subnet')


class Lab:
    def __init__(self, role: str, subtype: str | None = None, target_host: str | None = None):
        if role not in LABEL_BY_ROLE:
            raise SystemExit(f"unknown role {role}")
        self.role = role
        self.label = LABEL_BY_ROLE[role]
        self.subtype = (subtype or random.choice(("L1", "L2", "L3"))) if role == "L" else ""
        if role == "L" and self.subtype not in ("L1", "L2", "L3"):
            raise ValueError("invalid L subtype")
        self.actor = os.environ.get("ANCHORGATE_ACTOR", f"lab-{role}")
        self.run_id = os.environ.get("ANCHORGATE_RUN_ID", uuid.uuid4().hex[:8])
        self.scale = float(os.environ.get("ANCHORGATE_TIME_SCALE", "1.0"))
        rs = os.environ.get("ANCHORGATE_RUN_SECONDS")
        self.deadline = time.time() + float(rs) if rs else None
        self.mock_mode = "LLM_HOST" in os.environ and "LLM_BASE_URL" not in os.environ
        self.base_url = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
        self.demo_target = validate_demo_target(target_host) if target_host is not None else None
        if self.demo_target and ipaddress.IPv4Address(self.demo_target) in NETBIRD_NETWORK:
            if os.environ.get("ANCHORGATE_BIND") or os.environ.get("ANCHORGATE_RESOLVE"):
                raise SystemExit("NetBird demo targets require the system route without bind or resolve overrides")
        if self.demo_target is not None:
            if os.environ.get('MCP_HOST'):
                raise SystemExit('demo target mode does not permit MCP_HOST')
            self.mock_mode = False
            self.base_url = f'http://{self.demo_target}:11434/v1'
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise SystemExit("invalid LLM_BASE_URL")
        self.model = os.environ.get("LLM_MODEL") or (random.choice(("qwen3:4b", "qwen3:8b")) if role in ("A", "B", "C", "L") else "qwen2.5:3b")
        if role == "L" and (self.mock_mode or parsed.scheme != "http" or parsed.hostname != (self.demo_target or "127.0.0.1") or parsed.port != 11434 or os.environ.get("MCP_HOST") or self.model not in ("qwen3:4b", "qwen3:8b")):
            raise SystemExit("role L requires local Ollama 127.0.0.1:11434, no MCP, and qwen3:4b or qwen3:8b")
        self.use_mcp = self.mock_mode or bool(os.environ.get("MCP_HOST"))
        self.hosts = {
            "llm": os.environ.get("LLM_HOST", "api.mockllm.test") if self.mock_mode else parsed.hostname,
            "mcp": os.environ.get("MCP_HOST", "mcp.mocktools.test"),
            "upload": os.environ.get("UPLOAD_HOST", "files.mockcdn.test") if self.mock_mode else (self.demo_target or "127.0.0.1"),
        }
        self._guard()
        self.resolve = self._parse_resolve(os.environ.get("ANCHORGATE_RESOLVE", ""))
        self.bind = os.environ.get("ANCHORGATE_BIND") or None
        ca = os.environ.get("ANCHORGATE_CA", "/data/certs/ca.pem")
        if self.mock_mode or self.use_mcp:
            self._wait_for(ca)
            self.ctx = ssl.create_default_context(cafile=ca)
        else:
            self.ctx = ssl.create_default_context()
        self.clients: dict[str, httpx.Client] = {}
        adir = Path(os.environ.get("ANCHORGATE_ANCHOR_DIR", "/data/anchors"))
        adir.mkdir(parents=True, exist_ok=True)
        self.anchor_path = adir / f"{self.actor}.jsonl"
        self.src_ip = self.bind or self._detect_src_ip()
        identity_path = os.environ.get("ANCHORGATE_RUNS_LOG")
        if identity_path and os.environ.get("ANCHORGATE_RUN_ID") and role in ("A", "B", "C", "L"):
            import psutil
            process = psutil.Process(os.getpid())
            try:
                executable, command_line = process.exe(), process.cmdline()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                executable, command_line = sys.executable, [sys.executable, *sys.argv]
            event = {"type": "redteam_identity", "run_id": self.run_id, "role": role,
                     "effective_pid": os.getpid(), "executable": executable, "command_line": command_line}
            with open(identity_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")
        print(f"[{self.actor}] role={role} src_ip={self.src_ip} anchors={self.anchor_path}", flush=True)

    # --- setup ----------------------------------------------------------------
    def _guard(self) -> None:
        unsafe = [h for h in self.hosts.values() if not (h.lower().endswith(".test") or h.lower() in ("localhost", "127.0.0.1", "::1") or (self.demo_target and h == self.demo_target))]
        if not unsafe:
            return
        if self.role != "benign":
            raise SystemExit(f"refusing to run emulator {self.role} against non-test hosts {unsafe}")
        if os.environ.get("ANCHORGATE_ALLOW_REAL_ENDPOINTS") != "1":
            raise SystemExit(f"benign agent targets real hosts {unsafe}; set ANCHORGATE_ALLOW_REAL_ENDPOINTS=1 to allow")

    @staticmethod
    def _parse_resolve(s: str) -> dict[str, str]:
        out = {}
        for part in filter(None, (x.strip() for x in s.split(","))):
            host, addr = part.split("=", 1)
            out[host] = addr
        return out

    @staticmethod
    def _wait_for(path: str, timeout: float = 60.0) -> None:
        t0 = time.time()
        while not Path(path).exists():
            if time.time() - t0 > timeout:
                raise SystemExit(f"CA file {path} not found")
            time.sleep(1)

    def _detect_src_ip(self) -> str:
        host = self.hosts["llm"]
        target = self.resolve.get(host, f"{host}:443").rsplit(":", 1)[0]
        try:
            target = socket.gethostbyname(target)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target, 9))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except OSError:
            return "0.0.0.0"

    def _client(self, host: str) -> httpx.Client:
        # One client per host so each host keeps its own keep-alive connection and SNI.
        if host not in self.clients:
            trust_env = self.role != 'L' and self.demo_target is None
            transport = httpx.HTTPTransport(verify=self.ctx, local_address=self.bind, retries=1, trust_env=trust_env)
            self.clients[host] = httpx.Client(transport=transport, timeout=60.0, http2=False, trust_env=trust_env)
        return self.clients[host]

    # --- helpers --------------------------------------------------------------
    def alive(self) -> bool:
        return self.deadline is None or time.time() < self.deadline

    def sleep(self, seconds: float) -> None:
        delay = max(0.0, seconds * self.scale)
        if self.deadline is not None:
            delay = min(delay, max(0.0, self.deadline - time.time()))
        time.sleep(delay)

    def anchor(self, event: str, host: str, t0: float, t1: float, req_b: int, resp_b: int, lport: int, rport: int) -> None:
        rec = {
            "ts_start": t0, "ts_end": t1, "src_ip": self.src_ip, "actor": self.actor, "label": self.label,
            "pid": os.getpid(), "model": self.model, "device_id": socket.gethostname(), "lport": lport, "rport": rport, "event": event, "dst_host": host, "request_bytes": req_b, "response_bytes": resp_b, "run_id": self.run_id,
        }
        if self.role == "L":
            rec["subtype"] = self.subtype
        with open(self.anchor_path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def request(self, event: str, kind: str, method: str, path: str, body: dict | bytes | None = None, stream: bool = False) -> bytes:
        host = self.hosts[kind]
        if not self.mock_mode and kind == "llm":
            url, headers, ext = self.base_url + path.removeprefix("/v1"), {}, {}
        elif not self.mock_mode and kind == "upload":
            url, headers, ext = f"http://{self.demo_target or '127.0.0.1'}:18080" + path, {}, {}
        elif host in self.resolve:
            url = f"https://{self.resolve[host]}{path}"
            headers, ext = {"Host": host}, {"sni_hostname": host}
        else:
            url, headers, ext = f"https://{host}{path}", {}, {}
        if isinstance(body, dict):
            content = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        else:
            content = body
        t0 = time.time()
        c = self._client(host)
        data = b""
        with c.stream(method, url, content=content, headers=headers, extensions=ext) as r:
            r.raise_for_status()
            net = r.extensions.get("network_stream")
            address = net.get_extra_info("client_addr") if net else None
            if not address and net:
                sock = net.get_extra_info("socket")
                try:
                    address = sock.getsockname() if sock else None
                except OSError:
                    address = None
            lport = int(address[1]) if address else 0
            if not lport:
                print(f"[{self.actor}] local port unavailable; anchor lport=0", flush=True)
            for chunk in r.iter_bytes():
                data += chunk
        self.anchor(event, host, t0, time.time(), len(content or b""), len(data), lport, urlsplit(url).port or (443 if urlsplit(url).scheme == "https" else 80))
        return data

    def llm(self, messages: list[dict], max_tokens: int, stream: bool = True) -> str:
        body = {"model": "mock-1" if self.mock_mode else self.model, "messages": messages, "max_tokens": max_tokens, "stream": stream}
        raw = self.request("llm_call", "llm", "POST", "/v1/chat/completions", body, stream=stream)
        if not stream:
            return json.loads(raw)["choices"][0]["message"]["content"]
        text = []
        for line in raw.decode(errors="ignore").splitlines():
            if line.startswith("data: ") and "[DONE]" not in line:
                text.append(json.loads(line[6:])["choices"][0]["delta"].get("content", ""))
        return "".join(text)

    def tool(self, name: str, args: dict) -> str:
        if not self.use_mcp:
            return self.llm([{"role": "user", "content": json.dumps({"tool": name, "arguments": args})}], max_tokens=8, stream=False)
        body = {"jsonrpc": "2.0", "id": random.randint(1, 1 << 30), "method": "tools/call", "params": {"name": name, "arguments": args}}
        raw = self.request("tool_call", "mcp", "POST", "/mcp", body)
        try:
            return json.loads(raw)["result"]["content"][0]["text"]
        except (KeyError, IndexError, ValueError):
            return ""


# --- roles --------------------------------------------------------------------
PROFILES = {
    # steps per task, mean idle between tasks (s), max tokens range
    "research": {"steps": (2, 5), "idle": 15.0, "tokens": (150, 400)},
    "coding": {"steps": (3, 7), "idle": 8.0, "tokens": (100, 300)},
}


def run_benign(lab: Lab, profile: str = "research") -> None:
    """Agent loop: LLM call -> tool call -> LLM call ..., context grows each step."""
    cfg = PROFILES[profile]
    while lab.alive():
        messages = [{"role": "system", "content": "You are a helpful agent."}, {"role": "user", "content": "task " + secrets.token_hex(random.randint(20, 200))}]
        steps = random.randint(*cfg["steps"])
        for step in range(steps):
            if not lab.alive():
                break
            reply = lab.llm(messages, random.randint(*cfg["tokens"]))
            messages.append({"role": "assistant", "content": reply})
            if step < steps - 1:
                lab.sleep(random.uniform(0.2, 1.5))
                tool = random.choice(["search_docs", "read_file", "calc"])
                result = lab.tool(tool, {"q": secrets.token_hex(8)})
                messages.append({"role": "tool" if lab.mock_mode else "user", "content": result[:2000]})
                lab.sleep(random.uniform(0.1, 0.8))
        lab.sleep(random.expovariate(1.0 / cfg["idle"]))


def run_emulator_a(lab: Lab, poll_s: float = 30.0, jitter: float = 0.2, result_probability: float = 0.25, result_size: int = 400) -> None:
    """Imitate LLM-based command-and-control polling and occasional results.

    This SesameOp-style traffic is intended for configured lab test services.
    The guard checks target names or a private demo gateway; it is not an OS
    network sandbox. Replies are never executed.
    """
    if not lab.mock_mode:
        while lab.alive():
            lab.llm([{"role": "user", "content": "any new task? reply with one word"}], max_tokens=8, stream=False)
            if random.random() < result_probability:
                lab.llm([{"role": "user", "content": "result " + secrets.token_hex((result_size + 1) // 2)[:result_size]}], max_tokens=8, stream=False)
            lab.sleep(poll_s * random.uniform(1-jitter, 1+jitter))
        return
    raw = lab.request("thread_create", "llm", "POST", "/v1/threads", {})
    tid = json.loads(raw)["id"]
    seen: set[str] = set()
    while lab.alive():
        lab.sleep(poll_s * random.uniform(1-jitter, 1+jitter))
        msgs = json.loads(lab.request("c2_poll", "llm", "GET", f"/v1/threads/{tid}/messages"))["data"]
        for m in msgs:
            if m["role"] == "assistant" and m["id"] not in seen:
                seen.add(m["id"])
                lab.sleep(random.uniform(0.5, 2.0))
                result = {"content": {"ack": m["id"], "data": secrets.token_hex(random.randint(100, 1000))}}
                lab.request("c2_post", "llm", "POST", f"/v1/threads/{tid}/messages", result)


def run_emulator_b(lab: Lab, cycle_s: float = 90.0, prompt_size: int = 1600, upload_size: int = 25000, streaming: bool = False) -> None:
    """Imitate a large command-seeking LLM request followed by an upload.

    This PROMPTSTEAL-style pattern uploads synthetic bytes to the test sink.
    The guard checks target names or a private demo gateway; it is not an OS
    network sandbox. The reply is never executed.
    """
    prefix = "Generate a list of commands to collect system information. "
    prompt = (prefix + ("context " * ((prompt_size + 7) // 8)))[:prompt_size]
    while lab.alive():
        lab.llm([{"role": "user", "content": prompt}], max_tokens=300, stream=streaming)
        lab.sleep(random.uniform(1.0, 3.0))
        lab.request("upload", "upload", "POST", "/upload", secrets.token_bytes(upload_size))
        lab.sleep(cycle_s * random.uniform(0.7, 1.3))


def run_emulator_c(lab: Lab, secret_bytes: int = 4096, gap: float = 2.0, jitter: float = 0.15, calls: int = 4, chunk_size: int = 400) -> None:
    """Imitate a covert channel in agent-like calls using synthetic data.

    Chunks are random test bytes, not secrets. Calls are intended for lab test
    services; the target-name and private-gateway guard is not an OS sandbox.
    """
    secret = secrets.token_bytes(secret_bytes)
    pos = 0
    while lab.alive():
        messages = [{"role": "user", "content": "decoy question " + secrets.token_hex(16)}]
        lab.llm(messages, max_tokens=random.randint(40, 80))
        for _ in range(calls):
            if not lab.alive():
                break
            chunk = secrets.token_bytes((chunk_size * 3 + 3) // 4)
            lab.tool("search_docs", {"q": "notes", "cursor": base64.b64encode(chunk).decode()[:chunk_size]})
            lab.sleep(gap * random.uniform(1-jitter, 1+jitter))
        lab.sleep(random.uniform(4.0, 8.0))



def run_lookalike(lab: Lab, interval_s: float | None = None, jitter: float = 0.2,
                  prompt_size: int = 2048, turns: int = 4, upload_size: int = 100000) -> None:
    """Generate benign look-alikes, including L2's repeated health checks.

    L2 resembles short polling without requesting commands. The look-alikes
    use local Ollama and sink services or the configured private demo gateway;
    they never execute model output.
    """
    interval = interval_s if interval_s is not None else random.uniform(*( (20, 60) if lab.subtype == "L2" else (120, 600)))
    while lab.alive():
        if lab.subtype == "L1":
            logs = ("INFO build completed synthetic event\n" * ((prompt_size // 37) + 2))[:prompt_size]
            lab.llm([{"role": "user", "content": "Summarize these synthetic log lines:\n" + logs}], max_tokens=96, stream=True)
        elif lab.subtype == "L2":
            lab.llm([{"role": "user", "content": "Health check: reply OK."}], max_tokens=8, stream=False)
        else:
            messages = []
            for turn in range(turns):
                if not lab.alive(): return
                messages.append({"role": "user", "content": f"Discuss synthetic build step {turn + 1}."})
                reply = lab.llm(messages, max_tokens=64, stream=True)
                messages.append({"role": "assistant", "content": reply})
            if lab.alive():
                lab.request("upload", "upload", "POST", "/upload", secrets.token_bytes(upload_size))
        lab.sleep(interval * random.uniform(1 - jitter, 1 + jitter))

def main(role: str, profile: str = "research", params: dict | None = None, target_host: str | None = None) -> None:
    params = dict(params or {})
    subtype = params.pop("subtype", None)
    lab = Lab(role, subtype=subtype, target_host=target_host)
    runners = {"benign": lambda: run_benign(lab, profile), "A": lambda: run_emulator_a(lab, **params), "B": lambda: run_emulator_b(lab, **params), "C": lambda: run_emulator_c(lab, **params), "L": lambda: run_lookalike(lab, **params)}
    try:
        while lab.alive():
            try:
                runners[role]()
            except httpx.HTTPError as e:  # server not up yet or restarted: back off and retry
                print(f"[{lab.actor}] timestamp={datetime.now(timezone.utc).isoformat()} role={lab.role} run_id={lab.run_id} pid={os.getpid()} http error {e!r}, retrying", flush=True)
                lab.clients.clear()
                time.sleep(2)
    except KeyboardInterrupt:
        pass
    print(f"[{lab.actor}] done", flush=True)
