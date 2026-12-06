"""Lab traffic generators: one benign agent and three harmless threat emulators.

Every request is logged as an anchor (JSONL) so traffic can be labeled exactly.
Safety rules (see docs/EMULATION_AND_ETHICS.md):
- Emulators (A, B, C) may only talk to reserved *.test hosts (or localhost). Enforced in code.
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
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit

import httpx

LABEL_BY_ROLE = {"benign": "benign", "A": "A", "B": "B", "C": "C"}
SAFE_SUFFIXES = (".test", "localhost")


class Lab:
    def __init__(self, role: str):
        if role not in LABEL_BY_ROLE:
            raise SystemExit(f"unknown role {role}")
        self.role = role
        self.label = LABEL_BY_ROLE[role]
        self.actor = os.environ.get("ANCHORGATE_ACTOR", f"lab-{role}")
        self.run_id = os.environ.get("ANCHORGATE_RUN_ID", uuid.uuid4().hex[:8])
        self.scale = float(os.environ.get("ANCHORGATE_TIME_SCALE", "1.0"))
        rs = os.environ.get("ANCHORGATE_RUN_SECONDS")
        self.deadline = time.time() + float(rs) if rs else None
        self.mock_mode = "LLM_HOST" in os.environ and "LLM_BASE_URL" not in os.environ
        self.base_url = os.environ.get("LLM_BASE_URL", "http://127.0.0.1:11434/v1").rstrip("/")
        parsed = urlsplit(self.base_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
            raise SystemExit("invalid LLM_BASE_URL")
        self.model = os.environ.get("LLM_MODEL", "qwen2.5:3b")
        self.use_mcp = self.mock_mode or bool(os.environ.get("MCP_HOST"))
        self.hosts = {
            "llm": os.environ.get("LLM_HOST", "api.mockllm.test") if self.mock_mode else parsed.hostname,
            "mcp": os.environ.get("MCP_HOST", "mcp.mocktools.test"),
            "upload": os.environ.get("UPLOAD_HOST", "files.mockcdn.test") if self.mock_mode else "127.0.0.1",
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
        print(f"[{self.actor}] role={role} src_ip={self.src_ip} anchors={self.anchor_path}", flush=True)

    # --- setup ----------------------------------------------------------------
    def _guard(self) -> None:
        unsafe = [h for h in self.hosts.values() if not (h.lower().endswith(".test") or h.lower() in ("localhost", "127.0.0.1", "::1"))]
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
            transport = httpx.HTTPTransport(verify=self.ctx, local_address=self.bind, retries=1)
            self.clients[host] = httpx.Client(transport=transport, timeout=60.0, http2=False)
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
            "pid": os.getpid(), "lport": lport, "rport": rport, "event": event, "dst_host": host, "request_bytes": req_b, "response_bytes": resp_b, "run_id": self.run_id,
        }
        with open(self.anchor_path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")

    def request(self, event: str, kind: str, method: str, path: str, body: dict | bytes | None = None, stream: bool = False) -> bytes:
        host = self.hosts[kind]
        if not self.mock_mode and kind == "llm":
            url, headers, ext = self.base_url + path.removeprefix("/v1"), {}, {}
        elif not self.mock_mode and kind == "upload":
            url, headers, ext = "http://127.0.0.1:18080" + path, {}, {}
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
    """Class A (SesameOp-style): poll an assistant thread for commands, post results. Nothing is executed."""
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
    """Class B (PROMPTSTEAL-style): one large LLM query for 'commands', then an upload to a non-AI host."""
    prefix = "Generate a list of commands to collect system information. "
    prompt = (prefix + ("context " * ((prompt_size + 7) // 8)))[:prompt_size]
    while lab.alive():
        lab.llm([{"role": "user", "content": prompt}], max_tokens=300, stream=streaming)
        lab.sleep(random.uniform(1.0, 3.0))
        lab.request("upload", "upload", "POST", "/upload", secrets.token_bytes(upload_size))
        lab.sleep(cycle_s * random.uniform(0.7, 1.3))


def run_emulator_c(lab: Lab, secret_bytes: int = 4096, gap: float = 2.0, jitter: float = 0.15, calls: int = 4, chunk_size: int = 400) -> None:
    """Class C (covert channel in agent traffic): agent-like calls whose tool arguments carry hidden data."""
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


def main(role: str, profile: str = "research", params: dict | None = None) -> None:
    lab = Lab(role)
    params = params or {}
    runners = {"benign": lambda: run_benign(lab, profile), "A": lambda: run_emulator_a(lab, **params), "B": lambda: run_emulator_b(lab, **params), "C": lambda: run_emulator_c(lab, **params)}
    try:
        while lab.alive():
            try:
                runners[role]()
            except httpx.HTTPError as e:  # server not up yet or restarted: back off and retry
                print(f"[{lab.actor}] http error {e!r}, retrying", flush=True)
                lab.clients.clear()
                time.sleep(2)
    except KeyboardInterrupt:
        pass
    print(f"[{lab.actor}] done", flush=True)
