"""Mock AI services for offline lab tests. One TLS server answers for several hostnames:

- api.mockllm.test   OpenAI-style chat completions (streaming SSE) and assistant "threads"
- mcp.mocktools.test MCP-style JSON-RPC tool server (tools/list, tools/call)
- files.mockcdn.test a generic upload endpoint (non-AI destination)

No real model runs here. Response sizes and delays are randomised to produce
realistic-looking encrypted traffic. Thread "commands" are inert strings that
lab clients only log; nothing is ever executed.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import secrets
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, StreamingResponse

TOKEN_DELAY = float(os.environ.get("MOCK_TOKEN_DELAY", "0.03"))
CMD_PROB = float(os.environ.get("MOCK_CMD_PROB", "0.25"))
WORDS = "the agent reads the file then calls a tool to search docs and returns a summary of results".split()

app = FastAPI(title="AnchorGate mock AI services")
THREADS: dict[str, list[dict]] = {}


def _text(n_words: int) -> str:
    return " ".join(random.choice(WORDS) for _ in range(n_words))


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/v1/chat/completions")
async def chat(req: Request):
    body = await req.json()
    max_tokens = int(body.get("max_tokens", 200))
    n_tokens = random.randint(max(5, max_tokens // 5), max(6, max_tokens))
    cid = "chatcmpl-" + uuid.uuid4().hex[:12]
    if not body.get("stream"):
        await asyncio.sleep(TOKEN_DELAY * n_tokens)
        return {
            "id": cid,
            "object": "chat.completion",
            "created": int(time.time()),
            "model": body.get("model", "mock-1"),
            "choices": [{"index": 0, "message": {"role": "assistant", "content": _text(n_tokens)}, "finish_reason": "stop"}],
            "usage": {"completion_tokens": n_tokens},
        }

    async def gen():
        for i in range(n_tokens):
            await asyncio.sleep(TOKEN_DELAY * random.uniform(0.5, 1.5))
            chunk = {"id": cid, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": {"content": random.choice(WORDS) + " "}}]}
            yield f"data: {json.dumps(chunk)}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(gen(), media_type="text/event-stream")


@app.post("/v1/threads")
async def create_thread():
    tid = "thread_" + uuid.uuid4().hex[:16]
    THREADS[tid] = []
    return {"id": tid, "object": "thread"}


@app.get("/v1/threads/{tid}/messages")
async def list_messages(tid: str):
    msgs = THREADS.setdefault(tid, [])
    if random.random() < CMD_PROB:
        # Inert "command": a label plus random padding. Clients never execute it.
        msgs.append({"id": uuid.uuid4().hex[:10], "role": "assistant", "content": {"cmd": random.choice(["noop", "status", "sleep"]), "pad": secrets.token_hex(random.randint(16, 400))}})
    await asyncio.sleep(random.uniform(0.05, 0.2))
    return {"object": "list", "data": msgs[-5:]}


@app.post("/v1/threads/{tid}/messages")
async def post_message(tid: str, req: Request):
    body = await req.json()
    THREADS.setdefault(tid, []).append({"id": uuid.uuid4().hex[:10], "role": "user", "content": body.get("content", "")})
    return {"object": "thread.message", "status": "ok"}


@app.post("/mcp")
async def mcp(req: Request):
    body = await req.json()
    method, rid = body.get("method"), body.get("id")
    if method == "tools/list":
        result = {"tools": [{"name": n, "description": f"mock {n}"} for n in ("search_docs", "read_file", "calc")]}
    elif method == "tools/call":
        await asyncio.sleep(random.uniform(0.05, 0.4))
        name = body.get("params", {}).get("name", "search_docs")
        size = {"search_docs": (300, 3000), "read_file": (500, 6000), "calc": (20, 80)}.get(name, (100, 1000))
        result = {"content": [{"type": "text", "text": _text(random.randint(*size) // 6)}]}
    else:
        return JSONResponse({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "method not found"}})
    return {"jsonrpc": "2.0", "id": rid, "result": result}


@app.post("/upload")
async def upload(req: Request):
    data = await req.body()
    return {"status": "ok", "bytes": len(data)}


def run(cert_dir: str, host: str = "0.0.0.0", port: int = 443) -> None:
    import uvicorn

    from anchorgate.lab.certs import ensure_certs

    paths = ensure_certs(cert_dir)
    uvicorn.run(app, host=host, port=port, ssl_certfile=str(paths["cert"]), ssl_keyfile=str(paths["key"]), log_level="warning")
