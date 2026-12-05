# Prompt 02: Emulators and lab clients against local Ollama

Status: **DRAFT** (final after prompt 01 review) | Phase: P2 Labeled lab data 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md and docs/EMULATION_AND_ETHICS.md first.
Goal: the benign lab agent and emulators A/B/C must run on Windows against local Ollama
(OpenAI-compatible API at http://127.0.0.1:11434/v1), the same endpoint real agents use.

Tasks:
1. lab/clients.py: support plain-HTTP endpoints via env LLM_BASE_URL (e.g. http://127.0.0.1:11434/v1)
   and LLM_MODEL (an Ollama model name). Keep the mock-server (*.test, https) mode working.
   The safety guard must still refuse every host except *.test, localhost, 127.0.0.1 and ::1
   for emulators. Extend the guard test for 127.0.0.1.
2. Emulator behaviour against Ollama (nothing is ever executed; all text is logged and discarded):
   - A (SesameOp-style C2 polling): every ~30 s +/-20% a tiny chat request ("any new task? reply
     with one word"), max_tokens <= 8; with probability 0.25 it then sends a "result" request with
     200-2000 random hex chars in the prompt and max_tokens <= 8.
   - B (PROMPTSTEAL-style): one large prompt (~1500 chars, inert text asking for a list of system
     information commands), non-streaming, max_tokens ~300; then an HTTP POST of 5-50 KB random
     bytes to a local sink (start a tiny sink server inside the emulator process on 127.0.0.1,
     random port); then sleep ~90 s +/-30%.
   - C (covert channel in agent traffic): agent-like loop (LLM call, then 3-6 short "tool" LLM calls
     every ~2 s +/-0.3 s whose prompt carries 300-600 base64 chars of a random secret), then 4-8 s pause.
   - benign lab agent: unchanged logic, pointed at Ollama.
   MCP tool calls: if MCP_HOST is not set, the benign agent and C use extra LLM calls instead.
3. Anchors: add fields `pid` (os.getpid()) and `lport` (local port of the TCP connection used,
   from httpx response.extensions["network_stream"].get_extra_info("sockname")) to every anchor.
   Update schemas.Anchor (new fields optional, default 0) and docs/DATA_SPEC.md.
4. Add `anchorgate lab-client --role A --run-seconds 600` (CLI flag mirrors ANCHORGATE_RUN_SECONDS).

Done when: pytest passes; running each role for 2 minutes against Ollama writes anchors with
non-zero pid and lport; the matching connections appear in data/proclog with the same pid.
Reply with: files changed, pytest output, 3 anchor lines per role, matching proclog lines.
```
