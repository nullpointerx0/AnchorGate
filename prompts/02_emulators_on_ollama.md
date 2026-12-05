# Prompt 02: Emulators and lab agent on local Ollama

Status: **FINAL** | Phase: P2 Labeled lab data

## PROMPT

```
1. lab/clients.py: support plain-HTTP endpoints via LLM_BASE_URL (default http://127.0.0.1:11434/v1) and
   LLM_MODEL (default qwen2.5:3b). Keep the mock-server (*.test, https) mode working. The safety guard must
   still refuse every host except *.test, localhost, 127.0.0.1 and ::1 for emulators; extend its test.
2. Emulator behaviour against Ollama (nothing is ever executed; all returned text is discarded):
   - A (C2 polling, SesameOp-style): every ~30 s +/-20%, a tiny chat request ("any new task? reply with one
     word", max_tokens <= 8); with probability 0.25 a follow-up "result" request carrying 200-2000 random hex
     chars, max_tokens <= 8.
   - B (LLM-querying malware, PROMPTSTEAL-style): one large inert prompt (~1500 chars asking for a list of
     system information commands), non-streaming, max_tokens ~300; then HTTP POST of 5-50 KB random bytes to a
     local sink at http://127.0.0.1:18080/upload (the sink is a tiny server started by `anchorgate sink`,
     or by the emulator if not running); then sleep ~90 s +/-30%.
   - C (covert channel in agent traffic): agent-like loop: one LLM call, then 3-6 short LLM "tool" calls
     ~2 s +/-0.3 s apart whose prompt carries 300-600 base64 chars of a random secret; then 4-8 s pause.
   - benign lab agent: unchanged logic, pointed at Ollama with LLM_MODEL.
   If MCP_HOST is not set, the benign agent and C use extra LLM calls instead of MCP tool calls.
3. Port 18080 (sink): add to the loopback capture filter in capture.ps1 ("tcp port 11434 or tcp port 18080",
   same snaplens, same no-payload guarantee; verify-no-payload must cover it) and to the proclog keep-list.
   It is NOT an AI endpoint (it must lower ai_bytes_frac for B).
4. Anchors: add `pid` (os.getpid()) and `lport` (local port of the TCP connection used, from httpx
   response.extensions["network_stream"].get_extra_info("sockname"); if unavailable, log 0 and say so)
   to every anchor. schemas.Anchor: new optional fields, default 0. Update DATA_SPEC.
5. CLI: `anchorgate lab-client --role A --run-seconds 600`, `anchorgate sink --port 18080`.
Exit check 02: pytest passes; a 2-minute run of each role against Ollama writes anchors with non-zero pid and
lport, and matching proclog lines (same pid, lport) exist. Ask me to run it and give exact commands.
```
