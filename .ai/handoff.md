Agent: Codex
Date: 2026-12-08
Goal: Enforce ClientHello-only network sanitization and verify historical copies.
What changed and why: Sanitizer and verifier preserve only client-to-server first ClientHello record, including IPv4 offload frames, and truncate other frames to headers. Originals remain untouched; regenerated copies under ignored data/pcap-resanitized verify with zero failures. Feature equivalence passed for 380 overnight and 242 daytime sessions, including all per-flow SNI. Full pytest: 68 passed.
Files touched: src/anchorgate/winpcap.py, src/anchorgate/cli.py, tests/test_win_sensor.py, docs/API.md, docs/DATA_SPEC.md, .ai/handoff.md.
Open issues: Original captures remain unchanged. One overnight and two daytime ClientHello records declare lengths exceeding their first TCP segment. Timeout attribution pending; some logs may lack timestamps and PIDs.
Next step: Inspect timeout logs and run/task records without changing labels or captures; report attribution limits.
