Agent: Codex
Date: 2026-12-08
Goal: Enforce ClientHello-only network sanitization and inspect timeout attribution.
What changed and why: Sanitizer and verifier preserve only the first client-to-server ClientHello record, including IPv4 offload frames; other frames are header-only. Original pcaps unchanged; ignored resanitized copies pass: overnight 599 files/455847 frames, daytime 479/443540. Equivalence passed on 380 and 242 sessions, including features and flow SNI. Full pytest: 68 passed. Code commit a31f319.
Files touched: src/anchorgate/winpcap.py, src/anchorgate/cli.py, tests/test_win_sensor.py, docs/API.md, docs/DATA_SPEC.md, .ai/handoff.md.
Open issues: Original captures remain unchanged. One overnight and two daytime ClientHello records have record lengths exceeding the first segment. Today's 103 ReadTimeout lines: A 72, B 6, C 7, L 18. They contain no timestamps or PIDs, so affected runs and labeled sessions cannot be reliably assigned.
Next step: Await user direction; never delete originals or switch pipeline input without approval.
