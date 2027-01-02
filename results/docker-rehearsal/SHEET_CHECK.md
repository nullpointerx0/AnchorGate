# Run sheet commands checked live, 2 January 2027, 12:51 to 13:10

Not part of the counted rehearsal. Commands of `docs/DEMO_RUN_SHEET.md`, in another order than the sheet (A, L2, C, B, then OpenCode) and without interactive windows; those were tested in the counted rehearsal. Merged code `5563bdf`, Ollama 0.40.26.

- Default start: `docker-candidate-b-0913d3ec9d97`, 15.1 s. Stop and archive: 82.4 s. `verify-no-payload` passes.
- `demo-run 180` for A, L2 and C, 240 s for B, then the OpenCode task (run without the window this time, 69.7 s including the reset).

| Client | Sessions | Verdicts |
|---|---|---|
| emulator-a | 4 | 4 A |
| lookalike-l2 | 4 | 4 benign |
| emulator-c | 4 | 3 C, 1 undecided |
| emulator-b | 3 | 3 B |
| opencode | 3 | 3 benign |

- Rows reached the API 1.5 to 6.0 s after the end of the minute. No verdict changed, no `unattributed` row.
- Switch-back line with `-ClaudeCode`: `stage-i-hosted-1796921491`, start 13.7 s, `api.anthropic.com` and `platform.claude.com` ready, one chat session benign, stop 84 s. No login was made.

Recordings: `data/docker-demo/20270102-130826` and `20270102-131042` (`NEVER_TRAIN`).

## Break-glass package of 10 December

`break-glass.ps1` on `dist/break-glass-20261210-225620.zip` from the main checkout, with proxies pointed at a dead port: checksums, header limits and features pass, replay ready in 12.2 s, page shows `Replay` and 37 rows. The replay processes had loopback connections only, and the page loaded nothing from outside. Wi-Fi was not switched off. 32 of 37 right, 4 undecided (among them its only A session), 1 row without a label, no attack called benign.
