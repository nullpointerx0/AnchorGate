# AnchorGate

AnchorGate detects patterns associated with malicious use of AI channels using network metadata: packet sizes, directions, timing and, when available, TLS server names. It does not decrypt traffic. The current system runs as a Windows host sensor and as a multi-device gateway on a shared local network, such as a phone hotspot.

The Windows sensor uses dumpcap captures. Hosted network captures pass through a ClientHello-only sanitizer; `verify-no-payload` checks the resulting captures against the applicable privacy rules. Process logs and device loggers attribute traffic to programs, producing per-program, per-device 60-second sessions. The dashboard displays model decisions, device activity and explanations.

Collection includes real OpenCode, Codex CLI and Claude Code activity alongside emulators A, B and C and benign look-alikes. Anchors and run records supply label evidence for evaluation; live decisions use session features rather than those labels.

## Status and results

- P4 Test 1 reported **macro-F1 0.880** for the HistGradientBoosting evaluation model. See [P4 results](results/p4/RESULTS.md) for the split, controls and limitations. In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.
- The Docker demo defaults to `docker-candidate-b.joblib`, and the Windows solo and three-laptop demos use the **LightGBM Stage I hosted candidate**, evaluated and compared with the previous demo model in [Stage I notes](results/stage-i/NOTES.md). This is distinct from the P4 evaluation model. The large P3 hosted set contains 3,005 sessions from 6 to 8 December. The Stage I hosted candidate called 610 of 616 Claude sessions and 2,385 of 2,389 Codex sessions benign. It called none an attack. The smaller hosted sets are weak evidence of generalisation. Of their 60 sessions, 49 come from the same four processes as the hosted training and calibration rows (15 of 15 in the Stage I holdout, 10 of 10 in the 20:22 recording and 24 of 35 in the solo recording).
- After Ollama changed from 0.40.19 to 0.40.26, streamed replies grew by 23 bytes, and both the Stage I hosted candidate and the evaluation model recognised emulator A in 0 of 20 Docker test sessions (17 undecided, 3 called C, none called benign). The detector depends on the server version's exact reply size: a candidate retrained on recordings from the new version recognised 19 of 20 on the same laptop and setup that supplied its training cycles, and a further 40-byte increase dropped it to 6 of 20.
- Neural models and Raspberry Pi deployment remain future work.

## Running the demo

See [the gateway run sheet](docs/RUNSHEET_GATEWAY.md), [device setup](docs/DEVICE_SETUP.md), and [demo guide](docs/DEMO.md) for the current setup and fallbacks. The [break-glass guide](docs/BREAK_GLASS.md) covers offline replay.

Run the test suite from the project environment:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Code and documentation

| Piece | Where |
|---|---|
| Windows capture and sanitizer | `scripts/win/` and `src/anchorgate/winpcap.py` |
| Flow and session features | `src/anchorgate/features/` |
| Process and device attribution | `src/anchorgate/proclog.py` and `src/anchorgate/device_logger.py` |
| Labels and emulator run windows | `src/anchorgate/labeling.py` and `src/anchorgate/run_windows.py` |
| Detection, API and dashboard | `src/anchorgate/detect.py`, `api.py` and `static/dashboard.html` |
| Lab clients and emulators | `src/anchorgate/lab/` |

Start at [docs/README.md](docs/README.md). AI coding agents should read [CLAUDE.md](CLAUDE.md).

## Safety

The emulators use synthetic data and do not execute model responses. Capture only traffic from participants who have agreed; no TLS interception is used. See [docs/EMULATION_AND_ETHICS.md](docs/EMULATION_AND_ETHICS.md).
