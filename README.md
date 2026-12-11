# AnchorGate

AnchorGate detects patterns associated with malicious use of AI channels using network metadata: packet sizes, directions, timing and, when available, TLS server names. It does not decrypt traffic. The current system runs as a Windows host sensor and as a multi-device gateway on a shared local network, such as a phone hotspot.

The Windows sensor uses dumpcap captures. Hosted network captures pass through a ClientHello-only sanitizer; `verify-no-payload` checks the resulting captures against the applicable privacy rules. Process logs and device loggers attribute traffic to programs, producing per-program, per-device 60-second sessions. The dashboard displays model decisions, device activity and explanations.

Collection includes real OpenCode, Codex CLI and Claude Code activity alongside emulators A, B and C and benign look-alikes. Anchors and run records supply label evidence for evaluation; live decisions use session features rather than those labels.

## Status and results

- The P4 later-time Test 1 reported **macro-F1 0.880** for the HistGradientBoosting evaluation model. See [P4 results](results/p4/RESULTS.md) for the split, controls and limitations.
- The demo uses a **LightGBM Stage I hosted candidate**, evaluated and compared with the previous demo model in [Stage I notes](results/stage-i/NOTES.md). This is distinct from the P4 evaluation model.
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
