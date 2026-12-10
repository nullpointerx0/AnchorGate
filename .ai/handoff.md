# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: switch to the Stage I demo candidate after a solo regression gate; fix solo OpenCode launch.
- Changed: merged stage-i-retrain into main; serve, demo launch, preflight and new break-glass recordings use data/models/stage-i-hosted-candidate.joblib. Old model data/models/p5-demo-lightgbm.joblib retained. Existing break-glass packages retain their embedded model. Solo launches demo-device.ps1 -Role benign -Gateway 127.0.0.1.
- Evidence: all 84 solo sessions score-exact; A 16/16, B 11 B and 4 undecided, L2 15 benign, Codex benign 23 to 24 of 25, Claude benign 9 of 10 unchanged; no hosted attack decisions. See results/stage-i/NOTES.md.
- Verification: 121 tests passed; git bundle data/p5-demo.bundle rebuilt after commit. Git bundle contains code, not ignored model files. Never push.
- Open issues: future proclog should record executable path. Preserve untracked docs/design/; no data/break-glass training.
- Next step: user may set ANCHORGATE_DEMO_MODEL=data/models/p5-demo-lightgbm.joblib for session-wide switch-back.
