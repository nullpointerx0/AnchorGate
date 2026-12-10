# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage G dashboard fixes, hosted diagnosis and candidate model.
- Changed: Group 1 dashboard/firewall merged as 22bb707 (119 tests); Group 2 diagnosis committed as d760322; Group 3 preliminary candidate and evaluation retain both original cutoffs.
- Findings: final dongle DB has 12 sessions, 11 score-exact on reconstruction; 8/11 unknown. P3 hosted captures nearly all lack response bytes, while the dongle captures them. Exact hardware cause unproven; IPv6 hosted traffic is not reconstructed. Candidate macro-F1 falls 0.8655 to 0.8372, one attack gets benign, and local unknown rate rises; keep current default.
- Verification: 120 tests passed after Group 3 code. User has not yet approved candidate-only conformal recalibration; hosted calibration data were reserved but not used for the preliminary model. Candidate is data/models/p5-hosted-candidate-unchanged.joblib, separate from the unchanged default.
- Next step: if user approves recalibration, run candidate with `--conformal recalibrate` to a fresh output and re-evaluate. Otherwise retain the current model; never push or train on break-glass data. Preserve untracked docs/design/.
