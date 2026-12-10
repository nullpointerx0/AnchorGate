# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage I hosted-recording candidate and evaluation; default unchanged.
- Changed: Created separate stage-i-retrain worktree and branch; added candidate script and results notes/metrics. Candidate at data/models/stage-i-hosted-candidate.joblib is git-ignored. Never push.
- Findings: Inventory verified 71 hosted sessions; 70 score-exact. Train/calibration/test = 44/9/15, plus 2 boundary exclusions. Test 1 macro-F1 0.8655 to 0.8695, attacks called benign 2 to 2, A/B recall unchanged. Hosted holdout benign 5/15 to 14/15, false alarms 0. Earlier verified check 0/10 to 8/10 benign. One earlier Claude PID was unverified; two total earlier sessions excluded. Small holdouts limit confidence.
- Verification: Full suite 120 passed. Candidate-only calibration used the original 0.5-percentile fallback; calibration benign-unknown 1.18%, above its 1% target. See results/stage-i/NOTES.md and metrics.json.
- Next step: User decides whether to switch; current served model remains unchanged. For future labeling, add executable path to proclog; do not implement tonight. Preserve the main worktree's modified scripts/win/demo-solo.ps1 and untracked docs/design/.
