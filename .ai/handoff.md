# Handoff

- Agent: Codex; Date: 2026-12-11.
- Goal: Stage J dashboard and README fixes without changing detection.
- Changed: chart has local-time range ticks and verdict tooltips; stale devices show offline and last seen; table calls the existing display Tree score; README reflects the current gateway, evaluation and demo model. Added dashboard tests.
- Files: README.md, src/anchorgate/static/dashboard.html, tests/test_stage_j_dashboard.py.
- Verification: 122 passed, one Starlette deprecation warning. Merged f5e8f6e to main; never push.
- Open issues: future proclog should record executable path. Preserve untracked docs/design/; no data/break-glass training.
- Next step: await user instructions. Demo model remains data/models/stage-i-hosted-candidate.joblib; old model remains available.

## Stages K and L (Claude Code, orchestrating; 2026-12-25)

- Goal: demo reliability (K) and paper results from existing data (L) before the 5 Jan faculty review. Both are merged into local main; never push.
- Stage K commits: a72bdba, 2f536c3, adaba98. Locked SQLite access with WAL for the live server only, counts() fallback, "unattributed" programs, qwen3:4b warm-up, resumable teammate kits with run-me-first.cmd. demo-stop.ps1 now folds the WAL into one .sqlite; copy a recording only after it says "Recording ready to copy". No capture, feature, model, threshold or decision change.
- Stage L commits: 1293ecd, f06b869. All results are in results/p6/RESULTS.md; rerun with scripts/p6_stage_l.py (about 3 minutes, reads data/ only).
- Paper correction: the full 23-feature model's top-label benign false-alarm rate is 0.7% (2/275), not 1.8%. 1.8% (5/275) is the 5-feature model. The final-decision rate is 0.4%. The other listed paper numbers are confirmed.
- B upload-attribution gap: 95 of 100 flows to the upload port (18080) in the three collections got no program name and were dropped before sessions were built, so B's upload is mostly invisible to the model. Not fixed.
- Class B candidate (previous-window features) passes its Test 1 gate but is report-only: hosted sessions called benign fall from 31.0% to 0.5% (Claude) and 6.2% to 0.1% (Codex). Do not switch to it.
- Verification: 158 passed on main at f06b869. data/p5-demo.bundle and both kits in dist/ were rebuilt from f06b869.
- Open issues: no live rehearsal yet with hotspot, capture, firewall and teammate laptops. data/demo-active/state.json is left over from 11 Dec, so run scripts/win/demo-stop.ps1 once before the next demo-start. Near-empty windows occur only for emulators, not ordinary benign sessions (possible lab artefact).
- Delegation rule from the user: Codex subagents use GPT 6.2 Sol. If a task seems to need Astra or another higher-tier model, do not start it; say which task, why and the expected benefit, and wait for an answer.
- Next step: await user instructions. Demo model unchanged.
