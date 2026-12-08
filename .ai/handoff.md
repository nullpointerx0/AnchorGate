Agent: Codex
Date: 2026-12-08
Goal: P4 Stage 1 chronological splits, sanity checks and shortcut audit; stop for review.
What changed and why: Added independently per-collection extraction and reproducible grouped split/audit scripts, tests and aggregate results in results/p4. No changes to session construction, labels or features. Stage 1 full pytest: 72 passed. Local split assignments are ignored at data/p4/split-assignments.csv.
Files touched: scripts/p4_extract.py, scripts/p4_stage1.py, tests/test_p4_stage1.py, results/p4/*, .ai/handoff.md.
Open issues: ai_bytes_frac directly uses server IP/port; n_flows uses tuple identity, grouping uses process, and A/B/C model pool differs from agent pool. Test has L1=8, L2=0, L3=9; 43 look-alikes in earlier time blocks excluded. 97 labeled local sessions outside known collection-summary windows excluded. Shuffled macro-F1 0.2193; top single-feature grouped-CV macro-F1 0.5579. Combined-period extraction changes process attribution; always extract each collection separately.
Next step: Wait for user review and explicit Stage 2: go. Do not change features, labels or grouping without authorization.
