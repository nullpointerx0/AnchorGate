Agent: Codex
Date: 2026-12-08
Goal: Complete P4 look-alike evaluation and LightGBM comparison, then train the demo model.
What changed and why: Added three-draw run-disjoint look-alike retraining, Test 1 confusion matrix, LightGBM 4.7.0 comparison and multiclass pred_contrib reconstruction check. LightGBM F1 .869 vs HGB .880; contributions checked for 450 sessions. Pinned lightgbm==4.7.0 in requirements/train.txt. Full pytest 82 passed.
Files touched: scripts/p4_followups.py, scripts/p4_followups_report.py, scripts/p4_lightgbm.py, scripts/p4_report.py, tests/test_p4_followups.py, requirements/train.txt, results/p4/*, .ai/handoff.md.
Open issues: Demo model with all look-alikes not yet trained. Evaluation numbers are fixed and must not be recomputed on the demo training data. Existing bundles must remain intact.
Next step: Train new standard-conformal demo bundle using current train plus all L sessions, current calibration only; set serve default as requested, validate and test, update docs and commit locally. Never push.
