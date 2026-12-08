Agent: Codex
Date: 2026-12-08
Goal: Complete LightGBM follow-up and set the all-lookalike demo serve model.
What changed and why: LightGBM 4.7.0 comparison and pred_contrib verification committed in fd0d82a. Trained standard-conformal data/models/p4-demo.joblib on the 1,246 ordinary training sessions plus all 60 L1/L2/L3 sessions, with unchanged 279-session calibration. Serve CLI defaults to this model; explicit --model can select the earlier standard or Mondrian evaluation bundles, which remain intact. API status loaded the new model and synthetic predict passed. Full pytest: 84 passed.
Files touched: scripts/p4_demo_model.py, scripts/p4_followups_report.py, tests/test_p4_demo_model.py, src/anchorgate/cli.py, docs/API.md, docs/DEPLOYMENT.md, results/p4/RESULTS.md, results/p4/demo-model.json, .ai/handoff.md; model artifacts remain ignored.
Open issues: LightGBM standard-conformal macro-F1 .869 vs HGB .880; all 450 multiclass contribution outputs reconstructed raw scores (maximum error 2.76e-14). Demo model includes all look-alike evaluation holdouts, so earlier held-out metrics do not measure this deployed bundle. Calibration isolation selection fallback is .5th percentile with 1.25% benign unknown.
Next step: Await user direction; no push or new collection.
