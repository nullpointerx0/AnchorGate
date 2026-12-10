# Hosted-augmented candidate: unchanged cutoffs

This is a preliminary candidate, not the requested recalibrated candidate. Both the isolation threshold (-0.5864847068) and conformal cutoff (0.0329305936) remain numerically unchanged; the hosted calibration set was reserved but did not alter the conformal cutoff. Permission to change a candidate-only calibration cutoff was requested separately. The deployed default was not changed.

The candidate retrains the same LightGBM and isolation-forest configurations on 1,306 original local training/look-alike sessions plus 1,979 earlier P3 process-name-labeled hosted sessions. Complete 10-minute blocks are split chronologically within each P3 collection: 1,979 hosted train, 492 hosted calibration, and 1,010 hosted holdout. The source is the fixed P3 labeled CSV; break-glass recordings are not read. The P4 local Test 1 stays fixed (450 sessions). The dongle database now holds 12 sessions; eleven reproduce the recorded isolation score exactly, and one partial final window is excluded. The earlier eight-session live view cannot be uniquely recovered from the final database.

| Local Test 1 | Current | Candidate |
|---|---:|---:|
| Macro-F1 | 0.8655 | 0.8372 |
| Benign recall | 0.9127 | 0.7018 |
| A recall | 0.7802 | 0.7802 |
| B recall | 0.5745 | 0.6170 |
| C recall | 0.8919 | 0.8919 |
| Attack sessions with final benign verdict | 2 | 1 |
| Attack sessions with benign tree top class | 6 | 4 |
| Benign false-alarm rate | 0.73% | 1.45% |
| Unknown rate | 3.56% | 16.67% |
| Undecided rate | 10.22% | 9.33% |

| Hosted holdout | Current benign / unknown / undecided / false alarm | Candidate benign / unknown / undecided / false alarm |
|---|---|---|
| Codex (693) | 98.41% / 0.72% / 0.87% / 0% | 100% / 0% / 0% / 0% |
| Claude (317) | 84.54% / 14.83% / 0.63% / 0% | 100% / 0% / 0% / 0% |
| Dongle Codex, score-exact (10) | 0% / 70% / 30% / 0% | 50% / 50% / 0% / 0% |
| Dongle Claude, score-exact (1) | 0% / 100% / 0% / 0% | 100% / 0% / 0% / 0% |

Recommendation: **keep the current model**. Even with unchanged cutoffs, the candidate fails the requested switching gates: local macro-F1 falls 0.0283 and one attack is given a benign final verdict. The candidate's unknown rate rises substantially on local Test 1. The held-out historical hosted improvement must be interpreted in light of the missing response-byte issue in HOSTED_DIAGNOSIS.md; a separate future 20-minute dongle capture may better represent the new path, but requires its own later holdout and cannot guarantee improvement.

Candidate: `data/models/p5-hosted-candidate-unchanged.joblib` (git-ignored). The current default remains `data/models/p5-demo-lightgbm.joblib`. Reproduce the unchanged-cutoff experiment from the repository root with `.venv\Scripts\python.exe scripts/g_hosted_diagnose.py` followed by `.venv\Scripts\python.exe scripts/g_hosted_candidate.py --conformal unchanged --candidate-out <new-candidate-path> --result-out <new-results-path>`. Never point these scripts at break-glass data.
