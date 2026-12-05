# Roadmap: 14 weeks, 3 people

## Roles

| Role | Owns | Main tasks |
|---|---|---|
| **A: Platform and data** | Gateway, capture, lab, Pi, dataset | SETUP, DATA-*, OPS-* |
| **B: Models** | Features, baselines, deep models, ONNX | ML-* |
| **C: Threats and evaluation** | Emulators, ladder, RITA, eval harness, ethics | EV-*, emulator parts of DATA-03 |

Everyone writes their own tests and docs. Paper writing (DOC-01) is shared from week 11.

## Timeline

| Week | A: Platform and data | B: Models | C: Threats and evaluation | Milestone |
|---|---|---|---|---|
| 1 | Run the Docker smoke; read all docs | Run the smoke; study the features | Run the smoke; sign the ethics checklist | |
| 2 | DATA-01 anchor wrappers (framework 1) | ML-01 LightGBM baseline | EV-02 eval harness | **M1 starter running** |
| 3 | DATA-01 (frameworks 2-3), DATA-04 runbook | ML-02 flow encoder | EV-01 RITA baseline | |
| 4 | DATA-02 benign collection | ML-02 / ML-04 timing GMM | DATA-03 emulator realism + EV-03 ladder design | |
| 5 | DATA-02 + label QA | ML-03 session model v1 | EV-02 on dataset v1 | **Gate 1: dataset usable** |
| 6 | OPS-01 Pi bring-up | ML-03 tuning | EV-03 ladder steps 1-3 | |
| 7 | OPS-01 Pi capture test | ML-03 vs. baselines | E1/E2 results | **Gate 2: ML beats baselines?** |
| 8 | DATA-02 second provider + Ollama | ML-05 open-set | EV-04 leave-one-out | |
| 9 | OPS-02 retention, OPS-03 API auth | ML-06 ONNX export | EV-03 step 4 learned evader | |
| 10 | Pi data collection run | ML-08 adversarial training | E3 results | **M4 ladder + generalisation** |
| 11 | OPS-05 CI, OPS-04 dashboard (optional) | ML-07 sparse C2 | EV-06 Pi performance | |
| 12 | Pi end-to-end demo | Final models, 3 seeds | All result tables | **M5 Pi + API** |
| 13 | DATA-05 dataset release | Paper: methods | Paper: evaluation | |
| 14 | Demo prep | Paper polish | Paper polish | **M6 paper + dataset + demo** |

## Gates

- **Gate 1 (week 5):** at least 3 benign frameworks, 2 providers, all 4 classes, `label_purity` ≥ 0.95, unlabeled share < 5%. **If missed:** narrow to 2 frameworks and 1 provider, and extend collection into week 6.
- **Gate 2 (week 7):** session model macro-F1 beats both RITA and LightGBM (3 seeds). **If missed:** ship LightGBM as the detector; the main contributions become the dataset, the benchmark and the adversarial ladder.

## Contribution checklist (for the paper)

1. Labeled dataset of benign agent traffic plus emulated classes A, B and C (DATA-05).
2. Session model trained with lab-only anchors, deciding from metadata only (ML-03).
3. Abstention + open-set so unknown agents are not falsely blamed (ML-05, conformal).
4. Adversarial and generalisation benchmark showing where detection breaks (EV-03, EV-04).
