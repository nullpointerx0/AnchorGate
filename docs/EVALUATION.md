# Evaluation plan

How we prove AnchorGate works, and where it does not. Every experiment here must be runnable from a script in `scripts/eval/` (task EV-*) and produce a JSON results file in `results/`.

## 1. Principles

1. **Test the deployment condition.** Test-time inputs are metadata only; anchors are never used except to score.
2. Use chronological splits. Where evaluation requires independent processes or runs, check identity across the assigned splits. P4 and Stage I hosted have benign process overlap.
3. **Beat the right baselines.** A non-ML heuristic, RITA (what is used today) and LightGBM (strong classic ML).
4. **Report failures.** The adversarial ladder and generalisation tests are expected to break things; the breaking point is a result.
5. **Repeat.** Learned models: mean ± std over 3 seeds.

## 2. Protocols

| ID | Protocol | Train on | Test on | Question |
|---|---|---|---|---|
| E1 | Anchor-withheld, chronological | First 60% of each class (+20% calibration) | Last 20% | Does it work at all, from metadata alone? |
| E2 | Baselines | Same as E1 | Same as E1 | Beacon heuristic vs. RITA vs. LightGBM vs. ours |
| E3 | Adversarial ladder | E1 training data (+ ladder steps 1-3 for ML-08) | Evasive variants | How much evasion does it survive? |
| E4 | Leave-one-framework-out | All benign frameworks but one | The held-out framework | Does it generalise to unseen agents? Is the unknown agent called `unknown` rather than malicious? |
| E5 | Conformal coverage | Calibration split | Test split | Does the `undecided` rate deliver the promised coverage? |
| E6 | Drift and providers | Weeks 1-k / providers P1..Pn-1 | Week k+2 / provider Pn; local Ollama vs. hosted | Does it survive time and provider changes? |
| E7 | Pi performance | n/a | Pi 4/5 | Latency per window, CPU, RAM, pcap disk use |

### 2.1 E3: adversarial ladder (emulator variants, task EV-03)

| Step | Attacker capability | Implementation |
|---|---|---|
| 1 | Timing mimic | Emulator draws its sleep times from the benign agents' gap distribution (fit on training data) |
| 2 | Structure mimic | Emulator copies the LLM -> tool -> LLM pattern and growing request sizes |
| 3 | Chaff | Emulator adds decoy LLM/tool requests to reach benign-like volumes |
| 4 | Learned evader | An RL or gradient-free policy picks padding sizes and delays to minimise our model's malicious score, in the style of Amoeba (ACM CoNEXT 2023), with a budget on added bytes and delay |

Report per step: detection rate (recall on A/B/C), false-alarm rate on benign, abstain rate, and the attacker's cost (extra bytes, extra delay, lower C2 throughput).

### 2.2 Test 2 is scored under both attributions

Test 2 (real use on the demo setup) is recorded with `ANCHORGATE_ATTRIBUTION=both` on the gateway and on every device, then rebuilt with `anchorgate rebuild`. Report `legacy` and `lifetime` side by side, per role, with the number of flows that have a program under each. `legacy` is what the demonstrated model was trained with and is what the dashboard showed. `lifetime` attributes more short connections, so sessions can contain more upload traffic than the model saw in training; a difference between the two is a finding, not a reason to report only one.

A run is complete only if `summary.md` has no `MISSING STREAM` line. A device with an older kit records legacy samples only; say so and do not present its `lifetime` column as a lifetime measurement. No flow is excluded by destination under either attribution.

## 3. Metrics

| Metric | Definition |
|---|---|
| Per-class precision / recall / F1 | Standard, on `top_label` |
| Macro-F1 | Mean F1 over the 4 classes |
| Binary F1 (malicious) | A/B/C vs. benign |
| False-alarm rate | Benign sessions given an A/B/C decision / benign sessions |
| Conformal coverage | Share of test sessions whose prediction set contains the true class |
| Abstain rate | Share with decision `undecided` or `unknown` |
| Accuracy when decided | Accuracy on sessions not abstained |
| Unknown detection AUROC (E4) | Outlier score separating the held-out framework from training frameworks |
| Attacker cost (E3) | Added bytes %, added latency %, C2 messages per hour |
| Latency (E7) | Wall time to process one window for N active clients on the Pi |

## 4. Baselines

| Baseline | What it represents | Task |
|---|---|---|
| Beacon heuristic (`req_gap_cv < 0.25`) | Regular-timing assumption | Done |
| RITA (Active Countermeasures), run on Zeek logs of the same pcaps | Real open-source beacon detector used in practice | EV-01 |
| LightGBM on `FEATURE_COLUMNS` | Strong classic ML | ML-01 |
| AgentPrint-style flow fingerprinting (if reproducible) | Prior encrypted-agent traffic work | EV-05 (stretch) |

## 5. Result tables (templates)

**Table 1: E1/E2 main results** (mean ± std, 3 seeds)

| Model | Macro-F1 | F1 benign | F1 A | F1 B | F1 C | False-alarm rate |
|---|---|---|---|---|---|---|
| Beacon heuristic | | | | | | |
| RITA | | | | | | |
| LightGBM | | | | | | |
| Ours (M3 + M4) | | | | | | |

**Table 2: E3 ladder**

| Step | Recall A | Recall B | Recall C | False-alarm rate | Abstain | Attacker cost |
|---|---|---|---|---|---|---|

**Table 3: E4/E6 generalisation**

| Held out | Macro-F1 | Unknown AUROC | False-alarm rate |
|---|---|---|---|

## 6. Gates

- **Week 5:** the dataset has all 4 classes from at least 3 real agent frameworks and 2 providers, `label_purity` is at least 0.95, and the unlabeled share is under 5%. If not, narrow to fewer frameworks and continue.
- **Week 7:** ours beats both RITA and LightGBM on E1 macro-F1 (mean over 3 seeds, non-overlapping std). If not, the fallback is to keep LightGBM as the detector and make the dataset + benchmark + ladder the main contribution.

## 7. Sanity checks before trusting any number

- The test set has at least 30 sessions per class.
- Shuffled-label control: the model trained on shuffled labels must score near chance.
- Single-feature control: if one feature alone (e.g. `n_sni`) gives F1 ≈ 1, the emulators are too easy; fix the emulators, not the model.
- Check the confusion matrix, not just F1.
- Mock-traffic smoke results are never reported as results.

Benign role L traffic is a hard-negative evaluation subset; report false-alarm rates separately for subtypes L1, L2 and L3 where enough data exists. Subtype is label metadata and must not be used as an inference feature.

Report and ablate labels by `label_source` (`anchor`, `run_window`, `process_name`) where practical. Run-window labels are lab metadata and never inference inputs.

## 8. Current results

The latest results and the checked paper numbers are in [results/p6/RESULTS.md](../results/p6/RESULTS.md) (Stage L). It builds on the P4 split and evaluation in [results/p4/RESULTS.md](../results/p4/RESULTS.md). The demo model is a different model, covered in [results/stage-i/NOTES.md](../results/stage-i/NOTES.md).

| Topic | Section of results/p6/RESULTS.md |
|---|---|
| Paper numbers with sources, and benign 274 vs 275 | "Paper numbers" and 1 |
| No server-name information (ECH-like) | 2 |
| Conformal coverage and set size per class (E5) | 3 |
| Class B analysis and the previous-window candidate (report-only) | 4 |

- **Correction:** the full 23-feature model's top-label benign false-alarm rate is **0.7%** (2/275), not 1.8%. The 1.8% (5/275) belongs to the 5-feature flow-statistics model.
- **Do not mix score types:** top-label scores ignore `unknown` and `undecided`. The final-decision false-alarm rate is 0.4%.
- **Known gap:** 95 of 100 flows to the upload port got no program name and were dropped before sessions were built, so class B's upload is mostly invisible to the model.

### Limitations

In the historical split, 13 of 329 stored group keys cross splits, all benign OpenCode. Of 275 benign Test 1 sessions, 37 share a stored process key with training (24) or calibration (13). Removing those 37 leaves 413 sessions. Final macro-F1 goes from 0.8801 to 0.8805 for the evaluation model and from 0.8695 to 0.8714 for the demo model. Shared connections link one more benign session. Removing all 38 gives the same scores to four decimals. All attack predictions are unchanged.

The large P3 hosted set contains 3,005 sessions from 6 to 8 December. The demo model called 610 of 616 Claude sessions and 2,385 of 2,389 Codex sessions benign. It called none an attack. The smaller hosted sets are weak evidence of generalisation. Of their 60 sessions, 49 come from the same four processes as the hosted training and calibration rows (15 of 15 in the Stage I holdout, 10 of 10 in the 20:22 recording and 24 of 35 in the solo recording).

After Ollama changed from 0.40.19 to 0.40.26, streamed replies grew by 23 bytes, and both the demo and evaluation models recognised emulator A in 0 of 20 Docker test sessions (17 undecided, 3 called C, none called benign). The detector depends on the server version's exact reply size: a candidate retrained on recordings from the new version recognised 19 of 20 on the same laptop and setup that supplied its training cycles, and a further 40-byte increase dropped it to 6 of 20.

## 9. Docker demo candidate

Use the fixed [Docker candidate plan](../results/docker-candidate/PLAN.md) for a stopped, verified overnight recording. Run these steps from the repository root with the project virtual environment.

| Command | Files to commit before continuing |
|---|---|
| `python scripts/docker_candidate.py manifest --recording <folder>` | `manifest.json` |
| `python scripts/docker_candidate.py score-current` | `CURRENT_MODELS.md`, `current-models.csv`, `current-models.json` |
| `python scripts/docker_candidate.py refit-check` | `refit.json`, if every Test 1 decision reproduced |
| `python scripts/docker_candidate.py train` | `train.json`, including row counts, run shifts and bundle hashes |
| `python scripts/docker_candidate.py choose` | `choice.json` |
| `python scripts/docker_candidate.py check` | `test-opened.json`, `RESULTS.md` and the supporting CSV files |

Reports go in `results/docker-candidate/`. Pass `--data-root <path>` before the command when the data lives outside the worktree. With fewer than four counted cycles, stop after scoring the frozen models. Keep both candidate bundles under the data root and out of Git. `check` records the single test opening before reading the selected test cycles. Candidate training and evaluation leave the live model in place.

The pre-training audit reproduced all 1,585 local training and calibration rows across all 23 stored features within an absolute tolerance of `1e-9`. The 53 historical hosted rows also agreed at that tolerance across two capture replays. The hosted database stores outlier scores instead of feature vectors.
