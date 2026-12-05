# Prompt 07: Timing-mimic attacker (+ GRU stretch)

Status: **DRAFT** | Phase: P4 Evaluation 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/EVALUATION.md (adversarial ladder) and docs/ML_SPEC.md first.

Part 1 (required): adversarial ladder step 1, timing mimic.
1. `anchorgate lab-client --role A --evasion timing --gaps-from data/train_pool.csv`: emulator A draws
   its sleep times from the empirical distribution of request gaps (req_gap_* / burst timing) of
   benign local-Ollama sessions in the training pool. Same for C. Safety guard unchanged.
2. Collect 30+ minutes per evasive role, run the frozen model on it (no retraining), and add
   results/T_ladder1.json: recall per class, abstain rate, unknown rate, and attacker cost
   (requests per hour vs. the non-evasive emulator).

Part 2 (stretch, only if Part 1 is done by noon): GRU session model.
3. features/sequences.py: per session, the ordered burst sequence (max 64) of
   [dir, log1p(size), log1p(duration), log1p(gap since previous burst)], padded with a mask.
4. models/gru.py (PyTorch, requirements/train.txt): BiGRU(64) + attention pooling + linear(4),
   class-weighted cross-entropy, AdamW 1e-3, early stopping on calibration macro-F1. Wrap it so
   it fits the bundle contract (predict_proba over a session table) and add it to scripts/eval/run.py.
5. Report it next to the GBM. If it is not better, say so in results; do not drop the GBM.

Done when: T_ladder1.json exists; (stretch) GRU results exist for T1 with 3 seeds.
Reply with: files changed, pytest output, the new results.
```
