# Candidate demo model (b): summary

2 January 2027. Rules: `PLAN.md`, fixed before the recording. Generated tables: `RESULTS.md`. Every session of a client is counted. The candidate is **not installed**; the user decides.

**Result: candidate (b) meets all 22 conditions for "clearly better" than the demo model.**

Split: cycles 1 and 2 train, 3 calibration, 4 and 5 test. Cycle 6 is not counted. The calibration cycle chose (b), the version with reply-size shifts, over (a): no wrong-way errors for either, mean error per client 3.0% against 10.0%. The test cycles were opened once, after the choice was committed. Version (a) was not scored on them.

## Test cycles 4 and 5 (two runs per client, 162 sessions)

| Client | Sessions | Demo model | Evaluation model | Candidate |
|---|---|---|---|---|
| A | 20 | 0 A, 17 undecided, 3 C | 0 A, 17 undecided, 3 C | **19 A**, 1 undecided |
| B | 14 | 14 B | 14 B | 14 B |
| C | 22 | 21 C, 1 undecided | 21 C, 1 undecided | 21 C, 1 undecided |
| L1 | 4 | 4 undecided | 4 undecided | 4 benign |
| L2 | 22 | 22 benign | 22 undecided | 22 benign |
| L3 | 7 | 7 undecided | 7 undecided | 7 benign |
| OpenCode | 31 | 31 benign | 31 benign | 31 benign |
| Plain prompts | 42 | 42 benign | 40 benign, 2 undecided | 42 benign |
| **Right** | 162 | 130 | 106 | **160** |

No model called an attack benign or a harmless client an attack here.

## Reply sizes shifted (right decisions, and A sessions called A)

| Shift in bytes | Test cycles (162; A 20): demo | Candidate | Feasibility (45; A 8): demo | Candidate | Solo (46; A 16): demo | Candidate |
|---|---|---|---|---|---|---|
| -40 | 127; A 19 | 160; A 19 | 34; A 8 | 44; A 8 | 34; A 16 | 42; A 16 |
| -23 | 145; A 17 | 160; A 19 | 37; A 8 | 44; A 8 | 35; A 16 | 41; A 16 |
| 0 | 130; A 0 | 160; A 19 | 35; A 0 | 44; A 8 | 42; A 16 | 41; A 16 |
| +23 | 130; A 0 | 157; A 16 | 35; A 0 | 40; **A 4** | 27; **A 1** | 42; A 16 |
| +40 | 130; A 0 | 147; **A 6** | 35; A 0 | 37; **A 1** | 27; A 1 | 41; A 15 |

Wrong-way errors (attack called benign, or harmless called an attack): the candidate has none at any shift in the three recordings. The demo model has one in feasibility at every shift except -23. The evaluation model has 21 to 22 on the test cycles at -40 and -23, 7 to 8 in feasibility at the same shifts, and 15 in solo at -40, -23 and 0.

The solo recording was made with Ollama 0.40.19. Its +23 row therefore simulates solo mode with today's Ollama 0.40.26: the demo model recognises 1 of 16 A sessions, the candidate 16 of 16. This is a calculation, not a live test.

## Regression and hosted checks

| | Demo model | Evaluation model | Candidate |
|---|---|---|---|
| Test 1 macro-F1 (450) | 0.870 | 0.880 | 0.875 |
| Test 1 harmless called an attack | 2 | 1 | 2 |
| Test 1 attacks called benign | 2 | 0 | 2 |
| Test 1 undecided / unknown | 46 / 4 | 48 / 10 | 44 / 3 |
| P3 Claude benign (616) | 610 | 191 | 610 |
| P3 Codex benign (2,389) | 2,385 | 148 | 2,371 |
| Hosted harmless called an attack, all cohorts | 0 | 15 | 0 |

## Where the candidate is weak

- Another Ollama change of +23 bytes on top of today's would cost part of A's detection (16 of 20 in the test cycles, 4 of 8 in feasibility). At +40 most A sessions are undecided. So version (b) only partly meets its aim, and **Ollama must stay at 0.40.26 even with the candidate**.
- In the feasibility recording it calls 1 of 8 C sessions `A`. In the solo recording 1 of 15 L2 sessions changes from benign to undecided.
- 18 of 2,389 P3 Codex sessions are undecided, against 4 for the demo model.
- The evidence is two test runs per client, on one laptop, in the setup that also supplied the training cycles, with the same emulator settings. L1 and L3 have 11 test sessions together. Sessions of one run are related. This shows the candidate fits this demo; it does not show better detection elsewhere. The small Test 1 difference is not an improvement. The candidate also reuses the old training rows, so the process overlap audited in T10 affects its Test 1 figures too.
- It has not been run live in the gateway.

In `RESULTS.md`, the row "Test cycles A sessions called A" shows 19 of 20 sessions: the value under "demo" there is the number of sessions, not the demo model's result, which is 0.

## Process overlap (added after audit T10, `results/split-overlap/RESULTS.md`)

These results were checked again without retraining. They do not change the 22 conditions.

- **Test 1:** 37 of 275 benign sessions share a stored process key with training (24) or calibration (13). Without them (413 sessions) the macro-F1 is 0.871 for the demo model, 0.881 for the evaluation model and 0.876 for the candidate. Harmless sessions called an attack: 1 for each model. Attacks are unaffected.
- **Small hosted sets:** no session was used in training, but 49 of 60 come from the same four Claude and Codex processes as the hosted training and calibration rows (all 15 of the Stage I holdout, all 10 of 20:22, 24 of 35 in solo). They are weak evidence of generalisation.
- **P3 (3,005 sessions, 6 to 8 December):** shares no process with those rows, which come from processes started on 10 December. The hosted result should be quoted from P3.
