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

## Reply sizes shifted (right decisions; A called A)

| Shift in bytes | Test cycles: demo | Test cycles: candidate | Feasibility (45): demo | Feasibility: candidate | Solo (46): demo | Solo: candidate |
|---|---|---|---|---|---|---|
| -40 | 127; A 19 of 20 | 160; A 19 of 20 | 34 | 44 | 34 | 42 |
| -23 | 145; A 17 | 160; A 19 | 37 | 44 | 35 | 41 |
| 0 | 130; A 0 | 160; A 19 | 35 | 44 | 42 | 41 |
| +23 | 130; A 0 | 157; A 16 | 35 | 40 | 27 | 42 |
| +40 | 130; A 0 | 147; **A 6** | 35 | 37 | 27 | 41 |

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

- At +40 bytes it recognises only 6 of 20 A sessions; the other 14 are undecided. It withstands a change like the last one (23 bytes), not every larger one.
- In the feasibility recording it calls 1 of 8 C sessions `A`. In the solo recording 1 of 15 L2 sessions changes from benign to undecided.
- 18 of 2,389 P3 Codex sessions are undecided, against 4 for the demo model.
- The evidence is two test runs per client, on one laptop, in the setup that also supplied the training cycles, with the same emulator settings. L1 and L3 have 11 test sessions together. Sessions of one run are related. This shows the candidate fits this demo; it does not show better detection elsewhere. The small Test 1 difference is not an improvement.
- It has not been run live in the gateway.

In `RESULTS.md`, the row "Test cycles A sessions called A" shows 19 of 20 sessions: the value under "demo" there is the number of sessions, not the demo model's result, which is 0.
