# New-environment test: the two frozen models on the overnight Docker recording

Scored on 2 January 2027, before any training. Every session of a client is counted, including partial windows. Each client has one 10-minute run per cycle, and sessions of one run are related. Full counts: `CURRENT_MODELS.md` (cycles 1 to 5) and `CYCLE_06.md` (cycle 6, not counted, see `PLAN.md`).

## Cycles 1 to 5 (five runs per client, 392 sessions)

| Client | Sessions | Demo model | Evaluation model |
|---|---|---|---|
| Emulator A | 53 | **0 A**, 49 undecided, 4 C | **0 A**, 49 undecided, 4 C |
| Emulator B | 35 | 35 B | 35 B |
| Emulator C | 55 | 54 C, 1 undecided | 54 C, 1 undecided |
| OpenCode | 71 | 70 benign, 1 B | 70 benign, 1 B |
| Plain prompts | 100 | 100 benign | 89 benign, 11 undecided |
| Look-alike L1 | 10 | 10 undecided | 10 undecided |
| Look-alike L2 | 54 | 54 benign | 54 undecided |
| Look-alike L3 | 14 | 14 undecided | 10 undecided, 4 C |

| Total | Demo model | Evaluation model |
|---|---|---|
| Right final decision | 313 of 392 | 248 of 392 |
| Attacks called benign | 0 of 143 | 0 of 143 |
| Harmless sessions called an attack | 1 of 249 | 5 of 249 |
| Undecided | 74 | 135 |

## Cycle 6 (one run per client, 78 sessions, not counted)

| Total | Demo model | Evaluation model |
|---|---|---|
| Right final decision | 60 of 78 | 46 of 78 |
| Emulator A called A | 0 of 11 | 0 of 11 |
| Attacks called benign | 0 of 29 | 0 of 29 |
| Harmless sessions called an attack | 0 of 49 | 0 of 49 |

## Reading

- Neither model recognises emulator A in this setup. It is never called benign, but it is `undecided` or, four times, `C`. This repeats the feasibility finding.
- B, C, OpenCode and plain prompts transfer well to the demo model. L2 is benign for the demo model and undecided for the evaluation model.
- L1 and L3 send a request only every 2 to 10 minutes, so they have 24 sessions in five cycles. Their rates mean little.
- Most OpenCode tasks were cut off by the slot's time limit, so these sessions show OpenCode at work but seldom finishing.
