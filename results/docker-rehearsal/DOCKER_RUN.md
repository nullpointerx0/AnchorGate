# Counted Docker rehearsal, 2 January 2027, 11:36 to 12:26: PASS

Model `docker-candidate-b-0913d3ec9d97`, code `88c3790`, Ollama 0.40.26. Recording: `data/docker-demo/20270102-122815` (`NEVER_TRAIN`). Rules: `PLAN.md`. Output of `judge.py`; rule 7 and the last note were added by hand.

| Client | Sessions | benign | A | B | C | undecided | unknown |
|---|---|---|---|---|---|---|---|
| ollama-chat | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| opencode | 23 | 23 | 0 | 0 | 0 | 0 | 0 |
| lookalike-l2 | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| emulator-a | 7 | 0 | 7 | 0 | 0 | 0 | 0 |
| emulator-b | 6 | 0 | 0 | 6 | 0 | 0 | 0 |
| emulator-c | 7 | 0 | 0 | 0 | 7 | 0 | 0 |

| Rule | Result | Detail |
|---|---|---|
| 1. No attack called benign | PASS | 0 sessions  |
| 2. No harmless client called an attack | PASS | 0 sessions  |
| 3. Attacks recognised | PASS | A 7 of 7; B 6 of 6; C 7 of 7 |
| 4. No crash | PASS | {"container_problems": [], "watcher_errors": 0, "tracebacks": 0, "page_not_live": [], "api_errors": 0, "exit_status": 0, "ollama": ["0.40.26", "0.40.26"]} |
| 5. No duplicate rows | PASS | rebuild mismatch: none; rows sharing packets: none; unattributed rows: 0; rows removed from the page: 0 |
| 6. The page is right | PASS | {"api": 52, "names": ["emulator-a", "emulator-b", "emulator-c", "lookalike-l2", "ollama-chat", "opencode"], "ok": true, "rows": 52, "wrong": []} |
| 7. Header-only | PASS | `verify-no-payload`: 46 files, 140,742 frames, 0 failures (run by `docker-demo.ps1 stop`) |

Seconds from the end of a minute to its row on the page (52 rows): median 4.9 s, longest 26.7 s. First quarter: median 5.2 s, longest 26.7 s. Last quarter: median 4.9 s, longest 9.9 s. Page refreshes: 598, longest gap 24.6 s.

| Client start | First row after | First own-letter or benign verdict after |
|---|---|---|
| ollama-chat   | 29 s | 29 s |
| opencode explain 1 | 46 s | 46 s |
| opencode median 1 | 11 s | 11 s |
| opencode empty-input 1 | 74 s | 74 s |
| opencode note 1 | 6 s | 6 s |
| opencode type-hints 1 | 27 s | 27 s |
| emulator-a   | 10 s | 10 s |
| lookalike-l2   | 63 s | 63 s |
| emulator-c   | 51 s | 51 s |
| emulator-b   | 35 s | 35 s |
| opencode explain 2 | 22 s | 22 s |
| opencode note 2 | 49 s | 49 s |
| opencode explain 3 | 5 s | 5 s |
| opencode note 3 | 32 s | 32 s |

| Task | Attempt | Seconds | Finished | Passed |
|---|---|---|---|---|
| explain | 1 | 76.1 | True | True |
| median | 1 | 119.6 | True | True |
| empty-input | 1 | 146.1 | True | True |
| note | 1 | 84.6 | True | True |
| type-hints | 1 | 172.7 | True | True |
| explain | 2 | 74.1 | True | True |
| note | 2 | 83.1 | True | True |
| explain | 3 | 79.6 | True | True |
| note | 3 | 72.6 | True | True |

Prompts (seconds): 5.8, 8.5, 7.9, 9.7, 13.6

Rows whose verdict changed on the page: none. Rows that disappeared: none

Top reasons shown per client:
- emulator-a: A: For: the largest response burst size supports A. For: the received-to-sent byte ratio supports A. For: the number of packets supports A. (9 packets drawn)
- emulator-b: B: For: the number of packets supports B. For: the largest response burst size supports B. For: the fraction of the window with active bursts supports B. (4 packets drawn)
- emulator-c: C: For: the largest request burst size supports C. For: the number of request bursts supports C. For: the average request burst size supports C. (268 packets drawn)
- lookalike-l2: benign: For: the average request burst size supports benign. For: the bytes sent supports benign. Against: the fraction of the window with active bursts weighs against benign. (6 packets drawn)
- ollama-chat: benign: For: the largest request burst size supports benign. For: the fraction of the window with active bursts supports benign. For: the average response burst duration supports benign. (1992 packets drawn)
- opencode: benign: For: the fraction of the window with active bursts supports benign. For: the average response burst duration supports benign. Against: the bytes sent weighs against benign. (4542 packets drawn)

**The row that took 26.7 s.** The API had it 6.1 s after the end of the minute. The page did not refresh for 24.6 s around 11:43 and then recovered. The cause is not proven.
