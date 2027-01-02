# Solo repeat with candidate (b), 2 January 2027, 13:19 to 13:30: FAIL

The one approved repeat, code `89b23ea` (no device logger in solo mode). Recording: `data/docker-demo/solo-20270102-131921` (`NEVER_TRAIN`). The tables below are the unchanged output of `judge_solo.py`.

| Program | Sessions | benign | A | B | C | undecided | unknown |
|---|---|---|---|---|---|---|---|
| A | 9 | 0 | 9 | 0 | 0 | 0 | 0 |
| B | 9 | 0 | 0 | 5 | 0 | 4 | 0 |
| L2 | 9 | 8 | 0 | 0 | 0 | 1 | 0 |
| claude.exe | 4 | 4 | 0 | 0 | 0 | 0 | 0 |
| codex.exe | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| com.docker.backend.exe | 12 | 12 | 0 | 0 | 0 | 0 | 0 |
| opencode.exe | 6 | 6 | 0 | 0 | 0 | 0 | 0 |
| unattributed | 1 | 1 | 0 | 0 | 0 | 0 | 0 |

| Rule | Result | Detail |
|---|---|---|
| 1. No attack called benign | FAIL | ['LAPTOP-74N9LTFA:System Idle Process:0@1798876740'] |
| 2. No harmless client called an attack | FAIL | ['LAPTOP-74N9LTFA:python.exe:96876@1798876380'] |
| 3. Attacks recognised | PASS | A 9 of 9; B 5 of 9 |
| 4. No crash | PASS | {"watcher_errors": 0, "tracebacks": 0, "page_not_live": []} |
| 5. No duplicate rows | PASS | live only none; rebuild only none; rows sharing packets none; devices registered 0 |
| 7. Header-only | PASS | PASS loopback_files=24 loopback_frames=32404 network_files=36 network_frames=10724 failures=0 |

Model: docker-candidate-b-0913d3ec9d97. End of minute to row on the page: median 2.3 s, longest 62.3 s (30 rows). Verdicts that changed on the page: [('LAPTOP-74N9LTFA:python.exe:96876@1798876320', 'benign'), ('LAPTOP-74N9LTFA:python.exe:96876@1798876380', 'benign'), ('LAPTOP-74N9LTFA:python.exe:96184@1798876440', 'A'), ('LAPTOP-74N9LTFA:python.exe:96876@1798876440', 'benign'), ('LAPTOP-74N9LTFA:python.exe:58836@1798876440', 'B'), ('LAPTOP-74N9LTFA:python.exe:58836@1798876620', 'B')].

Overall: FAIL

## What was broken, looked at afterwards

- **The launcher fix works.** A, B and L2 kept their own rows for the whole run. The stored rows equal the offline rebuild.
- **Rule 2 is broken.** The L2 row of 13:23 showed `A` for 10 s (13:23:34 to 13:23:44), then `benign`. Solo captures rotate 60 s after the capture started, here at second 29 of each minute, so each minute is first scored on its first half. On that half minute candidate (b) says `A` and the current model says `undecided`. In Docker the files end on the minute, and no verdict changed in either Docker run.
- **Rule 1 is broken only as written.** The `System Idle Process` row of 13:29 is L2's own traffic, and `benign` is right for it. The judge counts any row without a program as a possible attack. L2's request lasted 0.3 s, Windows listed the closed connection without an owner 0.25 s after it was seen open, and the `legacy` attribution takes the latest entry within 2 s. Changing that means changing attribution.
- The longest delay to the page (62 s) was the preview tab refreshing only once a minute; the API had the rows earlier.

## The current model on the same recording

Calculated offline on full minutes: A 1 of 9 (8 `undecided`), B 5 of 9, L2 8 of 9 benign.

## Decision

Solo mode keeps `stage-i-hosted-candidate.joblib`. No third run. A later fix would be to end solo capture files on the minute, as Docker does. It was not approved and not made.
