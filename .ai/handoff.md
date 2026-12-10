# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage G dashboard fixes and hosted unknown investigation.
- Changed: Group 1 merged as 22bb707 after 119 tests; Group 2 adds a reproducible hosted-feature comparison and report.
- Findings: stored database has 12 sessions (9 unknown, 3 undecided), while user saw 8 earlier; 11 reconstruction scores match and one final window differs. Current dongle sessions have much more captured response traffic than P3 hosted sessions; a capture/distribution shift is likely, exact hardware cause unproven. Network IPv6 is not reconstructed.
- Open issues: candidate model group 3 pending; no default model or threshold changed. Real Stage F recording remains for user. Never train on data/break-glass/ or push.
- Next step: evaluate separate candidate on fixed P4 test, held-out P3 hosted and score-exact dongle data; retain baseline regardless of result until user approves.
