# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage G Group 1 dashboard and firewall corrections.
- Changed: unknown is separate from A/B/C incidents; verdict-aware confidence and tree explanations; normalized firewall subnet comparison; selected demo-interface IP displayed in live dashboard, local for solo/replay.
- Verification: Stage F offline test reported PASS by user (6.6s); Stage F merged at 71e4b20. Group 1 full suite run before merge. Real hotspot should be rechecked by user.
- Open issues: Group 2 diagnose eight hosted sessions in data/demo-active/demo-20261210-202211.sqlite; Group 3 candidate evaluation is pending. Never change default model without user approval; do not include break-glass data in training.
- Next step: merge Group 1 after full suite, then diagnose hosted unknowns. Never push; preserve untracked docs/design/.
