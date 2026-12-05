# AGENTS.md

All agent instructions live in [CLAUDE.md](CLAUDE.md). Read it before making any change.

The most important points:

0. This week, work comes from `prompts/` (one prompt at a time) and the plan is `docs/WEEK_PLAN.md`. End every task with the report the prompt asks for.

1. Pick tasks from `docs/TASKS.md`; read each task's "Read first" docs.
2. Follow the hard safety rules in CLAUDE.md section 5: no real malware, emulators never execute anything and only reach `*.test` hosts, no decryption, no secrets in the repo.
3. `python -m pytest -q` must pass, and the docs must be updated (CLAUDE.md section 7) before a task counts as done.
