# Handoff

- Agent: Codex. Date: 2 January 2027.
- Goal: T13 documentation corrections for the historical split, hosted evidence and Ollama reply-size sensitivity.
- What changed and why: The docs give the stored OpenCode overlap and four-decimal Test 1 sensitivity results while preserving the published scores. They lead with P3 hosted evidence and explain the process overlap in the small hosted sets. The README, evaluation limitations and ML spec describe the Docker A results and the limits of the retrained candidate.
- Files touched: README.md, docs/{ARCHITECTURE,EVALUATION,ML_SPEC}.md, results/p4/RESULTS.md, results/p6/RESULTS.md, results/stage-i/NOTES.md, results/m1/{AI_FLOW_RULE,FILTER_COMPARISON}.md, results/docker-candidate/PLAN.md and this note.
- Open issues: Rebuilding the historical P4, P6 or M1 reports from their scripts can overwrite manual wording. The focused tests do not compare those tracked reports with generated text.
- Next step: Orchestrator reviews the local T13 commit. The existing Docker handoff and task logs in the main checkout cover the demo work.
