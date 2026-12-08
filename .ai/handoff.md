Agent: Codex
Date: 2026-12-08
Goal: Install resanitized network captures and make timeout logs attributable.
What changed and why: Moved all 1,210 original network pcaps (including four archived) into data/pcap-original-TO-DELETE with relative paths intact; installed verified sanitized replacements. Inspection CSVs remain under data/pcap-resanitized. Added UTC ISO timestamp, role, run_id and PID to emulator HTTP error and scheduler shutdown timeout lines, with test and deployment documentation. Full pytest: 69 passed.
Files touched: src/anchorgate/lab/clients.py, src/anchorgate/redteam.py, tests/test_collection.py, docs/DEPLOYMENT.md, .ai/handoff.md; ignored data backup, replacements and review outputs.
Open issues: Combined extraction across both collection periods changes attribution when connection tuples are reused; the established baseline extracted earlier and daytime pools separately. Separate rebuilt pools match all 8,271 session IDs and all 2,216 local labels/tool/source/subtype values. Original captures await user deletion; never delete them automatically.
Next step: Await user direction. Do not remove the backup or start collection without authorization.
