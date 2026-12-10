# Handoff

- Agent: Codex; Date: 2026-12-10.
- Goal: Stage D demo preparation for remote devices and solo use.
- Changed: read-only replay and dashboard range selector, running Ollama app checks, explicit hotspot capture selection, device setup kit, L1 stand-in and solo launcher. Updated demo/API/device documentation.
- Verification: full pytest and replay read-only tests run; no real LAN collection, firewall changes, installs or live solo run performed. Device kit requires user-authorized pip downloads. Bundle created under ignored data after local commit.
- Open issues: combined 60-minute nebula plus 15-minute solo run, screenshots and LAN-vs-loopback comparison need human execution; hotspot and solo scripts need real-device validation. Preserve untracked docs/design/.
- Next step: user follows Stage D commands and shares reports/screenshots; no push or data commits.
