# Threat emulation and ethics

AnchorGate studies attacks without running any. This document defines exactly what the emulators may do, what is forbidden, and the checklist the team signs before any run that touches a real provider.

## 1. Principles

1. **Emulate the traffic shape, never the harm.** Emulators reproduce timing, sizes and destinations. They never execute commands, never touch files they did not create, never spread and never contact anyone else's systems.
2. **Own infrastructure only.** Mock services, or AI accounts owned by the team and used within the provider's terms.
3. **Consent for capture.** Only team-owned devices on the lab network are captured.
4. **No decryption.** We never intercept or decrypt TLS.
5. **Honest reporting.** Emulators are simplified; the paper states how they differ from real malware.

## 2. Emulators

| Class | Modeled on | What the emulator does | What it never does |
|---|---|---|---|
| A: C2 via LLM API | SesameOp (Microsoft, Nov 2025) | Creates an assistant "thread" and polls it every ~30 s (±20%); when an inert "command" string appears, posts a padded "result" message | Execute the command; use anyone else's account; persist on a host |
| B: LLM-querying malware | PROMPTSTEAL / LameHug (CERT-UA, July 2025) | Sends one large prompt asking for "commands", waits, then uploads random bytes to a non-AI host, then sleeps ~90 s | Run returned text; read real files; upload real data |
| C: covert channel in agent traffic | Janjusevic et al., arXiv 2511.15998 | Agent-like LLM -> tool calls whose tool arguments carry chunks of a random secret (base64) at fairly regular timing | Exfiltrate real data; hide in other people's traffic |

Code: `src/anchorgate/lab/clients.py`. Mock endpoints: `src/anchorgate/lab/mock_llm.py`.

### 2.1 Enforced in code

- `Lab._guard()` permits reserved test endpoints and the explicitly validated demo gateway for emulators. Legacy LAN demo targets require a directly connected RFC1918 subnet. The benign agent needs `ANCHORGATE_ALLOW_REAL_ENDPOINTS=1` to reach a real host.
- Mock thread "commands" are fixed labels (`noop`, `status`, `sleep`) plus random padding.
- Uploaded data is `secrets.token_bytes` (random), and the covert secret is random.
- Test: `tests/test_api_and_safety.py::test_emulators_refuse_real_hosts`. Do not delete or weaken it.

For the consenting Test 2 device pair, `ANCHORGATE_NETBIRD_GATEWAY` may opt in to one team-owned gateway IPv4 in `100.64.0.0/10`. The target must equal that literal, use the active NetBird route, and appear in the local NetBird peer list. The device's own addresses are refused. Lab requests go to Ollama and the inert sink with proxies and MCP disabled. The gateway's capture includes only this pair's TCP 11434/18080 headers and is held out from training. Emulators continue to discard model output.

### 2.2 Real-provider runs (from task DATA-03)

Class A and B traffic against real providers makes the dataset more realistic. This is allowed **only** when:

- The account belongs to the team, with a spending limit set.
- The provider's terms do not forbid the pattern. Polling your own assistant thread or sending your own prompts is normal API use; nothing is hidden from the provider.
- Rate is limited (at most 1 request per 10 s per emulator).
- Content is inert: no instructions for real attacks, no malware code requested or generated.
- The checklist in section 4 is signed by all three members and shown to the faculty guide.

Real-provider emulation needs a code change (a separate, reviewed `real_endpoints` module). AI agents must not add it without explicit human approval in the task.

## 3. Forbidden (always)

- Downloading, compiling or running real malware samples, including "for realism".
- Generating functional malicious code with an LLM.
- Capturing traffic on college, home or public networks with other users on them.
- TLS interception, certificate pinning bypass, or decrypting anyone's traffic.
- Committing pcaps, anchors, API keys or models to git.
- Publishing raw pcaps.

## 4. Pre-run checklist (copy into `runs/<date>-checklist.md` and sign)

- [ ] Capture is scoped to a consenting lab network or the approved Test 2 NetBird pair.
- [ ] Every target is a reserved test service, an approved demo gateway or a team-owned account (list them): ______
- [ ] Spending limits are set on any real account used.
- [ ] Emulator code is unchanged from the reviewed commit: ______ (hash)
- [ ] No real data is on the lab machines' emulator paths.
- [ ] Clocks are NTP-synced.
- [ ] Capture storage location and deletion date: ______
- [ ] Signed by: ______ ______ ______ Date: ______

## 5. Responsible disclosure

If we find that a real product or provider is especially easy to abuse, we report it privately to the vendor before publishing details.

## 6. Data protection

Released data contains no payloads, prompts or keys, and IPs are pseudonymised (DATA_SPEC section 9). Raw pcaps stay on team machines and are deleted at the end of the project unless all members agree otherwise.
