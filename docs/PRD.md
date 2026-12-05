# Product Requirements Document: AnchorGate

| | |
|---|---|
| Project | AnchorGate: Detecting Malicious Use of AI Channels in Encrypted Traffic |
| Context | RVCE AIML Experiential Learning, 3 students, 14 weeks |
| Hardware | Team laptops (no large GPU), one Raspberry Pi 4/5 |
| Target outcome | Working Pi gateway, open labeled dataset, conference paper |
| Status | Phase 1 (proposal approved for presentation); starter code in this repo |

## 1. Problem

AI channels (LLM APIs such as OpenAI, Gemini or Hugging Face, and MCP tool servers) are now normal, trusted destinations on most networks. Attackers have started to hide inside them:

- **SesameOp** (Microsoft Incident Response, Nov 2025): a backdoor used the OpenAI Assistants API as its command-and-control channel.
- **PROMPTSTEAL / LameHug** (CERT-UA, July 2025): malware attributed to APT28 queried the Qwen model through the Hugging Face API to generate its commands.
- **PROMPTFLUX** (Google GTIG, Nov 2025): malware that asks Gemini to rewrite its own code.
- **Covert channels in agent traffic:** demonstrated by researchers (Janjusevic et al., arXiv 2511.15998).

Existing defenses miss this:

- Firewalls and proxies allow the destination, because it is a trusted AI service.
- Classic beacon detectors assume regular timing. Real agents are irregular, so RITA scores agent traffic 0.0 (Sohail, IEEE ICNP NIPA workshop 2026, arXiv 2609.19091).
- Host-based defenses need software on every machine and access to the AI account.
- MCP content defenses (AegisMCP, MCPShield) need decrypted traffic or a proxy inside the agent.

**Problem statement:** organisations cannot tell legitimate AI agent traffic from malware abusing the same AI services, because the traffic is encrypted and goes to trusted destinations, and current tools either cannot see it or are built for regular beacons.

## 2. Goals

| ID | Goal | Measured by |
|---|---|---|
| G1 | Classify sessions as benign, A, B or C from encrypted metadata only | Per-class F1 on the anchor-withheld test set (docs/EVALUATION.md E1) |
| G2 | Beat today's tools | Higher F1 than RITA and LightGBM baselines (E1, E2) |
| G3 | Not blame unknown agents | Open-set "unknown" rate on held-out frameworks (E4); false-alarm rate on benign traffic |
| G4 | Admit doubt honestly | Conformal coverage within ±3 points of the target (E5) |
| G5 | Show where it breaks | Detection rate at each adversarial ladder step (E3) |
| G6 | Run at a real gateway | Pi latency per 60 s window and memory use (E7) |
| G7 | Release a labeled dataset | Dataset card + anonymised session/flow tables |

## 3. Non-goals

- Decrypting or inspecting content (no TLS interception).
- Blocking traffic. AnchorGate alerts; enforcement is out of scope (possible future work).
- Detecting attacks that never touch the network (MCP over stdio, purely local LLMs with no traffic).
- Replacing endpoint security, firewalls or SIEM. AnchorGate adds a layer alongside them.
- Using or writing real malware.

## 4. Users

| User | Need |
|---|---|
| Security analyst / SOC | Clear alerts with device, time, class and reason, readable in a SIEM |
| Network admin | A small box to drop into a network with simple setup |
| Researchers (us, reviewers) | Reproducible dataset, baselines and evaluation |
| Faculty evaluators | Evidence of real ML, real novelty and honest limits |

## 5. User stories

1. As an analyst, I get an alert when a device's AI traffic looks like C2, LLM-querying malware or a covert channel, with the reason.
2. As an analyst, I see "undecided" instead of a wrong guess when the evidence is weak.
3. As an analyst, I see "unknown" when an agent unlike anything in training appears, instead of a false accusation.
4. As an admin, I can query alerts over a REST API and export them as JSON lines to a SIEM.
5. As a researcher, I can regenerate the labeled dataset from lab runs with one command.
6. As a researcher, I can run every baseline and evaluation protocol from scripts.

## 6. Functional requirements

| ID | Requirement | Priority |
|---|---|---|
| F1 | Capture packets on the lab interface into rotating pcaps, keeping handshakes and truncating payloads | Must |
| F2 | Extract the SNI from the TLS ClientHello | Must |
| F3 | Build flow and session tables with the features in DATA_SPEC | Must |
| F4 | Generate benign agent traffic with 3+ real agent frameworks | Must |
| F5 | Generate safe emulations of classes A, B and C | Must |
| F6 | Write anchor logs for every lab request and join them to traffic | Must |
| F7 | Train baselines (beacon heuristic, RITA, LightGBM) | Must |
| F8 | Train the deep models (flow encoder, session model, timing GMM) | Must |
| F9 | Conformal abstention and open-set "unknown" | Must |
| F10 | Adversarial ladder (timing mimic, structure mimic, chaff, learned evader) | Must |
| F11 | REST API for status, alerts, sessions and SIEM export | Must |
| F12 | ONNX export and inference on the Pi | Should |
| F13 | Simple web dashboard | Could |
| F14 | Local vs hosted LLM comparison (Ollama vs cloud) | Should |

## 7. Non-functional requirements

| ID | Requirement |
|---|---|
| N1 | Metadata only. Payloads are never decrypted or stored beyond the TLS handshake. |
| N2 | Processing a 60 s window on the Pi stays within the window length (real time). |
| N3 | Gateway image runs on arm64 with no GPU. |
| N4 | Every number in the paper is reproducible from scripts in this repo. |
| N5 | Lab traffic only; no capture of non-consenting users (EMULATION_AND_ETHICS). |
| N6 | No secrets in git. |

## 8. Success criteria (for the course and the paper)

- **Week 5 gate:** a labeled dataset exists with all four classes from real agent frameworks, and anchor matching purity is at least 0.95.
- **Week 7 gate:** at least one learned model beats both RITA and LightGBM on macro-F1 under the anchor-withheld test. If not, fall back to the simpler model and make the dataset and benchmark the main contribution.
- **Final:** all evaluation protocols E1 to E7 are run and reported, including failures.

We do not commit to specific accuracy numbers in advance. Targets are set after the week 5 dataset exists.

## 9. Risks (summary; details in ARCHITECTURE section 9)

| Risk | Mitigation |
|---|---|
| Labeled data too small or too clean | Multiple frameworks, providers and tasks; leave-one-out tests |
| Deep model does not beat LightGBM | Week 7 gate and fallback contribution |
| API routers that terminate TLS hide the real destination | Documented limitation; router SNIs treated as AI channels |
| ECH hides the SNI | Features work without SNI; SNI is a helper, not required |
| Very sparse C2 (one poll per hour) | Longer windows for class A; documented limitation |

## 10. Release plan

| Milestone | Week | Deliverable |
|---|---|---|
| M1 | 2 | Docker lab and pipeline running (this starter) |
| M2 | 5 | Real-agent dataset v1 + baselines (gate 1) |
| M3 | 7 | Deep models vs baselines (gate 2) |
| M4 | 10 | Adversarial ladder + generalisation tests |
| M5 | 12 | Pi deployment + ONNX + API |
| M6 | 14 | Paper draft, dataset release, final demo |
