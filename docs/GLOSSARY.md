# Glossary

| Term | Meaning in this project |
|---|---|
| AI channel | Network traffic to an LLM API (OpenAI, Gemini, Hugging Face, Anthropic, OpenRouter...) or an MCP tool server |
| Agent | A program that loops: ask an LLM, call a tool, ask the LLM again with the result |
| MCP | Model Context Protocol, a standard way for agents to call tools; can run over HTTP (visible to us) or stdio (invisible) |
| C2 | Command and control: how malware receives instructions and sends results |
| Class A / B / C | C2 via an LLM API / malware querying an LLM / covert channel inside agent traffic |
| Anchor | A lab-only log line saying exactly which program made which request, when, and its label |
| Learning using privileged information | Training with extra information (anchors) that is not available at test time |
| Metadata | Packet sizes, directions, timing and SNI; never content |
| SNI | Server Name Indication: the hostname sent in clear in the TLS ClientHello |
| ECH | Encrypted Client Hello: hides the SNI; our features must work without it |
| Flow | One TCP connection (`flow_key`) |
| Burst | Consecutive packets in one direction with gaps < 0.25 s; up-bursts ≈ requests, down-bursts ≈ responses |
| Session | All TLS packets from one client IP in one time window (default 60 s); the unit we classify |
| Window | Fixed time slot `[k*W, (k+1)*W)` |
| Beacon | Regular "phone home" traffic from malware; classic detectors look for regular timing |
| RITA | Open-source beacon detector, used as a baseline |
| Conformal prediction | Method that turns probabilities into prediction sets with a target coverage (e.g. 90%) |
| Undecided | Decision when the conformal set has 0 or 2+ classes |
| Unknown | Decision when the open-set check says the session is unlike anything in training |
| Open-set | Recognising inputs from classes never seen in training |
| Adversarial ladder | Increasingly capable evasive attackers: timing mimic, structure mimic, chaff, learned evader |
| Gateway | The box all lab traffic passes through (Docker container or Raspberry Pi) |
| Model bundle | The joblib dict with classifier, conformal threshold, open-set model and metadata (API section 1.5) |
| Mock services | Offline TLS stand-ins for an LLM API, an MCP server and an upload host (`*.test` names) |
