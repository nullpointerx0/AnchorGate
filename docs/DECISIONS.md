# Architecture decision records (ADRs)

Each entry: context, decision, consequences. Add new ones at the bottom; never rewrite old ones (supersede them instead).

## ADR-001: Metadata only, no decryption
- **Context:** the threat lives inside TLS to trusted AI services. Interception would see content but is invasive, breaks certificate pinning and changes the research question.
- **Decision:** use only sizes, directions, timing and SNI.
- **Consequences:** privacy-friendly and deployable; accuracy is limited by what metadata reveals; ECH can remove the SNI, so features must not depend on it.

## ADR-002: Session (client IP x time window) as the unit
- **Context:** single flows look alike whoever makes them; agents and attacks differ in their *sequence* of calls. Clients may reuse one keep-alive connection for many requests.
- **Decision:** classify tumbling windows per client IP, using burst-level features.
- **Consequences:** works with or without connection reuse; needs one actor per IP in the lab for clean labels; NAT in front of the gateway merges devices (documented limitation).

## ADR-003: Anchors as lab-only labels (learning using privileged information)
- **Context:** hand-labeling encrypted traffic is impossible; the lab can log ground truth exactly.
- **Decision:** every lab client writes anchors; labels come only from anchors; detection never sees them.
- **Consequences:** exact labels at no manual cost; real agent frameworks need wrappers (DATA-01).

## ADR-004: Raw AF_PACKET capture instead of tcpdump/libpcap
- **Context:** the same capture should run in slim Docker images and on the Pi, with a custom snap policy (full handshakes, truncated data).
- **Decision:** a small Python capture with rotating pcap files.
- **Consequences:** no extra system packages; Linux only; fine for lab rates; tcpdump can still be used by hand, since the output is standard pcap.

## ADR-005: Conformal abstention and an open-set "unknown"
- **Context:** a wrong accusation of a new benign agent is costly; analysts prefer "not sure".
- **Decision:** split conformal sets (output a class only when the set has exactly one class) plus an isolation-forest outlier check.
- **Consequences:** honest uncertainty with a stated coverage target; the coverage guarantee needs exchangeability, so drift must be measured (E6).

## ADR-006: Docker lab uses DNAT at the gateway, not plain routing
- **Context:** first design: clients set their default route to the gateway, which forwards to the mock server on another Docker network. In testing, Docker 28+ dropped those packets: its raw-table rules drop packets arriving on one bridge that are addressed to a container IP on another bridge (seen as `ip daddr 172.29.0.10 iifname != br-... drop`).
- **Decision:** clients resolve AI hostnames to the gateway's lab IP; the gateway DNATs TCP 443 to the mock server and masquerades. The lab network stays `internal`.
- **Consequences:** no daemon changes needed on team laptops; the captured TLS metadata (sizes, timing, SNI, client IP) is unchanged; the server IP in the Docker captures is the gateway, not the provider. On the Pi, real routing is used. A Docker mode for real internet providers must use routing (no container destination is involved), which is still to be verified (DATA-02).

## ADR-007: One image for all services
- **Context:** three students, limited time, Pi + laptops.
- **Decision:** a single `python:3.12-slim` image runs gateway, API, mock services and clients via `anchorgate <command>`.
- **Consequences:** simple builds and multi-arch; training-only deps (torch) stay out of the image (`requirements/train.txt`).

## ADR-008: Epoch-aligned pcap rotation
- **Context:** detection processes one pcap at a time; a session window spanning two files would be split into two partial sessions.
- **Decision:** rotate files on multiples of `rotate_s` since the epoch; choose windows that divide `rotate_s` (20 s or 60 s with 60 s files).
- **Consequences:** windows never span files; a window longer than the rotation needs buffering (future work with ML-07).

## ADR-009: Chronological splits
- **Context:** neighbouring windows from the same actor are near-duplicates; random splits leak and inflate scores.
- **Decision:** per-class chronological train/calibration/test; generalisation protocols hold out whole frameworks or providers.
- **Consequences:** lower but honest numbers.

## ADR-010: Metadata-only local HTTP capture on Windows
- **Context:** Ollama uses plaintext HTTP and raw payloads must not be saved.
- **Decision:** DLT_NULL loopback capture uses separate TCP 11434 filters with snaplen 38 for IPv4 and 58 for IPv6, ending within the TCP header. Verify frame lengths before using captures. Wi-Fi captures TCP 443 at snaplen 2048 into a temporary raw directory; closed pcaps are sanitized to retain TLS handshakes and otherwise only headers, then raw files are deleted.
- **Consequences:** Some IP options or IPv6 extensions cannot be parsed; verification fails closed. Wi-Fi raw files temporarily contain encrypted traffic. Capture requires consent and extraction excludes raw files.
