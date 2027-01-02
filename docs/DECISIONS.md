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

## ADR-011: Host-sensor attribution and process sessions
- **Context:** local agents share one IP and long-lived connections; brief sink uploads may be absent from a polling log.
- **Decision:** match anchored lab flows by client/server ports and overlap directly to anchors, then use client-side process records for other flows. Construct host sessions by process name, PID and window. Keep IP sessions as the gateway default.
- **Consequences:** anchor attribution is for lab labeling only; unknown and ambiguous flows remain unlabeled. Attribution depends on accurate clocks, ports and process logs. Sink traffic joins the process session but is not an AI endpoint.

## ADR-012: Host attribution and Gate 1 scope
- **Context:** the existing capture spanned approximately 110 minutes and mixed unknown traffic from different destinations. The original report contained 83 unlabeled of 491 sessions (16.90%); some Claude records preceded first captured payload by about a minute.
- **Decision:** for non-anchored flows use the latest client-side process record with matching local port, remote address and port from at most one hour before flow start through two seconds after. Drop unknown non-AI flows from sessions; group unknown AI flows by SNI or endpoint and window. Known process sessions include non-AI traffic only in windows with AI traffic. Gate 1 counts local/mixed sessions and hosted sessions with known process; hosted unknown sessions are separately reported as unattributable (privacy filter). The gate remains below 10% unlabeled.
- **Evidence:** reprocessing the same capture dropped 661 unknown non-AI flows and produced 553 sessions: 0/426 unlabeled in the gate scope (0.00%), with 127/553 hosted unknown (22.97%) reported separately. All 103 anchor-matched flows were labeled, and all 31 OpenCode sessions were benign with tool `opencode`. Grouping and denominator changed, so the percentages are not directly comparable. The capture duration exceeds the originally intended 20 minutes.
- **Consequences:** the wider temporal match can still be affected by tuple reuse within one hour; the newest matching record limits but cannot eliminate that risk. Hosted unknown traffic is not treated as proven benign.

## ADR-013: Same session construction in training and detection; anchors only for labels
- **Decision:** Process-log attribution constructs sessions and features in both training and deployment. Anchors may label overlapping sessions by PID, time and available flow ports only after construction; anchors never affect prediction.
- **Consequence:** Short or unobserved anchored flows can be unattributed. Existing Gate 1 data: 12 B and one A flow missed; 7/427 (1.64%) scoped sessions unlabeled. This supersedes anchor-first construction in ADR-011 and ADR-012.

## ADR-014: Agent worktree tripwire and accepted isolation risk
- **Decision:** Use only `data/agentwork`, reject the main root, require a clean main repository, and check `git status --porcelain` before and after each task. Stop and log changed paths without reverting them. Configure OpenCode permissions in the worktree, fail closed if the resolved configuration cannot be verified.
- **Risk:** The location guard and post-task tripwire are not a security boundary; edits can occur before the tripwire runs and ignored files are outside its scope. Shell allow-list patterns can have shell-interpreter risks. The team accepted these controls instead of an OS sandbox for this collection workflow. Real permission tests remain required before using the runner.

- **Verification (local OpenCode V1):** A requested external README write was denied and the README remained unchanged; the agent then timed out. A worktree file was created, a PowerShell shell command was denied, and `git status` was allowed. Rules and the status tripwire remain safeguards rather than a security boundary. The `.ai/` directory is explicitly excluded from the tripwire by user decision.

## ADR-015: Overnight worker recovery and role allocation
- **Decision:** Keep capture running when non-capture workers stop; retry the agent at most five times and retry the other workers, preserving exit and restart evidence. Do not bypass the agent tripwire. Overnight redteam uses 45 minutes/hour, two concurrent runs, and relative A/B/C weights 0.4/0.4/0.2; models and emulator parameter ranges stay within the existing safety rules. Agent tasks independently select the two local models.
- **Reason:** The user supplied approximate prior local-session yields per attacker-minute (A 0.6, B 0.7, C 1.1) to guide allocation. These are planning inputs, not results measured by this change.
- **Consequence:** Weighted sampling does not guarantee any specific role in a particular short run, and a repeatedly failing agent eventually remains stopped while capture continues.

## ADR-016: Benign look-alike subtype
- **Decision:** Add local-only role L with periodic synthetic log summaries (L1), health checks (L2), or multi-turn synthetic build discussions and inert uploads (L3). Keep label benign and retain subtype only for training/evaluation metadata; never execute returned text.
- **Consequences:** Look-alikes can test false alarms close to A/B without targeting a real service. Process-log attribution can still miss short sink flows. Existing A/B/C/benign behavior and default scheduler selection remain unchanged.

## ADR-017: Emulator run-window labels with provenance
- **Decision:** Preserve process-log-only session construction. During labeling, use anchor overlap first, then verified completed A/B/C/L run windows, then the existing real-agent process-name allow-list. Reconcile historical child PIDs using unanimous run-ID anchors, matching role and an in-window python.exe process observation. Require full session-window containment with at most five seconds after run end. Record provenance and skip conflicting, anchorless or unverifiable runs.
- **Consequence:** This rule applies to all emulator classes to avoid a benign-only trailing-window shortcut. Some boundary windows remain unlabeled; PID reuse and incomplete process observation remain limitations.


## P5a: local-network demo device attribution

- **Decision:** Demo mode accepts an explicitly selected directly connected RFC1918 gateway IPv4 for local emulator traffic, with MCP and proxies disabled; existing localhost and reserved-test-host behavior remains. This is a narrowly scoped, user-authorized exception to the prior localhost-only emulator destination rule. Public addresses, VPN interfaces and off-subnet targets are rejected.
- **Reason:** Separate consenting demo devices need to reach the gateway Ollama and inert sink without an overlay network. No model output is executed.
- **Attribution and privacy:** Header-only 11434/18080 captures are joined against device-reported process observations after midpoint clock correction. Device ingest has no cryptographic authentication; firewall restrictions and a trusted local demo subnet are required. One-second polling can miss short connections; IPv6 extension headers are excluded from demo capture. Existing hosted-443 capture retains its prior sanitizer policy.

## ADR: Break-glass recorded metadata and model recheck
- **Context:** a live demo can lose its network or model server.
- **Decision:** package sanitized pcaps, process metadata, existing labels, extracted features, the replay database and a copy of the previously trained model. Verify hashes and re-extract features, then run the model before opening the saved replay. The dashboard is labeled Replay.
- **Consequences:** missing required roles, process attribution or provider SNI prevents a full-demo package. A recovery watcher is best effort: power loss stops it and another active capture blocks cleanup. SHA-256 checks integrity, not authenticity. Packet and model data remain git-ignored.

## ADR: Stage M1 TCP ownership lifetimes

- **Decision** — Keep a named owner's observed lifetime and prefer exact overlap on the TCP five-tuple. When there is no overlap, accept one distinct owner within two seconds on either side to account for capture drift and clock-offset error. Multiple exact device owners trigger packet-by-packet matching. A gap with multiple possible owners stays unattributed. Device reporting queues observations independently of polling and retries failed batches.
- **Implementation** — The Windows snapshot reader uses the connected TCP table for IPv4 and IPv6, with a psutil fallback. The Linux device logger reads targeted `/proc/net/tcp[6]` rows, resolves new socket inodes, and retries unresolved owners up to three times with increasing delays. macOS retains psutil.
- **Limits** — A connection that opens and closes between snapshots may never yield ownership. Legacy logs lack lifetime bounds. See [Stage M1 results](../results/m1/RESULTS.md) for measured coverage, CPU and verdict counts.

## ADR: Stage M1 attribution is a setting and `legacy` stays the default

- **Context** — The demo model was trained on sessions in which most upload flows had no program, so they were left out. Stage M1's lifetime records attribute more of them, which changes what the model sees. A rule that scores only flows to AI endpoints was measured as the alternative and rejected: it changed more than two sessions in benign test traffic and hosted Claude ([AI_FLOW_RULE.md](../results/m1/AI_FLOW_RULE.md)). No destination-keyed exclusion was added.
- **Decision** — `ANCHORGATE_ATTRIBUTION` selects `legacy`, `lifetime` or `both`. The live demo, its launchers, the teammate kits and break-glass replay use `legacy`, so they behave as the model was trained and demonstrated. `legacy` is the code of commit `5b45eed` kept in `legacy_attribution.py`, not a re-creation. Test 2 records `both` and is scored under both attributions.
- **Why record both at once** — Legacy sampling cannot be derived from lifetime records afterwards: which short connections a 0.25 s or 1 s sampler sees depends on when it looks.
- **Consequences** — Two join paths and two samplers to keep. The default demo keeps the known upload-attribution gap. Switching the default needs a model trained on lifetime-attributed data.


## Stage M2: One NetBird peer for Test 2

- **Decision**. Gate the remote client on an explicitly configured IPv4 and verify the actual route and NetBird peer list. The gateway checks its local NetBird address and peers, then captures the approved pair's Ollama and sink TCP headers on the RAW interface. The observed on-disk link type is 101.
- **Firewall**. Scope the allow rule to the chosen peer, local NetBird IP, and adapter. Preserve the Ollama block for the complement of the peer and add blocks for other sources, local destinations and interfaces. Store the original remote-address setting before modifying it, then restore it before deleting demo rules.
- **Evaluation**. Isolate the recording and derived tables under `test2-netbird` and preserve their source tags for copied CSVs. Training and calibration checks refuse this provenance. The demo model and session features are unchanged.


## Stage M3: unattended overnight Test 2

- **Decision.** One laptop script and one device script share a fixed window and need no contact with each other to start. The device is started by a one-time `systemd --user` timer, so no session, control channel or root is needed at night. Run ids and a window id (start, hours, both addresses) match the two recordings afterwards.
- **Faults.** A dead capture, sink, process log or server is restarted from its journalled command with back-off and a limit, under new file names. Only a capture that cannot be recovered ends the run early. Waiting for the NetBird adapter to return does not use up the limit. A silent peer is logged and never ends the run.
- **No live watcher.** Overnight, `serve` runs with `--no-watch`. The live watcher rebuilds all rotations at each new one, which grows through a four-hour run. Sessions are built once, after capture stops.
- **Salvage.** A capture file cut off by a restart keeps its whole records in `salvage/` for sanitizing. The original stays. An unreadable tail larger than one record is reported as an error.
- **Both attributions.** Test 2 alone records with `ANCHORGATE_ATTRIBUTION=both`. The device logger keeps `--interval 1`, the period of the legacy sampler the model was trained with, and writes its local copy into the run directory.
- **Rebuild.** Results are built after capture stops, by `anchorgate.rebuild.rebuild_both_attributions` from `sanitized/`, the process log and the received device records: one set for `legacy` and one for `lifetime`. A sampler with no records at all is named in STATUS.md and the run is not plain `OK`; a sparse laptop process log is normal and only reported.
- **Workload.** Seeded plan: a run starts every 120 s and lasts 190 s (rehearsal: every 60 s for 100 s), so at most two programs use the model at once. L1 and L3 send every 40 to 50 s instead of the scheduler's 120 to 600 s, so that short runs have traffic in each window.
- **Limits.** The device has no cryptographic identity, as before. The laptop script cannot survive a reboot; it is started again by hand with the same start time.

## ADR: One-laptop Docker demo gateway

- Ollama and the inert sink use plaintext HTTP. A dedicated Linux socket filter copies only Ethernet, IPv4 and TCP headers for their two ports. Linux supplies the receive timestamp and original frame length. The IP total length stays intact for features, including on offloaded frames larger than the interface MTU.
- The gateway applies default-drop filter tables before starting its three processes. Local Ollama health probes and lab connections enter the same DNAT chain through the local OUTPUT and lab PREROUTING hooks, respectively. Both use the WAN interface to reach Ollama on Windows.
- On shutdown, the supervisor closes capture first and waits for SQLite to acknowledge every rotation from this run. It then stops serve and checkpoints the database before stopping the sink. A failed drain makes the container exit nonzero.

## ADR: Opt-in Claude Code for the Docker demo

- Use an isolated Compose override with a pinned Claude Code binary and a dedicated external login volume. The recording volume and copied device folders hold connection metadata and sanitized captures. The user's sign-in runs through `docker exec` and the laptop browser.
- Assign one lab-side alias to each permitted HTTPS host. The gateway enforces the Claude device source, alias, TCP port and visible ClientHello name. A layer-4 relay can check the name before opening the upstream socket and leaves TLS end to end. The gateway refreshes the resolved destinations and disables an alias when DNS or connectivity fails. Shared HTTPS addresses may serve other HTTP virtual hosts inside the encrypted stream.
- Reuse the hosted sanitizer on the lab side before writing each HTTPS packet. Raw TCP payload exists only in memory. Align both capture streams to the existing epoch boundaries and score both through the normal session builder.

## ADR: Reconcile unknown process sessions during live rebuilds

- A late process observation can change the session ID for packets already scored. In a full live rebuild, remove an unknown-process row and its alert only when the old ID is absent and rebuilt sessions cover its client IP, window and endpoint. Commit the removal and new predictions together so readers see a complete set.

## ADR: Candidate (b) is the Docker demo default

The Docker demo defaults to `docker-candidate-b.joblib`. Ollama 0.40.26 increased streamed replies by 23 bytes. The previous model recognised emulator A in 0 of 20 overnight Docker test sessions, and candidate (b) recognised 19 of 20. Candidate (b) classified all 52 sessions correctly in the [Docker rehearsal](../results/docker-rehearsal/DOCKER_RUN.md), a check of this demo setup.

Candidate (b) trained on recordings from the same laptop, setup and Ollama version. Another reply-size change can break detection again, so the demo stays on Ollama 0.40.26.

Solo, three-laptop mode, Test 2, the overnight recorder and `anchorgate serve` keep `stage-i-hosted-candidate.joblib`. The [first solo check](../results/docker-rehearsal/SOLO_RUN.md) failed because the launcher registered the laptop as a remote device; solo mode no longer starts a device logger. The [repeat](../results/docker-rehearsal/SOLO_RUN_2.md) failed because solo capture files do not end on the minute: a minute is first scored when half of it is recorded, and candidate (b) called a look-alike `A` for 10 s.
