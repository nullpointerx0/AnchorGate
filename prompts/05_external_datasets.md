# Prompt 05: External dataset import (benign only)

Status: **DRAFT** (depends on which subsets Teammate 2 downloads and their licenses) | Phase: P3 Data and live system 

## PROMPT

```
Read AGENTS.md, CLAUDE.md, docs/WEEK_PLAN.md (Data design), docs/DATA_SPEC.md first.
External data is BENIGN ONLY and must go through our own pipeline.

Tasks:
1. `anchorgate import-external --name ant --pcap-dir <dir> --out data/external/ant_sessions.csv`:
   runs our extract on every pcap, sets source=<name>, label=benign, tool=<agent config from
   the file path or dataset metadata if available>, endpoint_kind from SNI/ports.
   The dataset's own server port may differ (e.g. local inference on a non-443 port): accept a
   `--ai-endpoints host:port,...` override.
2. Keep the dataset's per-run identifier (from the file name) in a `run_id` column so whole runs can
   be held out together.
3. ANT runs whose scenario is "cybersecurity abuse" get `subset=abuse` and are excluded from training
   by default (evaluated separately).
4. `anchorgate merge --inputs a.csv b.csv ... --out data/train_pool.csv` with a check that columns
   match and a summary per source/label/tool.
5. Document every external source (name, URL, license as stated by its page, subset used, size)
   in docs/DATASETS.md. Leave the license field "UNVERIFIED" if the page does not state it.
6. Tests with a tiny synthetic external pcap.

Done when: pytest passes; importing the downloaded subsets prints session counts per source and tool.
Reply with: files changed, pytest output, the import and merge summaries.
```
