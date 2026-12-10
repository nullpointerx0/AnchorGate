# Break-glass recording and replay

Use this if live capture, Ollama, the hotspot or the network fails. It is a recording of metadata from your own consenting demo, not a new live capture. Keep the package private: it includes network addresses, process names and TLS ClientHello metadata. It does not include raw pcaps. Checksums detect accidental changes, not malicious replacement of both files and checksums. Use only packages you trust: a joblib model can execute code when loaded.

## Record tonight

Join home Wi-Fi with the built-in adapter. Have Ollama running with the qwen3:4b model and OpenCode ready; close any earlier capture. At the repository root:

```powershell
.\scripts\win\record-break-glass.ps1 -InterfaceAlias 'Wi-Fi'
```

The script aligns each stage to a new 60-second window. It runs the same qwen3:4b OpenCode configuration as teammate A, prompts for a manual Codex task and then a manual Claude task, then runs A, B, C and L2. At each `RUN ... NOW`, complete that task in another terminal and press Enter in the recording window. Tasks lasting over one window are reported; model latency and manual tasks cannot be forced to fit. The process can take around 20 minutes or longer depending on the manual tasks.

Afterward it stops capture, sanitizes, checks that raw is empty, verifies pcaps, builds features, labels and the replay database, checks the model predates the recording, creates checksums and writes `dist/break-glass-<date>.zip`. The checksum list covers every other package file; it cannot hash itself. It refuses to overwrite an existing package. Finalization requires labeled A/B/C/L2, OpenCode/Codex/Claude process observations and both hosted provider SNIs; a privacy-filter miss is reported as incomplete rather than silently filled in. Review the printed label counts, window warnings, file path and size. If the process fails or raw files remain, retain them for inspection and do not distribute the incomplete folder.

Sanitization deletes a source raw rotation only after its sanitized copy is successfully written. Normal stop, Ctrl+C and detected child failure use the capture supervisor's final cleanup. A separate recovery watcher attempts cleanup if that supervisor dies; it refuses to touch raw files if another capture is running. A machine power loss stops the watcher too, so recovery runs at the next capture startup. `demo-check.ps1` warns when raw files remain.

## Use if live fails

Switch Wi-Fi off, stop Ollama and capture, then run:

```powershell
.\scripts\win\break-glass.ps1 -Package 'dist\break-glass-<date>.zip'
```

The script checks checksums and captured payload limits, re-extracts features and compares them with the package, runs the copied model and prints each decision and its top reasons. It then opens the recorded session database with a visible **REPLAY** badge. The model is re-run for the printed table; the dashboard shows the predictions saved when the package was created. The recording can be slower than three minutes on a very large capture; measure it once tonight.

Say: “This is traffic we recorded last night with the same system; the model is running on it live now.” Do not present it as new live traffic. Synthetic self-tests demonstrate the pipeline only and are not evidence of detection quality.

New recordings use the Stage I demo candidate; the model must predate each recording. Stage I training uses fixed P4 inputs and a separate bounded hosted capture; it does not read `data/break-glass/`. Existing packages continue to replay with their own copied model. The manifest records the model hash and training timestamp. Do not retrain it on the recording before presenting it as unseen.
