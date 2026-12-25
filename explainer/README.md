# AnchorGate explainer

In the Windows checkout with the project environment, run `./scripts/win/explainer.ps1`. It opens the explainer on loopback port 8090. Stop the server with Ctrl+C. If that port is in use, pass `-Port 8091`.

To start manually, run `python scripts/serve_explainer.py` from the repository root, then open `http://127.0.0.1:8090/`. The server uses Python’s standard library and serves only the explainer assets. The page works offline with the included fonts.

Choose a session, then move through the seven steps with the step list or the Back and Next step buttons. In the timeline, choose a burst from the list or click the plot to see its direction, time, packet count and byte total.

## Recording

The 10 December 2026 break-glass recording supplied three windows. The OpenCode process and recording event identify a coding session. The package’s run logs, isolated windows and anchor events identify the Class C emulator and the benign L2 health checks. Anchors are lab event logs used here to confirm which run produced the traffic. The detector never saw the anchors.

`data.json` carries only relative packet times, directions and sizes, selected feature values, and stored model results. The capture retained packet headers only. The three examples are from plain HTTP traffic to a local model. Their original message contents were never recorded. Tree scores, the conformal sets, isolation scores, cutoffs, top reasons and verdicts come from the recorded results and calibration.

To reproduce the export, extract the trusted break-glass ZIP into an ignored directory. Set `PYTHONPATH` to this checkout’s `src` and run `python scripts/export_explainer.py <extracted-recording>` with the existing project environment. Only export from the trusted package because the exporter loads its serialized model. The exporter checks the package and verifies packet selection against the stored timeline. The export is already committed, so presenting the site requires no model or recording files.
