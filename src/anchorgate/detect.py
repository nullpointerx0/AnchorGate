"""Turn sanitized pcaps into live session predictions and dashboard records.

The live path applies the same session-building and feature functions as
training. Demo-device attribution and observed traffic can differ from local
training data. Anchors are not used for live grouping, features or decisions.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
import socket
import time
from pathlib import Path

from anchorgate.config import DECISION_UNKNOWN, MALICIOUS, Settings
from anchorgate.features.flows import attach_sni, read_packets, build_flows, load_pcaps
from anchorgate.features.sessions import build_sessions
from anchorgate.models import baseline
from anchorgate.store import Store


class Detector:
    # Names the gateway's own sessions among devices' sessions; None means this machine.
    gateway_id: str | None = None
    # The last packet table with its owners, for reports on attribution coverage.
    attributed = None
    _warned = False

    def __init__(self, model_path: str | Path, store: Store, settings: Settings | None = None, proclog: str | None = None, demo_mode: bool = False):
        self.settings = settings or Settings()
        self.bundle = baseline.load(str(model_path))
        self.settings.window_s = float(self.bundle.get("window_s", self.settings.window_s))
        self.store = store
        self.proclog = proclog
        self.demo_mode = demo_mode
        # SNI cache across files: a keep-alive connection's ClientHello may be in an earlier pcap.
        self._sni: dict[str, str] = {}
        if self.settings.session_key == "process":
            print(f"[detect] attribution={self.settings.attribution}", flush=True)

    @property
    def version(self) -> str:
        return self.bundle["version"]

    def process_file(self, path: str | Path) -> dict:
        return self._process_files([Path(path)], [Path(path)])

    def _process_files(self, paths: list[Path], new_paths: list[Path], *, full_rebuild: bool = False) -> dict:
        """Rebuild sessions, classify them and save metadata for the dashboard."""
        started = time.perf_counter()
        packets = load_pcaps(paths, self.settings.tls_ports)
        path = str(new_paths[-1])
        settings = self.settings
        if self.settings.session_key == "process" and not packets.empty:
            import pandas as pd
            from anchorgate.host import attribute_flows, load_proclog, records_for
            if not self.proclog:
                raise ValueError("process detection requires proclog")
            mode = self.settings.attribution
            flows = attribute_flows(build_flows(packets), pd.DataFrame(), load_proclog(self.proclog), mode)
            packets = packets.merge(flows[["flow_key", "pid", "process_name"]], on="flow_key", validate="many_to_one")
            if getattr(self, 'demo_mode', False):
                from anchorgate.host import attribute_device_packets
                stored = self.store.device_records()
                records = records_for(stored, mode)
                if stored and not records and not self._warned:
                    self._warned = True
                    print(f"[detect] warning: no device record was made for {mode} attribution; "
                          "check ANCHORGATE_ATTRIBUTION on the devices", flush=True)
                packets = attribute_device_packets(packets, stored, self.store.devices(),
                                                   self.gateway_id or socket.gethostname(), mode,
                                                   extra_gateways=self.settings.extra_device_gateways)
                endpoints = set(self.settings.ai_endpoints)
                endpoints.update(f"{r['raddr']}:{r['rport']}" for r in records if r['rport'] == 11434)
                settings = replace(self.settings, ai_endpoints=sorted(endpoints))
        self.attributed = packets
        # Reuse the training path's session-building and feature functions;
        # demo attribution and observed traffic can still differ.
        sessions = build_sessions(packets, settings)
        preds = baseline.predict(self.bundle, sessions)
        decisions: Counter = Counter()
        merged = sessions.merge(preds, on="session_id") if not sessions.empty else sessions
        from anchorgate.dashboard_data import explain, group_packets, provider, timeline
        packet_groups = group_packets(packets, settings.window_s)
        records = []
        alerts = []
        covered = set() if full_rebuild else None
        for row in merged.to_dict("records"):
            subset = packet_groups.get(row['session_id'], packets.iloc[0:0])
            rec = {
                "session_id": row["session_id"],
                "client_ip": row["client_ip"],
                "process_name": row.get("process_name", ""),
                "pid": row.get("pid", 0),
                "device_id": row.get("device_id", ""),
                "window_start": row["window_start"],
                "window_end": row["window_end"],
                "decision": row["decision"],
                "top_label": row["top_label"],
                "probabilities": row["probabilities"],
                "prediction_set": row["prediction_set"],
                "outlier_score": row["outlier_score"],
                "model_version": self.version,
                "pcap_file": str(path),
                'provider': provider(subset, settings.extra_device_gateways),
                'packet_timeline': timeline(subset, row['window_start']),
                'explanation': explain(self.bundle, row, row['top_label']) if 'clf' in self.bundle else [],
                'iforest_threshold': self.bundle.get('iforest_threshold'),
            }
            records.append(rec)
            if covered is not None:
                # Use endpoints of packets that actually produced a prediction.
                endpoints = subset[["client_ip", "sni", "server_ip", "server_port"]].drop_duplicates()
                covered.update(
                    (ip, rec["window_start"], rec["window_end"], sni or f"{server_ip}:{port}")
                    for ip, sni, server_ip, port in endpoints.itertuples(index=False, name=None)
                )
            decisions[row["decision"]] += 1
            if row["decision"] in MALICIOUS:
                p = row["probabilities"].get(row["decision"], 0.0)
                alerts.append((rec, "high", f"class {row['decision']} (p={p:.2f}, conformal set={row['prediction_set']})"))
            elif row["decision"] == DECISION_UNKNOWN:
                alerts.append((rec, "low", f"traffic unlike anything in training (outlier score {row['outlier_score']:.3f})"))
        self.store.save_predictions(records, alerts, covered)
        elapsed = time.perf_counter() - started
        for new_path in new_paths:
            self.store.mark_processed(str(new_path), len(merged), elapsed / len(new_paths))
        return {"pcap_path": str(path), "sessions": int(len(merged)), "alerts": len(alerts), "decisions": dict(decisions)}

    def process_new(self, pcap_dir: str | Path, excluded_paths: set[Path] | None = None) -> list[dict]:
        excluded = excluded_paths or set()
        paths = [p for p in sorted(Path(pcap_dir).glob("*.pcap")) if p.resolve() not in excluded]
        new_paths = [p for p in paths if not self.store.is_processed(str(p))]
        if not new_paths:
            return []
        if self.settings.session_key == "process":
            return [self._process_files(paths, new_paths, full_rebuild=True)]
        return [self.process_file(path) for path in new_paths]
