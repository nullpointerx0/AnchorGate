"""Deploy-time detection: pcap -> sessions -> predictions -> alerts. No anchors used."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from anchorgate.config import DECISION_UNKNOWN, MALICIOUS, Settings
from anchorgate.features.flows import attach_sni, read_packets
from anchorgate.features.sessions import build_sessions
from anchorgate.models import baseline
from anchorgate.store import Store


class Detector:
    def __init__(self, model_path: str | Path, store: Store, settings: Settings | None = None):
        self.settings = settings or Settings()
        self.bundle = baseline.load(str(model_path))
        self.settings.window_s = float(self.bundle.get("window_s", self.settings.window_s))
        self.store = store
        # SNI cache across files: a keep-alive connection's ClientHello may be in an earlier pcap.
        self._sni: dict[str, str] = {}

    @property
    def version(self) -> str:
        return self.bundle["version"]

    def process_file(self, path: str | Path) -> dict:
        packets, sni = read_packets(path, self.settings.tls_ports)
        self._sni.update(sni)
        packets = attach_sni(packets, self._sni)
        sessions = build_sessions(packets, self.settings)
        preds = baseline.predict(self.bundle, sessions)
        decisions: Counter = Counter()
        n_alerts = 0
        merged = sessions.merge(preds, on="session_id") if not sessions.empty else sessions
        for row in merged.to_dict("records"):
            rec = {
                "session_id": row["session_id"],
                "client_ip": row["client_ip"],
                "window_start": row["window_start"],
                "window_end": row["window_end"],
                "decision": row["decision"],
                "top_label": row["top_label"],
                "probabilities": row["probabilities"],
                "prediction_set": row["prediction_set"],
                "outlier_score": row["outlier_score"],
                "model_version": self.version,
                "pcap_file": str(path),
            }
            self.store.upsert_session(rec)
            decisions[row["decision"]] += 1
            if row["decision"] in MALICIOUS:
                p = row["probabilities"].get(row["decision"], 0.0)
                self.store.add_alert(rec, "high", f"class {row['decision']} (p={p:.2f}, conformal set={row['prediction_set']})")
                n_alerts += 1
            elif row["decision"] == DECISION_UNKNOWN:
                self.store.add_alert(rec, "low", f"traffic unlike anything in training (outlier score {row['outlier_score']:.3f})")
                n_alerts += 1
        self.store.mark_processed(str(path), len(merged))
        return {"pcap_path": str(path), "sessions": int(len(merged)), "alerts": n_alerts, "decisions": dict(decisions)}

    def process_new(self, pcap_dir: str | Path) -> list[dict]:
        results = []
        for p in sorted(Path(pcap_dir).glob("*.pcap")):
            if not self.store.is_processed(str(p)):
                results.append(self.process_file(p))
        return results
