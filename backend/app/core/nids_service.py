from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import random
from tempfile import NamedTemporaryFile
from typing import Any

import joblib
from sklearn.ensemble import RandomForestClassifier

from .schemas import Alert, AlertStatusUpdate, FeedbackRequest, SimulateRequest, SuricataIngestRequest, TrafficSample, Incident, IncidentResolution
from .feature_engineering import NSLKDDFeatureEngineer
from .alert_lifecycle import AlertLifecycleManager


ROOT = Path(__file__).resolve().parents[3]
MODEL_PATH = ROOT / "data" / "models" / "rf_alert_filter.joblib"


class NIDSService:
    def __init__(self) -> None:
        self.alerts: list[Alert] = []
        self.samples: dict[int, TrafficSample] = {}
        self.incidents: dict[str, Incident] = {}
        self.next_id = 1

        # Initialize feature engineering pipeline
        self.feature_engineer = NSLKDDFeatureEngineer()
        
        # Initialize alert lifecycle manager
        self.lifecycle_manager = AlertLifecycleManager()
        
        # Try to load NSL-KDD trained model first, fallback to seed data
        if self.feature_engineer.load_model():
            self.model = self.feature_engineer.model
            self.scaler = self.feature_engineer.scaler
            self.feature_selector = self.feature_engineer.feature_selector
            self.use_nsl_kdd_model = True
        else:
            # Fallback to original seed data approach
            self.model = RandomForestClassifier(
                n_estimators=150,
                random_state=42,
                class_weight="balanced",
            )
            self.train_x, self.train_y = self._seed_data()
            self._load_or_train_model()
            self.use_nsl_kdd_model = False

    def _seed_data(self) -> tuple[list[list[float]], list[int]]:
        benign = [
            [80, 443, 0, 0, 55],
            [120, 80, 0, 0, 45],
            [200, 53, 0, 0, 20],
            [250, 22, 0, 0, 8],
            [1300, 443, 0, 0, 75],
            [180, 25, 0, 0, 15],
        ]
        attack = [
            [72, 3389, 1, 7, 850],
            [88, 23, 1, 6, 700],
            [94, 445, 1, 8, 780],
            [105, 21, 1, 9, 550],
            [110, 22, 1, 5, 930],
            [99, 8080, 1, 7, 1000],
        ]
        return benign + attack, [0] * len(benign) + [1] * len(attack)

    def _vectorize(self, sample: TrafficSample) -> list[float]:
        return [
            float(sample.packet_size),
            float(sample.dst_port),
            float(sample.syn_flag),
            float(sample.failed_logins),
            float(sample.connection_rate),
        ]

    def _predict_with_model(self, vector: list[float]) -> float:
        """Make prediction using either NSL-KDD model or fallback model."""
        if self.use_nsl_kdd_model:
            # Use NSL-KDD trained model with proper feature mapping
            prediction, confidence = self.feature_engineer.predict_traffic_sample(vector)
            return confidence
        else:
            # Use original seed data model
            ml_score = float(self.model.predict_proba([vector])[0][1])
            return ml_score

    @staticmethod
    def _signature_score(sample: TrafficSample) -> tuple[float, str]:
        score = 0.0
        reasons: list[str] = []
        risky_ports = {21, 23, 445, 3389}

        if sample.dst_port in risky_ports and sample.syn_flag == 1:
            score += 0.35
            reasons.append(f"risky_port_{sample.dst_port}")
        if sample.failed_logins >= 5:
            score += 0.30
            reasons.append("bruteforce_pattern")
        if sample.connection_rate >= 700:
            score += 0.25
            reasons.append("high_connection_rate")
        # Add scoring for common attack ports regardless of SYN flag
        if sample.dst_port in risky_ports:
            score += 0.15
            reasons.append(f"risky_service_{sample.dst_port}")

        return min(score, 0.95), ",".join(reasons) if reasons else "no_signature_hit"

    @staticmethod
    def _human_reason(sample: TrafficSample, sig_reason: str, ml_score: float, use_nsl_kdd_model: bool) -> str:
        """Convert model/signature output into analyst-friendly explanation."""
        parts: list[str] = []
        signatures = [s.strip() for s in sig_reason.split(",") if s.strip() and s.strip() != "no_signature_hit"]

        for item in signatures:
            if item.startswith("risky_port_"):
                port = item.replace("risky_port_", "")
                parts.append(f"Detected SYN traffic targeting high-risk port {port}.")
            elif item.startswith("risky_service_"):
                port = item.replace("risky_service_", "")
                parts.append(f"Connection involves commonly abused service port {port}.")
            elif item == "bruteforce_pattern":
                parts.append("Multiple failed authentication attempts suggest brute-force behavior.")
            elif item == "high_connection_rate":
                parts.append("Connection rate is unusually high for normal user traffic.")

        if not parts:
            parts.append("Traffic pattern appears atypical based on model analysis.")

        model_name = "NSL-KDD model" if use_nsl_kdd_model else "seed model"
        parts.append(f"{model_name} confidence score: {ml_score:.2f}.")
        return " ".join(parts)

    def _load_or_train_model(self) -> None:
        if MODEL_PATH.exists():
            self.model = joblib.load(MODEL_PATH)
            return
        self.model.fit(self.train_x, self.train_y)
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)

    def _save_model(self) -> None:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)

    @staticmethod
    def _severity(hybrid_score: float) -> str:
        if hybrid_score >= 0.9:
            return "critical"
        if hybrid_score >= 0.75:
            return "high"
        if hybrid_score >= 0.5:
            return "medium"
        return "low"

    def analyze(
        self,
        sample: TrafficSample,
        *,
        source_ip_override: str | None = None,
        destination_ip_override: str | None = None,
    ) -> Alert:
        vector = self._vectorize(sample)
        ml_score = self._predict_with_model(vector)
        sig_score, sig_reason = self._signature_score(sample)
        hybrid_score = min(1.0, 0.7 * ml_score + 0.3 * sig_score)

        if hybrid_score >= 0.75:
            label = "attack"
        elif hybrid_score >= 0.45:
            label = "suspicious"
        else:
            label = "benign"

        alert = Alert(
            id=self.next_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_ip=source_ip_override or "10.10.0.10",
            destination_ip=destination_ip_override
            or f"10.10.1.{(sample.dst_port % 200) + 1}",
            classification=label,  # type: ignore[arg-type]
            severity=self._severity(hybrid_score),  # type: ignore[arg-type]
            confidence=round(hybrid_score, 3),
            reason=self._human_reason(sample, sig_reason, ml_score, self.use_nsl_kdd_model),
        )
        
        # Process alert through lifecycle management
        processed_alert, incident = self.lifecycle_manager.process_alert(alert)
        
        if processed_alert:
            # Add incident ID if correlated
            if incident:
                processed_alert.incident_id = incident.id
                # Update incident in storage
                self.incidents[incident.id] = Incident(
                    id=incident.id,
                    source_ip=incident.source_ip,
                    start_time=incident.start_time.isoformat(),
                    last_update=incident.last_update.isoformat(),
                    alert_count=incident.alert_count,
                    severity_score=incident.severity_score,
                    attack_types=list(incident.attack_types),
                    target_ips=list(incident.target_ips),
                    status=incident.status
                )
            
            # Store alert and sample
            self.alerts.insert(0, processed_alert)
            self.samples[processed_alert.id] = sample
            self.next_id += 1
            return processed_alert
        
        return None  # Alert was deduplicated

    def apply_feedback(self, payload: FeedbackRequest) -> dict[str, str]:
        for alert in self.alerts:
            if alert.id == payload.alert_id:
                alert.feedback = payload.label
                if payload.label == "true_positive":
                    alert.status = "confirmed"
                else:
                    alert.status = "false_positive"
                sample = self.samples.get(alert.id)
                if sample:
                    self.train_x.append(self._vectorize(sample))
                    self.train_y.append(1 if payload.label == "true_positive" else 0)
                    self.model.fit(self.train_x, self.train_y)
                    self._save_model()
                return {"message": "feedback processed"}
        return {"message": "alert not found"}

    def update_alert_status(self, alert_id: int, payload: AlertStatusUpdate) -> dict[str, str]:
        for alert in self.alerts:
            if alert.id == alert_id:
                alert.status = payload.status
                return {"message": "status updated"}
        return {"message": "alert not found"}

    def simulate(self, payload: SimulateRequest) -> dict[str, int]:
        for _ in range(payload.count):
            if payload.mode == "normal":
                sample = TrafficSample(
                    packet_size=random.randint(70, 1500),
                    dst_port=random.choice([53, 80, 123, 443]),
                    syn_flag=0,
                    failed_logins=random.randint(0, 1),
                    connection_rate=random.randint(5, 120),
                )
            elif payload.mode == "attack":
                sample = TrafficSample(
                    packet_size=random.randint(60, 130),
                    dst_port=random.choice([21, 22, 23, 445, 3389]),
                    syn_flag=1,
                    failed_logins=random.randint(5, 12),
                    connection_rate=random.randint(500, 1200),
                )
            else:
                if random.random() > 0.5:
                    sample = TrafficSample(
                        packet_size=random.randint(70, 1500),
                        dst_port=random.choice([53, 80, 123, 443]),
                        syn_flag=0,
                        failed_logins=random.randint(0, 2),
                        connection_rate=random.randint(5, 200),
                    )
                else:
                    sample = TrafficSample(
                        packet_size=random.randint(60, 130),
                        dst_port=random.choice([21, 22, 23, 445, 3389]),
                        syn_flag=1,
                        failed_logins=random.randint(4, 10),
                        connection_rate=random.randint(350, 1200),
                    )
            self.analyze(sample)
        return {"generated": payload.count}

    def metrics(self) -> dict[str, float | int]:
        total = len(self.alerts)
        attacks = len([a for a in self.alerts if a.classification == "attack"])
        suspicious = len([a for a in self.alerts if a.classification == "suspicious"])
        false_pos = len([a for a in self.alerts if a.feedback == "false_positive"])
        true_pos = len([a for a in self.alerts if a.feedback == "true_positive"])
        precision_proxy = round(true_pos / (true_pos + false_pos), 3) if (true_pos + false_pos) else 0.0

        # Get lifecycle statistics
        lifecycle_stats = self.lifecycle_manager.get_alert_statistics()
        incident_summary = self.lifecycle_manager.get_incident_summary()

        return {
            "total_alerts": total,
            "attack_alerts": attacks,
            "suspicious_alerts": suspicious,
            "false_positive_feedback": false_pos,
            "precision_proxy": precision_proxy,
            "unique_patterns": lifecycle_stats["unique_patterns"],
            "dedup_cache_size": lifecycle_stats["dedup_cache_size"],
            "total_incidents": incident_summary["total_incidents"],
            "active_incidents": incident_summary["active_incidents"],
            "resolved_incidents": incident_summary["resolved_incidents"]
        }

    def get_incidents(self) -> list[Incident]:
        """Get all incidents."""
        return list(self.incidents.values())

    def get_incident(self, incident_id: str) -> Incident | None:
        """Get a specific incident by ID."""
        return self.incidents.get(incident_id)

    def resolve_incident(self, payload: IncidentResolution) -> dict[str, str]:
        """Resolve an incident."""
        success = self.lifecycle_manager.resolve_incident(payload.incident_id, payload.resolution)
        if success and payload.incident_id in self.incidents:
            self.incidents[payload.incident_id].status = payload.resolution
            return {"message": f"incident {payload.incident_id} resolved"}
        return {"message": "incident not found"}

    @staticmethod
    def _first_int(d: dict[str, Any], *keys: str) -> int | None:
        for k in keys:
            if k not in d:
                continue
            v = d[k]
            if isinstance(v, int):
                return v
            if isinstance(v, str) and v.isdigit():
                return int(v)
        return None

    @staticmethod
    def _to_syn_flag(v: Any) -> int:
        if v is None:
            return 0
        if isinstance(v, bool):
            return 1 if v else 0
        if isinstance(v, int):
            return 1 if v != 0 else 0
        if isinstance(v, str):
            s = v.strip().lower()
            if s in {"1", "true", "t", "yes", "y", "syn", "s"}:
                return 1
        return 0

    def _extract_sample_from_suricata_event(
        self,
        event: dict[str, Any],
        *,
        default_packet_size: int,
        default_failed_logins: int,
        default_connection_rate: float,
    ) -> tuple[TrafficSample, str | None, str | None] | None:
        src_ip = event.get("src_ip")
        dest_ip = event.get("dest_ip")

        # Suricata uses `dest_port` and `src_port` at top-level.
        dest_port = self._first_int(event, "dest_port", "dst_port")
        if dest_port is None:
            return None

        # TCP flags are usually nested.
        tcp = event.get("tcp") if isinstance(event.get("tcp"), dict) else {}
        flags = tcp.get("flags") if isinstance(tcp.get("flags"), dict) else {}
        syn_flag = self._to_syn_flag(
            flags.get("SYN")
            or flags.get("syn")
            or flags.get("Syn")
            or flags.get("S")
        )

        sample = TrafficSample(
            packet_size=default_packet_size,
            dst_port=dest_port,
            syn_flag=syn_flag,
            failed_logins=default_failed_logins,
            connection_rate=default_connection_rate,
        )
        return sample, src_ip, dest_ip

    def ingest_suricata_events(self, payload: SuricataIngestRequest) -> dict[str, int]:
        generated = 0
        for event in payload.events:
            if not isinstance(event, dict):
                continue
            extracted = self._extract_sample_from_suricata_event(
                event,
                default_packet_size=payload.default_packet_size,
                default_failed_logins=payload.default_failed_logins,
                default_connection_rate=payload.default_connection_rate,
            )
            if extracted is None:
                continue
            sample, src_ip, dest_ip = extracted
            self.analyze(sample, source_ip_override=src_ip, destination_ip_override=dest_ip)
            generated += 1

        return {"events_seen": len(payload.events), "alerts_generated": generated}

    def ingest_pcap_bytes(
        self,
        pcap_bytes: bytes,
        *,
        max_flows: int = 2000,
        packet_limit: int = 0,
    ) -> dict[str, int | float]:
        """
        Offline ingest: parse a PCAP and generate flow-level TrafficSamples.

        This is a MVP adapter that maps packet-level data to the existing
        TrafficSample feature schema (packet_size, dst_port, syn_flag,
        failed_logins, connection_rate).

        Notes / limitations:
        - `failed_logins` is derived by searching plaintext payload markers
          (e.g. SSH "Failed password") and will be inaccurate if payload is encrypted.
        """
        from scapy.all import IP, TCP, Raw, PcapReader  # imported lazily

        tmp_dir = ROOT / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_path: str | None = None
        try:
            with NamedTemporaryFile(
                delete=False,
                suffix=".pcap",
                dir=tmp_dir,
            ) as f:
                f.write(pcap_bytes)
                tmp_path = f.name

            flows: dict[
                tuple[str, str, int, int],
                dict[str, Any],
            ] = {}
            syn_counts_by_src_dst: dict[tuple[str, str], int] = {}

            first_ts: float | None = None
            last_ts: float | None = None
            packets_seen = 0

            def _clamp_int(v: float, lo: int, hi: int) -> int:
                if v < lo:
                    return lo
                if v > hi:
                    return hi
                return int(v)

            def _failed_login_from_payload(payload: bytes) -> int:
                # Extremely lightweight keyword heuristic.
                # We purposely keep it simple to avoid heavy DPI dependencies.
                s = payload.lower()
                markers = [
                    b"failed password",
                    b"authentication failure",
                    b"invalid user",
                    b"error: authentication",
                ]
                return 1 if any(m in s for m in markers) else 0

            reader = PcapReader(tmp_path)
            try:
                for pkt in reader:
                    if packet_limit and packets_seen >= packet_limit:
                        break
                    packets_seen += 1

                    if not (IP in pkt and TCP in pkt):
                        continue

                    ip = pkt[IP]
                    tcp = pkt[TCP]

                    ts = float(getattr(pkt, "time", 0.0) or 0.0)
                    first_ts = ts if first_ts is None else min(first_ts, ts)
                    last_ts = ts if last_ts is None else max(last_ts, ts)

                    src_ip = str(ip.src)
                    dst_ip = str(ip.dst)
                    sport = int(tcp.sport)
                    dport = int(tcp.dport)
                    flow_key = (src_ip, dst_ip, sport, dport)

                    if flow_key not in flows:
                        if len(flows) >= max_flows:
                            continue
                        flows[flow_key] = {
                            "packet_count": 0,
                            "sum_packet_size": 0,
                            "syn_seen": 0,
                            "failed_login_count": 0,
                        }

                    flow = flows[flow_key]
                    flow["packet_count"] += 1
                    flow["sum_packet_size"] += len(pkt)

                    # SYN flag extraction: TCP flags use bitmasks.
                    syn_seen = 1 if (tcp.flags & 0x02) else 0
                    flow["syn_seen"] = max(int(flow["syn_seen"]), syn_seen)
                    if syn_seen:
                        syn_counts_by_src_dst[(src_ip, dst_ip)] = (
                            syn_counts_by_src_dst.get((src_ip, dst_ip), 0) + 1
                        )

                    if Raw in pkt and (dport in {22, 2222} or sport in {22, 2222}):
                        raw_bytes = bytes(pkt[Raw].load)
                        flow["failed_login_count"] += _failed_login_from_payload(raw_bytes)

            finally:
                reader.close()

            duration = 1.0
            if first_ts is not None and last_ts is not None:
                duration = max(1e-6, last_ts - first_ts)

            alerts_generated = 0
            for (src_ip, dst_ip, _sport, dport), stats in flows.items():
                pkt_count = int(stats["packet_count"]) or 1
                mean_packet_size = stats["sum_packet_size"] / pkt_count
                packet_size = _clamp_int(mean_packet_size, 40, 65535)

                syn_flag = int(stats["syn_seen"])
                failed_logins = min(int(stats["failed_login_count"]), 30)
                syn_count_sd = syn_counts_by_src_dst.get((src_ip, dst_ip), 0)
                connection_rate = syn_count_sd / duration
                connection_rate = float(min(max(connection_rate, 0.0), 10000.0))

                sample = TrafficSample(
                    packet_size=packet_size,
                    dst_port=dport,
                    syn_flag=syn_flag,
                    failed_logins=failed_logins,
                    connection_rate=connection_rate,
                )
                self.analyze(sample, source_ip_override=src_ip, destination_ip_override=dst_ip)
                alerts_generated += 1

            return {
                "packets_seen": packets_seen,
                "flows_extracted": len(flows),
                "alerts_generated": alerts_generated,
                "capture_duration_seconds": float(duration),
            }
        finally:
            if tmp_path:
                Path(tmp_path).unlink(missing_ok=True)

