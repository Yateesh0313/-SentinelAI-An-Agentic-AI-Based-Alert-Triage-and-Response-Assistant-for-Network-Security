"""Tests for External Device/IP Alert Ingestion, Host Info, and Live Tracker Fixes."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import joblib
from fastapi.testclient import TestClient

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_PROJECT_ROOT / "backend"))
sys.path.insert(0, str(_PROJECT_ROOT / "agents"))
sys.path.insert(0, str(_PROJECT_ROOT / "ml" / "live_capture"))

import auth
import database as db
import main
from network_monitor import LiveConnectionTracker

client = TestClient(main.app, raise_server_exceptions=False)


def _ensure_models():
    if main._model is None:
        main._model = joblib.load(_PROJECT_ROOT / "ml" / "results" / "classical_baseline_model.joblib")
        main._scaler = joblib.load(_PROJECT_ROOT / "ml" / "data" / "processed" / "scaler.joblib")
        main._encoder = joblib.load(_PROJECT_ROOT / "ml" / "data" / "processed" / "encoder.joblib")


def _auth(role: str = "analyst") -> dict[str, str]:
    token = auth.create_access_token({"sub": f"test_{role}", "role": role})
    return {"Authorization": f"Bearer {token}"}


def test_network_host_info_rbac_and_shape():
    assert client.get("/network/host-info").status_code == 401
    resp = client.get("/network/host-info", headers=_auth("viewer"))
    assert resp.status_code == 200
    data = resp.json()
    assert "primary_ip" in data
    assert "lan_ips" in data
    assert data["backend_port"] == 8000
    assert data["honeypot_port"] == 8899


def test_external_alert_ingest_pipeline():
    _ensure_models()

    # Auth enforcement
    assert client.post("/alerts/ingest", json={"attack_type": "port_scan"}).status_code == 401
    assert client.post("/alerts/ingest", json={"attack_type": "port_scan"}, headers=_auth("viewer")).status_code == 403

    mock_enrichment = {
        "ip": "185.220.101.5",
        "ip_type": "real",
        "reputation": {"ip": "185.220.101.5", "abuse_confidence_score": 85, "total_reports": 42, "source": "mock"},
        "geolocation": {"ip": "185.220.101.5", "country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.11, "lon": 8.68, "source": "mock"},
    }
    captured_broadcast = AsyncMock()
    stored_docs: list[dict] = []

    async def fake_insert(event_dict, eid):
        stored_docs.append({**event_dict, "event_id": eid})
        return eid

    with patch.object(main, "enrich_ip", AsyncMock(return_value=mock_enrichment)):
        with patch.object(db, "insert_event", side_effect=fake_insert):
            with patch.object(main, "_broadcast", captured_broadcast):
                resp = client.post(
                    "/alerts/ingest",
                    json={
                        "src_ip": "185.220.101.5",
                        "dst_port": 22,
                        "attack_type": "brute_force",
                        "description": "External SSH brute force probe",
                        "use_llm": False,
                    },
                    headers=_auth("analyst"),
                )

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["source"] == "external_api"
    assert body["source_ip"] == "185.220.101.5"
    assert body["status"] == "pending_review"
    assert body["risk_score"] > 0
    assert body["ip_enrichment"]["geolocation"]["country"] == "Germany"
    assert len(body["attack_techniques"]) >= 1
    assert captured_broadcast.called
    assert len(stored_docs) == 1
    assert stored_docs[0]["network_meta"]["src_ip"] == "185.220.101.5"


def test_bidirectional_live_connection_tracker():
    from scapy.all import IP, TCP

    tracker = LiveConnectionTracker()
    pkt_syn = IP(src="192.168.1.50", dst="192.168.1.10") / TCP(sport=54321, dport=80, flags="S") / b"GET / HTTP/1.1"
    pkt_ack = IP(src="192.168.1.10", dst="192.168.1.50") / TCP(sport=80, dport=54321, flags="SA") / b"HTTP/1.1 200 OK"
    pkt_fin = IP(src="192.168.1.50", dst="192.168.1.10") / TCP(sport=54321, dport=80, flags="FA")

    assert tracker.process_packet(pkt_syn) is None
    assert tracker.stats["active_connections"] == 1
    # Reply on reverse direction must map to the SAME canonical connection!
    assert tracker.process_packet(pkt_ack) is None
    assert tracker.stats["active_connections"] == 1

    completed = tracker.process_packet(pkt_fin)
    assert completed is not None
    assert completed["src_bytes"] > 0
    assert completed["dst_bytes"] > 0
    assert completed["service"] == "http"
    assert completed["flag"] == "SF"


def test_enrichment_local_subnet_classification():
    import asyncio
    import enrichment

    lan = asyncio.run(enrichment.enrich_ip({"protocol_type": "tcp"}, real_ip="192.168.1.50"))
    assert lan["ip"] == "192.168.1.50"
    assert lan["ip_type"] == "real"
    assert lan["geolocation"]["source"] == "local-subnet"
    assert lan["geolocation"]["country"] == "Local / Private Network"
    assert lan["geolocation"]["city"] == "LAN Subnet"
    assert lan["reputation"]["source"] == "local-subnet"
    assert lan["reputation"]["abuse_confidence_score"] == 0

    lo = asyncio.run(enrichment.enrich_ip({"protocol_type": "tcp"}, real_ip="127.0.0.1"))
    assert lo["geolocation"]["city"] == "Loopback"
    assert lo["geolocation"]["source"] == "local-subnet"


def test_normal_triage_and_live_capture_include_geoip():
    import asyncio
    _ensure_models()

    mock_geo = {
        "ip": "44.195.10.20",
        "ip_type": "simulated",
        "reputation": {"ip": "44.195.10.20", "abuse_confidence_score": 0, "total_reports": 0, "source": "unavailable"},
        "geolocation": {"ip": "44.195.10.20", "country": "United States", "country_code": "US", "city": "Ashburn", "lat": 39.04, "lon": -77.49, "isp": "Amazon", "source": "ip-api.com"},
    }
    normal_event = {
        "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
        "src_bytes": 215, "dst_bytes": 4500, "count": 2, "srv_count": 2,
        "serror_rate": 0.0, "srv_serror_rate": 0.0, "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
        "same_srv_rate": 1.0, "diff_srv_rate": 0.0,
        "dst_host_count": 10, "dst_host_srv_count": 10,
        "dst_host_same_srv_rate": 1.0, "dst_host_diff_rate": 0.0,
        "dst_host_diff_srv_rate": 0.0,
    }
    normal_event.pop("dst_host_diff_rate", None)

    with patch.object(main, "run_inference", return_value=("normal", 0.99)):
        with patch.object(main, "match_signatures", return_value=[]):
            with patch.object(main, "enrich_ip", AsyncMock(return_value=mock_geo)):
                resp = client.post("/triage", json=normal_event, headers=_auth("analyst"))

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["detection"]["prediction"] == "normal"
    assert body["event_id"] is None
    assert body["source_ip"] == "44.195.10.20"
    assert body["ip_enrichment"]["geolocation"]["country"] == "United States"
    assert body["ip_enrichment"]["geolocation"]["city"] == "Ashburn"

    broadcasted: list[dict] = []

    async def capture_bc(msg):
        broadcasted.append(msg)

    raw_live = {
        "duration": 1, "protocol_type": "tcp", "service": "http", "flag": "SF",
        "src_bytes": 300, "dst_bytes": 1200,
        "_meta": {"src_ip": "192.168.1.77", "dst_ip": "192.168.1.1", "src_port": 51000, "dst_port": 80, "packets": 4},
    }
    with patch.object(main, "run_inference", return_value=("normal", 0.98)):
        with patch.object(main, "match_signatures", return_value=[]):
            with patch.object(main, "_broadcast", side_effect=capture_bc):
                asyncio.run(main._live_capture_on_event(raw_live))

    assert len(broadcasted) == 1
    ev = broadcasted[0]
    assert ev["prediction"] == "normal"
    assert ev["source_ip"] == "192.168.1.77"
    assert ev["ip_enrichment"]["geolocation"]["source"] == "local-subnet"
    assert ev["ip_enrichment"]["geolocation"]["country"] == "Local / Private Network"


def test_dataset_upload_normal_rows_include_geoip():
    _ensure_models()
    csv_bytes = main.generate_sample_csv("unsw").encode("utf-8")
    broadcasted: list[dict] = []

    async def capture_bc(msg):
        broadcasted.append(msg)

    mock_batch = AsyncMock(return_value={
        "59.166.0.0": {"ip": "59.166.0.0", "country": "Australia", "country_code": "AU", "city": "Sydney", "region": "NSW", "lat": -33.86, "lon": 151.2, "isp": "Optus", "source": "ip-api.com"},
        "175.45.176.1": {"ip": "175.45.176.1", "country": "South Korea", "country_code": "KR", "city": "Seoul", "region": "Seoul", "lat": 37.56, "lon": 126.97, "isp": "Example", "source": "ip-api.com"},
    })

    with patch.object(main, "enrich_ips_batch", mock_batch):
        with patch.object(main, "run_inference", return_value=("normal", 0.95)):
            with patch.object(main, "match_signatures", return_value=[]):
                with patch.object(main, "_broadcast", side_effect=capture_bc):
                    if main._model_unsw is not None:
                        pass
                    resp = client.post(
                        "/dataset/upload",
                        files={"file": ("unsw_sample.csv", csv_bytes, "text/csv")},
                        headers=_auth("analyst"),
                    )

    assert resp.status_code == 200, resp.text
    assert len(broadcasted) >= 1
    for ev in broadcasted:
        assert ev.get("source_ip")
        assert ev.get("ip_enrichment") is not None
        assert ev["ip_enrichment"].get("geolocation") is not None


def test_live_tracker_ignores_orphan_rst_and_separates_rej_serror():
    from scapy.all import IP, TCP

    tracker = LiveConnectionTracker()
    # Orphan mid-stream RST+ACK without SYN (already-open HTTPS socket closing) -> skipped
    orphan_rst = IP(src="40.90.64.167", dst="10.175.70.180") / TCP(sport=443, dport=62991, flags="RA")
    assert tracker.process_packet(orphan_rst) is None
    assert tracker.stats["active_connections"] == 0
    assert tracker.stats["completed_connections"] == 0

    # Genuine SYN -> RST+ACK probe MUST be tracked as REJ with rerror_rate=1.0, serror_rate=0.0
    pkt_syn = IP(src="192.168.137.50", dst="192.168.137.1") / TCP(sport=50001, dport=80, flags="S")
    pkt_ra = IP(src="192.168.137.1", dst="192.168.137.50") / TCP(sport=80, dport=50001, flags="RA")
    assert tracker.process_packet(pkt_syn) is None
    completed = tracker.process_packet(pkt_ra)
    assert completed is not None
    assert completed["flag"] == "REJ"
    assert completed["rerror_rate"] == 1.0
    assert completed["serror_rate"] == 0.0


def test_all_attack_presets_flagged_anomaly_with_triage():
    """Verify all 6 attack presets classify as anomaly under XGBoost and produce non-trivial triage."""
    import pipeline
    _ensure_models()

    for name, preset in main._ATTACK_PRESETS.items():
        raw = {col: ("other" if col in main.CATEGORICAL_COLS else 0) for col in main.FEATURE_COLS}
        raw.update(preset)
        net = {col: (str(raw[col]) if col in main.CATEGORICAL_COLS else float(raw[col])) for col in main.FEATURE_COLS}
        lbl, conf = main.run_inference(main.NetworkEvent(**net), "xgboost")
        assert lbl == "anomaly", f"Preset {name} predicted {lbl} ({conf})"
        ht = pipeline.heuristic_triage(net)
        assert ht["severity"] in ("Medium", "High", "Critical"), f"Unexpected severity for {name}: {ht}"
        assert ht["recommended_action"] in ("flag_for_review", "block_ip", "isolate_host")
        assert ht["triage"] and "Skipped" not in ht["severity_justification"]



