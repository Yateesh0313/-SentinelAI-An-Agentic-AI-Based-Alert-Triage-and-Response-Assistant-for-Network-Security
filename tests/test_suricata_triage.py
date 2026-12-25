"""Test Suricata alert processing through heuristic_triage with context."""
from __future__ import annotations

import sys
from pathlib import Path

_AGENTS_DIR = Path(__file__).resolve().parent.parent / "agents"
if str(_AGENTS_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENTS_DIR))

from pipeline import heuristic_triage


def test_suricata_heuristic_triage_scanning():
    context = {
        "suricata_meta": {
            "signature": "ET SCAN Nmap Scripting Engine",
            "category": "Attempted Information Leak",
            "severity": 2,
            "severity_label": "High",
        },
        "network_meta": {
            "src_ip": "192.168.1.100",
            "src_port": 54321,
            "dst_ip": "10.0.0.1",
            "dst_port": 80,
            "proto": "TCP",
        },
    }
    result = heuristic_triage({}, context=context)
    assert result["recommended_action"] != "no_action"
    assert "scanning" in result["triage"].lower()


def test_honeypot_and_rate_limit_fallback_triage():
    from unittest.mock import MagicMock, patch
    import pipeline

    hp_ctx = {
        "honeypot_meta": {
            "src_ip": "192.168.137.111",
            "src_port": 32257,
            "dst_port": 8899,
            "probe_text": "GET /?cmd=uid=0(root) HTTP/1.1\r\nHost: 192.168.137.1:8899",
            "probe_bytes_len": 58,
        },
        "network_meta": {"src_ip": "192.168.137.111", "src_port": 32257, "dst_ip": "host", "dst_port": 8899, "proto": "TCP"},
    }
    res_hp = heuristic_triage({"flag": "S0", "src_bytes": 58}, context=hp_ctx)
    assert res_hp["severity"] == "Critical"
    assert res_hp["recommended_action"] == "block_ip"
    assert "192.168.137.111" in res_hp["triage"]
    assert "uid=0(root)" in res_hp["triage"]

    # Simulate Groq 429 error returned inside AlertState instead of raising
    fake_graph = MagicMock()
    fake_graph.invoke.return_value = {
        "triage_explanation": "",
        "severity_level": "UNKNOWN",
        "severity_justification": "Skipped due to upstream error.",
        "response_action": "flag_for_review",
        "error": "Error code: 429 - rate_limit_exceeded",
    }
    with patch.object(pipeline, "get_graph", return_value=fake_graph):
        res_fallback = pipeline.run_pipeline({"flag": "S0", "src_bytes": 58}, context=hp_ctx)

    assert res_fallback["severity"] == "Critical"
    assert res_fallback["recommended_action"] == "block_ip"
    assert "Skipped due to upstream error" not in res_fallback["severity_justification"]
    assert "192.168.137.111" in res_fallback["triage"]


