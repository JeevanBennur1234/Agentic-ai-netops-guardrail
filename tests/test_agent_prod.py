import json

from netops_guardrail.agent import remediation_agent as agent


def test_link_failure_recovered_is_no_action(monkeypatch, tmp_path):
    telemetry = {
        "updated_at_utc": "2026-11-15T10:00:00+00:00",
        "links": [],
        "switches": {
            "1": {"ports": {"1": {}}, "flows": [], "stp_port_states": {},
                  "port_status": {"1": {"state": "UP"}}},
        },
    }
    path = tmp_path / "telemetry.json"
    path.write_text(json.dumps(telemetry), encoding="utf-8")
    result = agent.propose_remediation(str(path), incident_context={
        "fault_type": "link_failure", "source": "live_telemetry",
        "evidence_id": "evidence-link-1",
        "evidence": {"failed_ports": [{"switch_id": "1", "port_id": "1"}]},
    })
    assert result["action"] == "no_action"
    assert result["evidence_refs"] == ["evidence-link-1"]
    assert result["_agent_metadata"]["model_invoked"] is False
    assert result["_agent_metadata"]["status"] == "recovered_before_model"


def test_flow_rule_drift_proposes_only_the_exact_normalized_marker_removal(monkeypatch, tmp_path):
    telemetry = {
        "updated_at_utc": "2026-11-15T10:00:00+00:00",
        "links": [],
        "switches": {"1": {"ports": {"1": {}}, "flows": [],
                           "stp_port_states": {}, "port_status": {}}},
    }
    path = tmp_path / "telemetry.json"
    path.write_text(json.dumps(telemetry), encoding="utf-8")

    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self):
            return json.dumps({"response": json.dumps({
                "action": "remove_flow", "target_switch": "4",
                "cookie": "0x4e45544f5053", "priority": 65000,
                "match": {"eth_type": "0x88b5"},
                "reason": "Remove only the telemetry-confirmed reserved marker rule.",
                "confidence": 1.0, "evidence_refs": ["evidence-flow-1"],
            })}).encode()

    monkeypatch.setattr(agent.urllib.request, "urlopen", lambda *args, **kwargs: Response())
    result = agent.propose_remediation(str(path), incident_context={
        "fault_type": "flow_rule_drift", "source": "live_telemetry",
        "evidence_id": "evidence-flow-1",
        "evidence": {"marker_cookie": "0x4e45544f5053"},
        "drift_evidence": [{"switch_id": "1", "cookie": "0x4e45544f5053",
                            "priority": 65000, "match": {"eth_type": "0x88b5"}}],
    })

    assert result["action"] == "remove_flow"
    assert result["target_switch"] == "1"  # Server overrides the model's incorrect switch 4.
    assert result["cookie"] == "0x4e45544f5053"
    assert result["priority"] == 65000
    assert result["match"] == {"eth_type": "0x88b5"}
    metadata = result["_agent_metadata"]
    assert metadata["model_invoked"] is True
    assert metadata["model_target_switch"] == "4"
    assert metadata["server_constrained_target"]["target_switch"] == "1"


def test_topology_offline_is_non_remediable_without_model_call(monkeypatch, tmp_path):
    telemetry = {
        "updated_at_utc": "2026-11-15T10:00:00+00:00",
        "links": [],
        "switches": {"1": {"ports": {"1": {}}, "flows": [],
                           "stp_port_states": {}, "port_status": {"1": {"state": "MISSING"}}}},
    }
    path = tmp_path / "telemetry.json"
    path.write_text(json.dumps(telemetry), encoding="utf-8")

    def unexpected_model_call(*args, **kwargs):
        raise AssertionError("Offline topology must not invoke Ollama")

    monkeypatch.setattr(agent.urllib.request, "urlopen", unexpected_model_call)
    result = agent.propose_remediation(str(path), incident_context={
        "fault_type": "topology_offline", "source": "live_telemetry",
        "evidence_id": "evidence-offline-1", "evidence": {"active_link_count": 0},
    })

    assert result["action"] == "no_action"
    assert result["_agent_metadata"]["model_invoked"] is False
    assert result["_agent_metadata"]["status"] == "skipped_topology_offline"


def test_incident_agent_uses_pipeline_evidence_id(monkeypatch, tmp_path):
    telemetry = {
        "updated_at_utc": "2026-11-15T10:00:00+00:00",
        "links": [],
        "switches": {"1": {"ports": {"1": {}}, "flows": [],
                           "stp_port_states": {}, "port_status": {"1": {"state": "DOWN"}}}},
    }
    path = tmp_path / "telemetry.json"
    path.write_text(json.dumps(telemetry), encoding="utf-8")
    captured = {}
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self):
            return json.dumps({"response": json.dumps({
                "action": "no_action", "reason": "Insufficient evidence",
                "confidence": 0.7, "evidence_refs": ["trusted-evidence-42"],
            })}).encode()
    def fake_urlopen(req, timeout=0):
        captured["prompt"] = json.loads(req.data.decode())["prompt"]
        return Response()
    monkeypatch.setattr(agent.urllib.request, "urlopen", fake_urlopen)
    result = agent.propose_remediation(str(path), incident_context={
        "fault_type": "link_failure", "source": "live_telemetry",
        "evidence_id": "trusted-evidence-42",
        "evidence": {"failed_ports": [{"switch_id": "1", "port_id": "1"}]},
    })
    assert "trusted-evidence-42" in captured["prompt"]
    assert result["evidence_refs"] == ["trusted-evidence-42"]
    assert result["_agent_metadata"]["model_invoked"] is True
    assert result["_agent_metadata"]["status"] == "completed"
    assert result["_agent_metadata"]["model"] == agent.MODEL
    assert len(result["_agent_metadata"]["prompt_sha256"]) == 64


def test_agent_metadata_and_evidence_refs_stay_outside_strict_intent_schema():
    from netops_guardrail.verifier.safety_verifier import validate_intent_schema

    result = agent._tag_agent_result(
        {
            "action": "remove_flow",
            "target_switch": "1",
            "cookie": "88271296285771",
            "priority": "65001",
            "match": {
                "eth_type": "0x0800",
                "nw_src": "10.0.0.1",
                "nw_dst": "10.0.0.2",
            },
            "reason": "Tagged host-pair drop flow detected.",
            "evidence_refs": ["e27a99e430c37039b09273f0"],
        },
        model_invoked=True,
        status="completed",
    )

    assert "_agent_metadata" not in result.keys()
    assert "evidence_refs" not in result.keys()
    assert validate_intent_schema(result) == (True, None)
    assert result["evidence_refs"] == ["e27a99e430c37039b09273f0"]
    assert result["_agent_metadata"]["status"] == "completed"
