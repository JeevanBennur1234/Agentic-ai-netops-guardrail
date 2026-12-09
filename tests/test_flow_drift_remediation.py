from netops_guardrail.controller.pipeline_run import get_live_faults_detail
from netops_guardrail.faults.targets import MARKER_COOKIE
from netops_guardrail.observability.blueprints.pipeline import _flow_drift_removal_evidence


def marker_detection():
    return {
        "matched_flows": [{
            "switch_id": "1", "cookie": MARKER_COOKIE, "priority": 65000,
            "match": {"OFPMatch": {"oxm_fields": [
                {"OXMTlv": {"field": "eth_type", "value": 34997, "mask": None}}
            ]}},
        }]
    }


def test_flow_drift_normalizes_only_exact_reserved_marker():
    assert _flow_drift_removal_evidence(marker_detection()) == [{
        "switch_id": "1", "cookie": "0x4e45544f5053", "priority": 65000,
        "match": {"eth_type": "0x88b5"},
    }]


def test_flow_drift_normalizer_rejects_unknown_or_ambiguous_flows():
    detection = marker_detection()
    detection["matched_flows"].append(dict(detection["matched_flows"][0]))
    assert _flow_drift_removal_evidence(detection) == []

    detection = marker_detection()
    detection["matched_flows"][0]["match"]["OFPMatch"]["oxm_fields"][0]["OXMTlv"]["field"] = "ipv4_src"
    assert _flow_drift_removal_evidence(detection) == []


def test_live_fault_metadata_marks_flow_drift_executable():
    fault = next(item for item in get_live_faults_detail() if item["id"] == "flow_drift")
    assert fault["executable"] is True
