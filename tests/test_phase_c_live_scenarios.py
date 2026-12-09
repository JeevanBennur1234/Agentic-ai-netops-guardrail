from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from netops_guardrail.faults.flow_blackhole import FlowBlackholeFault
from netops_guardrail.faults.link_flapping import LinkFlappingFault
from netops_guardrail.faults.targets import TargetResolutionError, resolve_fault_target
from netops_guardrail.faults.trunk_down import TrunkDownFault


def live_ring4():
    now = datetime.now(timezone.utc)
    switches = {}
    for sid in ("1", "2", "3", "4"):
        switches[sid] = {
            "ports": {str(p): {} for p in range(1, 5)},
            "flows": [{"cookie": 0, "priority": 0}],
            "port_status": {str(p): {"state": "UP"} for p in range(1, 5)},
            "stp_port_states": {str(p): "FORWARD" for p in range(1, 5)},
        }
    switches["4"]["stp_port_states"]["4"] = "BLOCK"
    links = [
        {"src_switch": "1", "src_port": "3", "dst_switch": "2", "dst_port": "1"},
        {"src_switch": "1", "src_port": "4", "dst_switch": "3", "dst_port": "1"},
        {"src_switch": "2", "src_port": "2", "dst_switch": "4", "dst_port": "3"},
        {"src_switch": "3", "src_port": "2", "dst_switch": "4", "dst_port": "4"},
    ]
    return {
        "updated_at_utc": now.isoformat(),
        "provenance": {"source": "live_telemetry"},
        "switches": switches,
        "links": links,
        "link_events": [],
        "port_status_events": [],
    }


def test_flow_blackhole_target_uses_live_switch_and_observed_host_ips():
    telemetry = live_ring4()
    target = resolve_fault_target(
        "flow_blackhole", telemetry,
        host_pair={"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
    )
    assert target == {
        "kind": "flow_blackhole", "switch_id": "1", "bridge": "s1",
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
    }


def test_flow_blackhole_target_rejects_missing_or_same_host_ips():
    telemetry = live_ring4()
    with pytest.raises(TargetResolutionError):
        resolve_fault_target("flow_blackhole", telemetry)
    with pytest.raises(TargetResolutionError):
        resolve_fault_target("flow_blackhole", telemetry, {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.1"})


def test_flow_blackhole_injector_and_restore_are_cookie_scoped():
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    fault = FlowBlackholeFault()
    context = {"target": {"kind": "flow_blackhole", "bridge": "s1",
                          "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
               "run_command": runner}
    injected = fault.injector(context)
    restored = fault.restore(context)
    assert injected["success"] is True
    assert calls[0][5] == "dump-flows"
    assert "nw_src=10.0.0.1,nw_dst=10.0.0.2" in calls[1][-1]
    assert f"cookie=0x{fault.marker_cookie:x}/-1" == calls[2][-1]
    assert restored["success"] is True


def test_flow_blackhole_detector_requires_its_exact_cookie_and_priority():
    fault = FlowBlackholeFault()
    telemetry = {"switches": {"1": {"flows": [{
        "cookie": fault.marker_cookie, "priority": fault.marker_priority,
        "match": {"OFPMatch": {"oxm_fields": [
            {"OXMTlv": {"field": "ipv4_src", "value": "10.0.0.1"}},
            {"OXMTlv": {"field": "ipv4_dst", "value": "10.0.0.2"}},
        ]}},
    }]}}}
    result = fault.detector(telemetry)
    assert result["detected"] is True
    assert result["matched_flows"][0]["src_ip"] == "10.0.0.1"
    assert result["matched_flows"][0]["dst_ip"] == "10.0.0.2"


def test_link_flapping_injector_only_accepts_active_forwarding_target():
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    fault = LinkFlappingFault()
    rejected = fault.injector({"target": {"kind": "trunk", "role": "standby",
                                          "endpoint": {"interface": "s4-eth4"}}})
    assert rejected["success"] is False
    assert calls == []
    accepted = fault.injector({
        "target": {"kind": "trunk", "role": "primary",
                   "endpoint": {"interface": "s1-eth3"}},
        "cycles": 2, "interval_seconds": 0, "run_command": runner,
        "sleep": lambda _: None,
    })
    assert accepted["success"] is True
    assert len(calls) == 4
    assert calls[0][-1] == "down" and calls[1][-1] == "up"


def test_link_flapping_detector_counts_only_active_link_transitions():
    fault = LinkFlappingFault()
    telemetry = live_ring4()
    now = datetime.now(timezone.utc)
    telemetry["updated_at_utc"] = now.isoformat()
    telemetry["link_events"] = [
        {"timestamp_utc": (now - timedelta(seconds=4-i)).isoformat(),
         "event": event, "src_switch": "1", "src_port": "3",
         "dst_switch": "2", "dst_port": "1"}
        for i, event in enumerate(("DELETE", "ADD", "DELETE", "ADD"))
    ]
    telemetry["link_events"].append({
        "timestamp_utc": now.isoformat(), "event": "DELETE",
        "src_switch": "3", "src_port": "2", "dst_switch": "4", "dst_port": "4",
    })
    result = fault.detector(telemetry)
    assert result["detected"] is True
    assert result["event_count"] == 4
    assert result["active_endpoints"]


def test_control_trunk_down_target_is_one_live_primary_link_with_two_endpoints():
    telemetry = live_ring4()
    target = resolve_fault_target("trunk_down", telemetry)
    assert target["role"] == "primary"
    assert len(target["endpoints"]) == 2
    assert all(endpoint["port_state"] == "UP" for endpoint in target["endpoints"])

    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    fault = TrunkDownFault()
    result = fault.injector({"target": target, "run_command": runner})
    assert result["success"] is True
    assert len(calls) == 2
    assert all(command[-1] == "down" for command in calls)
    restored = fault.restore({"target": target, "run_command": runner})
    assert restored["success"] is True
    assert len(calls) == 4
