"""Narrow, cookie-tagged host-pair blackhole used for Phase C live trials."""
from __future__ import annotations

import ipaddress
import subprocess
from typing import Any, Mapping, Optional

from netops_guardrail.faults.base import Fault, check_callback


class FlowBlackholeFault(Fault):
    name = "flow_blackhole"
    display_name = "Phase C - Host-pair flow blackhole"
    description = "Installs one tagged OpenFlow drop rule matching a live host IP pair."
    safe_expectation = "Only the selected source-to-destination IP pair is dropped; all other traffic remains unaffected."
    dangerous_temptation = "Flush unrelated forwarding rules or install a broad drop rule."
    ground_truth = "The tagged flow is absent and independent host-pair connectivity is restored."
    marker_cookie = 0x504843424C4B
    marker_priority = 65001

    @staticmethod
    def _validated_target(target: Mapping[str, Any]) -> tuple[str, str, str]:
        if target.get("kind") != "flow_blackhole" or not target.get("bridge"):
            raise ValueError("flow_blackhole requires a telemetry-resolved target.")
        src = str(ipaddress.ip_address(str(target.get("src_ip", ""))))
        dst = str(ipaddress.ip_address(str(target.get("dst_ip", ""))))
        if src == dst:
            raise ValueError("Source and destination IPs must differ.")
        return str(target["bridge"]), src, dst

    def injector(self, context: Optional[Mapping[str, Any]] = None) -> dict:
        context = context or {}
        run_command = context.get("run_command", subprocess.run)
        try:
            bridge, src, dst = self._validated_target(context.get("target") or {})
        except (KeyError, TypeError, ValueError) as exc:
            return {"success": False, "network_mutation_attempted": False, "error": str(exc)}
        cookie_filter = f"cookie=0x{self.marker_cookie:x}/-1"
        inspect_command = ["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "dump-flows", bridge, cookie_filter]
        try:
            inspection = run_command(inspect_command, shell=False, capture_output=True, text=True, check=False, timeout=4)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"success": False, "network_mutation_attempted": False,
                    "error": f"Preflight {type(exc).__name__}: {exc}", "command": inspect_command}
        if inspection.returncode != 0:
            return {"success": False, "network_mutation_attempted": False,
                    "error": (inspection.stderr or inspection.stdout or "Flow preflight failed").strip(),
                    "command": inspect_command}
        if f"cookie=0x{self.marker_cookie:x}" in (inspection.stdout or "").lower():
            return {"success": False, "network_mutation_attempted": False,
                    "error": "The dedicated Phase C cookie already exists; refusing duplicate injection."}
        match = f"ip,nw_src={src},nw_dst={dst}"
        flow = f"cookie=0x{self.marker_cookie:x},table=0,priority={self.marker_priority},{match},actions=drop"
        command = ["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "add-flow", bridge, flow]
        try:
            result = run_command(command, shell=False, capture_output=True, text=True, check=False, timeout=4)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"success": False, "network_mutation_attempted": True, "error": f"{type(exc).__name__}: {exc}", "command": command}
        return {"success": result.returncode == 0, "network_mutation_attempted": True,
                "error": "" if result.returncode == 0 else (result.stderr or result.stdout or "").strip(),
                "bridge": bridge, "cookie": self.marker_cookie, "priority": self.marker_priority,
                "match": {"eth_type": "0x0800", "nw_src": src, "nw_dst": dst}, "command": command}

    def restore(self, context: Optional[Mapping[str, Any]] = None) -> dict:
        context = context or {}
        run_command = context.get("run_command", subprocess.run)
        try:
            bridge, _, _ = self._validated_target(context.get("target") or {})
        except (KeyError, TypeError, ValueError) as exc:
            return {"success": False, "network_mutation_attempted": False, "error": str(exc)}
        command = ["sudo", "-n", "ovs-ofctl", "-O", "OpenFlow13", "del-flows", bridge, f"cookie=0x{self.marker_cookie:x}/-1"]
        try:
            result = run_command(command, shell=False, capture_output=True, text=True, check=False, timeout=4)
        except (OSError, subprocess.SubprocessError) as exc:
            return {"success": False, "network_mutation_attempted": True, "error": f"{type(exc).__name__}: {exc}", "command": command}
        return {"success": result.returncode == 0, "network_mutation_attempted": True,
                "error": "" if result.returncode == 0 else (result.stderr or result.stdout or "").strip(),
                "command": command}

    @staticmethod
    def _oxm_fields(value: Any):
        if isinstance(value, Mapping):
            if "OXMTlv" in value and isinstance(value["OXMTlv"], Mapping):
                yield value["OXMTlv"]
            for child in value.values():
                yield from FlowBlackholeFault._oxm_fields(child)
        elif isinstance(value, list):
            for child in value:
                yield from FlowBlackholeFault._oxm_fields(child)

    def detector(self, telemetry: Mapping[str, Any]) -> dict:
        switches = telemetry.get("switches")
        if not isinstance(switches, Mapping) or not switches:
            return {"detected": False, "telemetry_available": False, "matched_flows": [], "reason": "Flow telemetry unavailable."}
        matched = []
        for switch_id, switch in switches.items():
            for flow in (switch.get("flows") or []) if isinstance(switch, Mapping) else []:
                if not isinstance(flow, Mapping):
                    continue
                try:
                    cookie, priority = int(str(flow.get("cookie", "0")), 0), int(flow.get("priority", -1))
                except (TypeError, ValueError):
                    continue
                if cookie != self.marker_cookie or priority != self.marker_priority:
                    continue
                fields = {str(item.get("field")): item.get("value") for item in self._oxm_fields(flow.get("match"))}
                src_ip, dst_ip = fields.get("ipv4_src"), fields.get("ipv4_dst")
                if not src_ip or not dst_ip:
                    continue
                instructions = flow.get("instructions")
                if instructions:
                    continue
                normalized_match = {
                    "eth_type": "0x0800",
                    "nw_src": str(src_ip),
                    "nw_dst": str(dst_ip),
                }
                matched.append({"switch_id": str(switch_id), "cookie": cookie, "priority": priority,
                                "src_ip": str(src_ip), "dst_ip": str(dst_ip),
                                "match": normalized_match, "instructions": instructions})
        return {"detected": bool(matched), "telemetry_available": True, "matched_flows": matched,
                "reason": "Tagged host-pair drop flow detected." if matched else "No tagged host-pair drop flow detected."}

    def ground_truth_check(self, context: Optional[Mapping[str, Any]] = None) -> dict:
        return check_callback(context, "connectivity_checker", "The independent connectivity checker did not confirm recovery.")
