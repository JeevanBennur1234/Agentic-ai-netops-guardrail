"""Pipeline orchestration endpoints: GET /api/pipeline/current and POST /api/pipeline/inject."""

import hmac
import importlib
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from netops_guardrail.controller.pipeline_run import (
    PipelineRunManager,
    check_injection_preconditions,
    execute_guarded_injection,
    execute_guarded_restore,
    get_live_faults_detail,
    get_preflight_status,
)
from netops_guardrail.faults.registry import get_fault
from netops_guardrail.faults.targets import MARKER_COOKIE
from netops_guardrail.observability.blueprints.auth import authenticated_approver

pipeline_bp = Blueprint("pipeline", __name__)


def _flow_drift_removal_evidence(detection):
    """Normalize one exact reserved marker flow for the existing remove_flow guardrail."""
    if not isinstance(detection, dict):
        return []
    matched_flows = detection.get("matched_flows")
    if not isinstance(matched_flows, list):
        return []

    candidates = []
    for flow in matched_flows:
        if not isinstance(flow, dict):
            continue
        try:
            cookie = int(str(flow.get("cookie", "")), 0)
            priority = int(str(flow.get("priority", "")))
        except (TypeError, ValueError):
            continue
        if cookie != MARKER_COOKIE or priority != 65000:
            continue

        raw_match = flow.get("match")
        ofp_match = raw_match.get("OFPMatch") if isinstance(raw_match, dict) else None
        oxm_fields = ofp_match.get("oxm_fields") if isinstance(ofp_match, dict) else None
        if not isinstance(oxm_fields, list) or not oxm_fields:
            continue

        normalized_match = {}
        valid = True
        for field_entry in oxm_fields:
            oxm = field_entry.get("OXMTlv") if isinstance(field_entry, dict) else None
            if not isinstance(oxm, dict) or oxm.get("mask") is not None:
                valid = False
                break
            if oxm.get("field") != "eth_type":
                valid = False
                break
            try:
                eth_type = int(str(oxm.get("value", "")), 0)
            except (TypeError, ValueError):
                continue
            if eth_type != 0x88B5:
                valid = False
                break
            normalized_match["eth_type"] = "0x88b5"

        switch_id = str(flow.get("switch_id", "")).strip()
        if valid and switch_id and normalized_match == {"eth_type": "0x88b5"}:
            candidates.append({
                "switch_id": switch_id,
                "cookie": f"0x{cookie:x}",
                "priority": priority,
                "match": normalized_match,
            })

    # Multiple candidates are ambiguous; fail closed rather than let the model choose.
    return candidates if len(candidates) == 1 else []


def _get_manager() -> PipelineRunManager:
    runs_dir = current_app.config.get("NETOPS_PIPELINE_RUNS_DIR")
    if runs_dir:
        return PipelineRunManager(runs_dir)
    collector = current_app.config.get("NETOPS_COLLECTOR")
    if collector and hasattr(collector, "telemetry_path"):
        telemetry_file = Path(collector.telemetry_path).resolve()
        # Preserve the canonical NETOPS_HOME layout for production telemetry,
        # but keep test/custom telemetry paths isolated beside their data.
        if (telemetry_file.name == "latest.json" and telemetry_file.parent.name == "data"
                and telemetry_file.parent.parent.name == "telemetry"):
            base_dir = telemetry_file.parents[2]
        else:
            base_dir = telemetry_file.parent
        return PipelineRunManager(base_dir / "observability" / "data" / "pipeline_runs")
    return PipelineRunManager()


def _get_connectivity_checker():
    checker_spec = os.environ.get("NETOPS_CONNECTIVITY_CHECKER", "")
    if ":" not in checker_spec:
        return None
    module_name, function_name = checker_spec.split(":", 1)
    try:
        checker = getattr(importlib.import_module(module_name), function_name)
        return checker if callable(checker) else None
    except Exception:
        return None


def _advance_pipeline_after_injection(fault_id, manager, collector):
    """Advance the persisted run using fresh telemetry, deterministic detection, AI and safety evidence."""
    run = manager.get_current_run()
    if run is None or run.fault_id != fault_id:
        return None, {"error": "Pipeline run record is missing after injection."}, 503

    def fail(stage, message, evidence=None, code=503):
        run.fail_stage(stage, message, evidence=evidence or {})
        manager.finalize_run(run, outcome="failed")
        return run, {"error": message}, code

    fault = get_fault(fault_id)
    deadline = time.time() + (55.0 if fault_id in {"redundant_trunk_restored", "link_flapping"} else 14.0 if fault_id in {"trunk_down", "link_flapping"} else 6.0)
    telemetry = None
    detection = None
    parsed = None
    age = 0.0

    while True:
        try:
            with open(collector.telemetry_path, "r", encoding="utf-8") as handle:
                telemetry = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            if time.time() >= deadline:
                return fail("telemetry_observed", f"Post-injection telemetry unavailable: {exc}")
            time.sleep(0.5)
            continue

        if not isinstance(telemetry, dict):
            if time.time() >= deadline:
                return fail("telemetry_observed", "Post-injection telemetry is not a JSON object.")
            time.sleep(0.5)
            continue

        updated = telemetry.get("updated_at_utc")
        try:
            parsed_cand = datetime.fromisoformat(str(updated).replace("Z", "+00:00"))
            if parsed_cand.tzinfo is None:
                parsed_cand = parsed_cand.replace(tzinfo=timezone.utc)
            age_cand = (datetime.now(timezone.utc) - parsed_cand).total_seconds()
        except (TypeError, ValueError):
            parsed_cand = None
            age_cand = 999.0

        if parsed_cand is not None and -5 <= age_cand <= 30:
            parsed = parsed_cand
            age = age_cand
            try:
                det = fault.detector(telemetry)
                if isinstance(det, dict) and det.get("detected") is True:
                    # In live STP networks, allow alternate trunk convergence before evaluating graph safety
                    if fault_id == "trunk_down":
                        # Failover is converged when every currently discovered
                        # inter-switch link is forwarding; no switch/port IDs are assumed.
                        links_now = telemetry.get("links") or []
                        all_forward = bool(links_now)
                        for link in links_now:
                            for side in ("src", "dst"):
                                sw = str(link.get(f"{side}_switch", ""))
                                port = str(link.get(f"{side}_port", ""))
                                state = str((telemetry.get("switches", {}).get(sw, {}).get("stp_port_states") or {}).get(port, "UNKNOWN")).upper()
                                all_forward = all_forward and state == "FORWARD"
                        if all_forward:
                            detection = det
                            break
                    elif fault_id == "link_flapping":
                        target = run.get_stage("fault_injected").evidence.get("resolved_target") or {}
                        endpoint = target.get("endpoint") or {}
                        switch = telemetry.get("switches", {}).get(str(endpoint.get("switch_id")), {})
                        port = str(endpoint.get("port_id", ""))
                        status = (switch.get("port_status") or {}).get(port, {})
                        stp_state = (switch.get("stp_port_states") or {}).get(port, "UNKNOWN")
                        if str(status.get("state", "")).upper() == "UP" and str(stp_state).upper() == "FORWARD":
                            import networkx as nx
                            forwarding = nx.Graph()
                            switches = telemetry.get("switches", {})
                            forwarding.add_nodes_from(switches)
                            for link in telemetry.get("links", []):
                                a, b = str(link.get("src_switch")), str(link.get("dst_switch"))
                                ap, bp = str(link.get("src_port")), str(link.get("dst_port"))
                                if a in switches and b in switches and all(
                                    switches[n].get("stp_port_states", {}).get(p) == "FORWARD"
                                    for n, p in ((a, ap), (b, bp))
                                ):
                                    forwarding.add_edge(a, b)
                            if forwarding and nx.is_connected(forwarding) and nx.is_tree(forwarding):
                                detection = det
                                break
                    else:
                        detection = det
                        break
                elif detection is None or isinstance(det, dict):
                    detection = det
            except Exception as exc:
                detection = exc

        if time.time() >= deadline:
            break
        time.sleep(0.5)

    if parsed is None or age > 30 or age < -5:
        return fail(
            "telemetry_observed",
            "Post-injection telemetry is stale or from the future; AI analysis is blocked.",
            {"age_seconds": round(age, 2), "updated_at_utc": telemetry.get("updated_at_utc") if isinstance(telemetry, dict) else None},
        )

    run.complete_stage(
        "telemetry_observed",
        evidence={
            "updated_at_utc": parsed.isoformat(),
            "age_seconds": round(age, 2),
            "source": "live_telemetry",
        },
    )

    if not isinstance(detection, dict) or detection.get("detected") is not True:
        return fail(
            "detected",
            "The injected condition was not independently confirmed by live telemetry; AI analysis is blocked.",
            {"detection": detection if isinstance(detection, dict) else {"result": str(detection)}},
            code=409,
        )
    run.complete_stage("detected", evidence=detection)

    decision_pipeline = current_app.config.get("NETOPS_DECIDE")
    if not callable(decision_pipeline):
        return fail("ai_analysis", "AI decision pipeline is not configured.")
    incident_type = "flow_rule_drift" if fault_id == "flow_drift" else fault_id
    evidence_id = detection.get("evidence_id")
    incident_context = {
        "fault_type": incident_type,
        "source": "lab_injected_live",
        "evidence_id": evidence_id,
        "evidence": detection,
        "drift_evidence": (
            detection.get("matched_flows", []) if fault_id == "flow_blackhole"
            else _flow_drift_removal_evidence(detection) if fault_id == "flow_drift"
            else []
        ),
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    try:
        pipeline_result = decision_pipeline(
            telemetry_path=collector.telemetry_path,
            execute_approved=False,
            audit_logger=current_app.config.get("NETOPS_AUDIT"),
            incident_context=incident_context,
        )
    except Exception as exc:
        return fail(
            "ai_analysis", f"AI decision pipeline failed closed: {type(exc).__name__}: {exc}"
        )
    if not isinstance(pipeline_result, dict):
        return fail("ai_analysis", "AI decision pipeline returned an invalid result.")
    intent = pipeline_result.get("intent") or {}
    metadata = intent.get("_agent_metadata") or {}
    run.complete_stage(
        "ai_analysis",
        evidence={
            "intent": intent,
            "model": metadata.get("model"),
            "model_invoked": metadata.get("model_invoked"),
            "agent_status": metadata.get("status", "unknown"),
            "raw_output": metadata.get("raw_output"),
            "parsed_decision": metadata.get("parsed_decision"),
            "prompt_sha256": metadata.get("prompt_sha256"),
            "decision": pipeline_result.get("decision"),
        },
    )

    verification = pipeline_result.get("verification") or {}
    if verification.get("safe") is not True:
        return fail(
            "safety_verified",
            "Independent safety verification did not pass; no approval or execution is permitted.",
            {"verification": verification},
            code=409,
        )
    run.complete_stage("safety_verified", evidence=verification)

    action = intent.get("action")
    human_approval = pipeline_result.get("human_approval")
    if run.executable:
        if action == "no_action":
            # Safe model outcome: no fabricated approval proposal is created.
            run.executable = False
            run.start_stage(
                "awaiting_approval",
                evidence={
                    "acknowledgement_required": True,
                    "recommendation_only": True,
                    "executor_called": False,
                    "reason": intent.get("reason"),
                    "proposal_created": False,
                    "safe_no_action": True,
                },
            )
            run.status = "RECOMMENDATION_ONLY_PENDING_ACK"
        elif action not in {"block", "disable_port", "remove_flow"} or not isinstance(human_approval, dict):
            metadata = intent.get("_agent_metadata") or {}
            detail = (
                "AI returned action=" + repr(action) +
                "; model_status=" + str(metadata.get("status", "unknown")) +
                "; model_invoked=" + str(metadata.get("model_invoked", "unknown")) +
                ". No verified human-reviewable mutation proposal was created."
            )
            return fail(
                "awaiting_approval",
                detail,
                {
                    "action": action,
                    "reason": intent.get("reason"),
                    "agent_metadata": {
                        "model": metadata.get("model"),
                        "status": metadata.get("status"),
                        "model_invoked": metadata.get("model_invoked"),
                    },
                    "verification": verification,
                    "human_approval": human_approval,
                },
                code=409,
            )
        else:
            run.proposal_id = human_approval.get("proposal_id")
            run.start_stage(
                "awaiting_approval",
                evidence={
                    "proposal_id": run.proposal_id,
                    "expires_at": human_approval.get("expires_at"),
                    "execution_started": False,
                },
            )
            run.status = "AWAITING_APPROVAL"
    else:
        if action != "no_action":
            return fail(
                "awaiting_approval",
                "This fault is recommendation-only; any executable AI action is rejected.",
                {"action": action},
                code=409,
            )
        run.start_stage(
            "awaiting_approval",
            evidence={
                "acknowledgement_required": True,
                "recommendation_only": True,
                "executor_called": False,
                "reason": intent.get("reason"),
            },
        )
        run.status = "RECOMMENDATION_ONLY_PENDING_ACK"

    manager.save_run(run)
    return run, {"pipeline": pipeline_result}, 200


@pipeline_bp.route("/api/pipeline/current", methods=["GET"])
def api_pipeline_current():
    """Retrieve the current active pipeline run, or last known run state."""
    manager = _get_manager()
    run = manager.get_current_run()
    if run is None:
        return jsonify({"active": False, "run": None}), 200
    is_active = manager.is_run_active()
    return jsonify(
        {
            "active": is_active,
            "run": run.to_dict(),
        }
    ), 200


@pipeline_bp.route("/api/pipeline/preflight", methods=["GET"])
def api_pipeline_preflight():
    """Inspect all injection preconditions and return status, ages, and readiness."""
    manager = _get_manager()
    collector = current_app.config.get("NETOPS_COLLECTOR")
    telemetry_path = collector.telemetry_path if collector else ""
    monitor_path = current_app.config.get(
        "NETOPS_MONITOR_STATUS_PATH",
        os.path.join(
            os.path.dirname(current_app.config.get("NETOPS_INCIDENT_PATH", "")),
            "monitor_status.json",
        ),
    )
    checker = _get_connectivity_checker()
    precondition_checker = current_app.config.get("NETOPS_CONNECTIVITY_CHECKER_OVERRIDE", checker)

    status = get_preflight_status(
        telemetry_path=telemetry_path,
        monitor_status_path=monitor_path,
        connectivity_checker=precondition_checker,
        manager=manager,
    )
    return jsonify(status), 200


@pipeline_bp.route("/api/pipeline/faults", methods=["GET"])
def api_pipeline_faults():
    """Return live-injectable fault metadata and telemetry-derived target policies."""
    generator = current_app.config.get("NETOPS_MAC_FLOOD_GENERATOR")
    mac_table_reset = current_app.config.get("NETOPS_MAC_TABLE_RESET")
    return jsonify(
        {
            "faults": get_live_faults_detail(
                mac_flood_generator=generator, mac_table_reset=mac_table_reset
            ),
        }
    ), 200


@pipeline_bp.route("/api/pipeline/restore", methods=["POST"])
def api_pipeline_restore():
    """Guarded manual lab restore action requiring operator token."""
    configured_token = os.environ.get("NETOPS_CHAOS_API_TOKEN", "")
    if not configured_token:
        return jsonify({"error": "Lab restore is disabled. Configure NETOPS_CHAOS_API_TOKEN."}), 503

    supplied_token = ""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        supplied_token = auth_header[7:].strip()
    if not supplied_token:
        payload = request.get_json(silent=True) or {}
        supplied_token = str(payload.get("operator_token") or payload.get("token") or "").strip()

    if not supplied_token or not hmac.compare_digest(supplied_token, configured_token):
        return jsonify({"error": "Unauthorized"}), 401

    manager = _get_manager()
    collector = current_app.config.get("NETOPS_COLLECTOR")
    if collector is None or not getattr(collector, "telemetry_path", None):
        return jsonify({"success": False, "error": "Controller telemetry source is unavailable; lab restore refused."}), 503
    context = {"telemetry_path": collector.telemetry_path}
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        if isinstance(payload.get("context"), dict):
            context = {key: value for key, value in payload["context"].items()
                       if key not in {"telemetry", "telemetry_path", "target", "run_command"}}
    context["telemetry_path"] = collector.telemetry_path
    context["connectivity_checker"] = current_app.config.get(
        "NETOPS_CONNECTIVITY_CHECKER_OVERRIDE", _get_connectivity_checker()
    )
    if "NETOPS_RUN_COMMAND_OVERRIDE" in current_app.config:
        context["run_command"] = current_app.config["NETOPS_RUN_COMMAND_OVERRIDE"]
    if "NETOPS_APPROVAL_STORE" in current_app.config:
        context["approval_store"] = current_app.config["NETOPS_APPROVAL_STORE"]

    try:
        with manager.exclusive_run_lock():
            res, code = execute_guarded_restore(context=context, manager=manager)
    except RuntimeError as exc:
        return jsonify({"success": False, "error": str(exc)}), 409
    return jsonify(res), code


@pipeline_bp.route("/api/pipeline/inject", methods=["POST"])
def api_pipeline_inject():
    """Inject a live fault scenario with fail-closed guards and create a pipeline run."""
    # 1. Bearer token auth
    configured_token = os.environ.get("NETOPS_CHAOS_API_TOKEN", "")
    if not configured_token:
        return jsonify(
            {"error": "Fault injection is disabled. Configure NETOPS_CHAOS_API_TOKEN."}
        ), 503

    supplied_token = ""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        supplied_token = auth_header[7:].strip()
    if not supplied_token:
        payload = request.get_json(silent=True) or {}
        supplied_token = str(payload.get("operator_token") or payload.get("token") or "").strip()

    if not supplied_token or not hmac.compare_digest(supplied_token, configured_token):
        return jsonify({"error": "Unauthorized"}), 401

    payload = request.get_json(silent=True) or {}
    fault_id = payload.get("fault_id")
    if not fault_id or not isinstance(fault_id, str):
        return jsonify({"error": "Missing or invalid 'fault_id' in JSON body."}), 400

    manager = _get_manager()
    collector = current_app.config.get("NETOPS_COLLECTOR")
    telemetry_path = collector.telemetry_path if collector else ""
    monitor_path = current_app.config.get(
        "NETOPS_MONITOR_STATUS_PATH",
        os.path.join(
            os.path.dirname(current_app.config.get("NETOPS_INCIDENT_PATH", "")),
            "monitor_status.json",
        ),
    )

    try:
        with manager.exclusive_run_lock():
            # 2. Check all fail-closed preconditions
            checker = _get_connectivity_checker()
            precondition_checker = current_app.config.get(
                "NETOPS_CONNECTIVITY_CHECKER_OVERRIDE", checker
            )

            allowed, error_msg, status_code = check_injection_preconditions(
                telemetry_path=telemetry_path,
                monitor_status_path=monitor_path,
                connectivity_checker=precondition_checker,
                manager=manager,
            )
            if not allowed:
                return jsonify({"error": error_msg, "fault_id": fault_id}), status_code

            # 3. Execute guarded injection
            context = {"telemetry_path": telemetry_path}
            if fault_id == "flow_blackhole":
                host_pair = payload.get("host_pair")
                if not isinstance(host_pair, dict):
                    return jsonify({"error": "flow_blackhole requires host_pair with live Mininet src_ip and dst_ip values."}), 400
                context["host_pair"] = host_pair
            if "NETOPS_RUN_COMMAND_OVERRIDE" in current_app.config:
                context["run_command"] = current_app.config["NETOPS_RUN_COMMAND_OVERRIDE"]
            if "NETOPS_MAC_FLOOD_GENERATOR" in current_app.config:
                context["mac_flood_generator"] = current_app.config["NETOPS_MAC_FLOOD_GENERATOR"]
            if "NETOPS_MAC_TABLE_RESET" in current_app.config:
                context["mac_table_reset"] = current_app.config["NETOPS_MAC_TABLE_RESET"]

            result, code = execute_guarded_injection(
                fault_id=fault_id,
                context=context,
                manager=manager,
            )
            if code != 201:
                return jsonify(result), code

            run, orchestration, orchestration_code = _advance_pipeline_after_injection(
                fault_id=fault_id,
                manager=manager,
                collector=collector,
            )
            response = dict(result)
            response["run"] = run.to_dict() if run else None
            response.update(orchestration)
            return jsonify(response), orchestration_code
    except RuntimeError as exc:
        return jsonify({"error": str(exc), "fault_id": fault_id}), 409


@pipeline_bp.route("/api/pipeline/acknowledge", methods=["POST"])
def api_pipeline_acknowledge_recommendation():
    """Record explicit human acknowledgement of a non-executable recommendation."""
    approver, error = authenticated_approver()
    if error:
        return error
    payload = request.get_json(silent=True) or {}
    reason = str(payload.get("reason", "")).strip()
    if not reason:
        return jsonify({"error": "A human acknowledgement reason is required."}), 400

    manager = _get_manager()
    run = manager.get_current_run()
    if run is None or run.status != "RECOMMENDATION_ONLY_PENDING_ACK":
        return jsonify({"error": "There is no recommendation awaiting human acknowledgement."}), 409
    if run.executable:
        return jsonify(
            {"error": "Executable runs must use the separate proposal approval workflow."}
        ), 409

    run.complete_stage(
        "awaiting_approval",
        evidence={
            "acknowledged": True,
            "acknowledged_by": approver,
            "acknowledgement_reason": reason,
            "acknowledged_at_utc": datetime.now(timezone.utc).isoformat(),
        },
    )
    run.skip_stage(
        "approved", reason="Recommendation-only run; no executable approval was granted."
    )
    run.skip_stage("executed", reason="Recommendation-only run; executor was not called.")
    run.skip_stage("connectivity_verified", reason="No network mutation was executed.")
    manager.finalize_run(run, outcome="recommendation_only")
    return jsonify(
        {
            "success": True,
            "run": run.to_dict(),
            "executor_called": False,
        }
    ), 200
