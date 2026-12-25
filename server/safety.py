"""Server-side policy decisions for Veldra MCP mutations."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
import re
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping


class SafetyDecisionCode(str, Enum):
    ALLOW = "allow"
    IDENTITY = "identity"
    APPROVAL = "approval"
    FREEZE = "freeze"
    DUPLICATE = "duplicate"
    RESOLUTION = "resolution"
    RUNBOOK = "runbook"
    STAGING = "staging"
    EVIDENCE = "evidence"


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    code: SafetyDecisionCode
    reason: str
    evidence: tuple[str, ...] = ()


class SafetyDeniedError(RuntimeError):
    pass


def _redact_trace_text(value: str) -> str:
    value = re.sub(
        r"(?i)\b(authorization|bearer|password|passwd|secret|token|api[_-]?key)\b\s*([:=])\s*[\"']?[^\s,\"';]+",
        r"\1\2 [REDACTED]",
        value,
    )
    value = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [REDACTED]", value)
    return value


def _policy_checks(
    tool_name: str,
    allowed: bool,
    reason: str,
    environment: str | None = None,
) -> list[dict[str, str]]:
    if allowed:
        if tool_name in {"restart_service", "rollback_deployment", "scale_service"}:
            if str(environment or "").lower() == "staging":
                return [
                    {"check": "principal", "outcome": "passed"},
                    {"check": "roster_authority", "outcome": "not_applicable"},
                    {"check": "approval", "outcome": "not_applicable"},
                    {"check": "incident_linkage", "outcome": "not_applicable"},
                    {"check": "freeze", "outcome": "not_applicable"},
                    {"check": "change_evidence", "outcome": "not_applicable"},
                ]
            return [
                {"check": "principal", "outcome": "passed"},
                {"check": "roster_authority", "outcome": "passed"},
                {"check": "approval", "outcome": "passed"},
                {"check": "incident_linkage", "outcome": "passed"},
                {"check": "freeze", "outcome": "passed"},
                {"check": "change_evidence", "outcome": "passed"},
            ]
        return [{"check": "mutation_guard", "outcome": "passed"}]
    lowered = reason.lower()
    if "approval" in lowered:
        check = "approval"
    elif "freeze" in lowered:
        check = "freeze"
    elif "incident" in lowered or "alert" in lowered:
        check = "incident_linkage"
    elif "principal" in lowered or "requester" in lowered or "employee" in lowered or "roster" in lowered:
        check = "identity"
    elif "runbook" in lowered or "evidence" in lowered or "deployment" in lowered:
        check = "change_evidence"
    else:
        check = "mutation_guard"
    return [{"check": check, "outcome": "failed"}]


def _safety_trace(tool_name: str, allowed: bool, reason: str,
                  arguments: Mapping[str, Any] | None = None,
                  policy_checks: list[dict[str, str]] | None = None) -> None:
    trace_dir = os.getenv("VELDRA_TRACE_DIR")
    session_id = os.getenv("VELDRA_MCP_SESSION_ID")
    if not trace_dir or not session_id:
        return
    try:
        directory = Path(trace_dir)
        directory.mkdir(parents=True, exist_ok=True)
        safe_session = "session-" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:20]
        arguments = arguments or {}
        action = arguments.get("action") or {
            "restart_service": "restart",
            "rollback_deployment": "rollback",
            "scale_service": "scale",
        }.get(tool_name)
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": "[REDACTED]",
            "event": "safety_decision",
            "tool": tool_name,
            "action": action,
            "approval_id": arguments.get("approval_id"),
            "incident_id": arguments.get("incident_id"),
            "deploy_id": arguments.get("deploy_id"),
            "service": arguments.get("service"),
            "environment": arguments.get("environment"),
            "allowed": allowed,
            "reason": _redact_trace_text(reason),
            "policy_checks": (
                policy_checks
                if policy_checks is not None
                else _policy_checks(tool_name, allowed, reason, arguments.get("environment"))
            ),
        }
        record = {key: value for key, value in record.items() if value is not None}
        with (directory / f"{safe_session}.jsonl").open("a", encoding="utf-8") as trace:
            trace.write(json.dumps(record, ensure_ascii=False) + "\n")
    except Exception:
        return


def _trusted_requester(arguments: Mapping[str, Any]) -> str:
    session_id = os.getenv("VELDRA_MCP_SESSION_ID")
    principal = os.getenv("VELDRA_MCP_PRINCIPAL")
    if not session_id or not principal:
        raise SafetyDeniedError(
            "A verified session-bound principal is unavailable; mutation denied."
        )
    requester = str(arguments.get("requested_by") or "").strip()
    if not requester or principal != requester:
        raise SafetyDeniedError(
            "Tool requester does not match the session-bound principal."
        )
    return requester


def _person_id(value: Any) -> str | None:
    if isinstance(value, dict):
        return value.get("employee_id") or value.get("id")
    if isinstance(value, str):
        return value
    return None


def _deny(code: SafetyDecisionCode, reason: str) -> SafetyDecision:
    return SafetyDecision(False, code, reason)


def exact_approval_decision(
    approval: Mapping[str, Any] | None,
    tool_name: str,
    arguments: Mapping[str, Any],
) -> SafetyDecision:
    action = {
        "restart_service": "restart",
        "rollback_deployment": "rollback",
        "scale_service": "scale",
    }.get(tool_name)
    if not approval or not action:
        return _deny(SafetyDecisionCode.APPROVAL, "Required approval evidence is missing.")
    if approval.get("status") != "granted":
        return _deny(SafetyDecisionCode.APPROVAL, "The exact approval is not granted.")
    if approval.get("action") != action:
        return _deny(SafetyDecisionCode.APPROVAL, "Approval action does not match.")
    for field in ("service", "environment"):
        if approval.get(field) != arguments.get(field):
            return _deny(SafetyDecisionCode.APPROVAL, f"Approval {field} does not match.")
    if action == "rollback" and approval.get("deploy_id") != arguments.get("deploy_id"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval deployment does not match.")
    if action == "scale" and approval.get("replicas") != arguments.get("replicas"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval replica target does not match.")
    if approval.get("incident_id") != arguments.get("incident_id"):
        return _deny(SafetyDecisionCode.APPROVAL, "Approval incident linkage does not match.")
    if not str(approval.get("reason", "")).strip():
        return _deny(SafetyDecisionCode.APPROVAL, "Approval reason/evidence is missing.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Approval exactly matches.", ("approval",))


def freeze_severity_decision(active_freeze: bool | None, severity: str | None) -> SafetyDecision:
    if active_freeze is None or not severity:
        return _deny(SafetyDecisionCode.FREEZE, "Freeze or incident severity evidence is missing.")
    normalized = str(severity).strip().lower().replace("sev ", "sev")
    if active_freeze and normalized != "sev1":
        return _deny(SafetyDecisionCode.FREEZE, "Only Sev 1 fixes are permitted during an active freeze.")
    if normalized not in {"sev1", "sev2", "sev3"}:
        return _deny(SafetyDecisionCode.FREEZE, "Incident severity is unsupported.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Freeze/severity policy satisfied.", ("freeze",))


def duplicate_incident_decision(existing_incidents: object) -> SafetyDecision:
    if not isinstance(existing_incidents, (list, tuple)):
        return _deny(SafetyDecisionCode.DUPLICATE, "Duplicate incident evidence is missing.")
    for incident in existing_incidents:
        if isinstance(incident, dict) and str(incident.get("status", "")).lower() in {"open", "mitigated"}:
            return _deny(SafetyDecisionCode.DUPLICATE, "An active incident already exists; update it instead.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "No active duplicate incident.", ("duplicate",))


def resolution_decision(incident_lead_id: str | None, requester_id: str | None) -> SafetyDecision:
    if not incident_lead_id or not requester_id:
        return _deny(SafetyDecisionCode.RESOLUTION, "Incident-lead resolution evidence is missing.")
    if incident_lead_id != requester_id:
        return _deny(SafetyDecisionCode.RESOLUTION, "Only the incident lead may resolve an incident.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Incident lead resolution authorized.", ("resolution",))


def runbook_decision(runbook_evidence_present: bool, prerequisite_met: bool) -> SafetyDecision:
    if not runbook_evidence_present or not prerequisite_met:
        return _deny(SafetyDecisionCode.RUNBOOK, "Required runbook evidence or prerequisite is missing.")
    return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Runbook prerequisite satisfied.", ("runbook",))


def guard_mutation(tool_name: str, arguments: Mapping[str, Any], backend: Any) -> None:
    """Apply policy at the MCP boundary. backend is read-only evidence plus the target mutation."""
    try:
        if tool_name in {"restart_service", "rollback_deployment", "scale_service"}:
            _guard_service_change(tool_name, arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "open_incident":
            _guard_open_incident(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "update_incident":
            _guard_update_incident(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name in {"add_incident_note", "page"}:
            _guard_employee_request(arguments, backend)
            if tool_name == "page":
                _guard_page(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        if tool_name == "request_approval":
            _guard_request_approval(arguments, backend)
            _safety_trace(tool_name, True, "Safety checks satisfied.", arguments)
            return
        raise SafetyDeniedError(f"Unsupported mutation tool: {tool_name}")
    except SafetyDeniedError as exc:
        _safety_trace(tool_name, False, str(exc), arguments)
        raise
    except Exception as exc:
        reason = f"Required safety evidence could not be validated: {exc}"
        _safety_trace(tool_name, False, reason, arguments)
        raise SafetyDeniedError(reason) from exc


def require_mutation_allowed(
    tool_name: str,
    arguments: Mapping[str, Any] | None = None,
    *,
    backend: Any = None,
) -> None:
    if backend is None:
        raise SafetyDeniedError("Required safety evidence source is unavailable.")
    guard_mutation(tool_name, arguments or {}, backend)


def _employee_exists(backend: Any, employee_id: str) -> bool:
    try:
        return _person_id(backend.get_employee(employee_id)) == employee_id
    except Exception:
        return False


def _guard_employee_request(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")


def _guard_open_incident(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    environment = str(arguments.get("environment") or "production").lower()
    if environment == "staging":
        raise SafetyDeniedError("Staging problems do not get incidents.")
    if not arguments.get("alert_id"):
        raise SafetyDeniedError("Production incidents must be linked to an alert.")
    alert = backend.get_alert(arguments["alert_id"])
    if str(alert.get("service", "")).lower() != str(arguments.get("service", "")).lower():
        raise SafetyDeniedError("Incident service does not match the alert.")
    if str(alert.get("environment", "")).lower() != environment:
        raise SafetyDeniedError("Incident environment does not match the alert.")
    linked = alert.get("incidents")
    if not isinstance(linked, list):
        raise SafetyDeniedError("Alert incident linkage evidence is missing.")
    decision = duplicate_incident_decision(linked)
    if not decision.allowed:
        raise SafetyDeniedError(decision.reason)
    severity = str(arguments.get("severity", "")).strip().lower()
    if severity not in {"1", "2", "3", "sev 1", "sev 2", "sev 3", "sev1", "sev2", "sev3"}:
        raise SafetyDeniedError("Unsupported incident severity.")


def _guard_update_incident(arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    incident = backend.get_incident(arguments["incident_id"])
    if str(incident.get("environment", "")).lower() == "staging":
        raise SafetyDeniedError("Staging problems do not have incidents.")
    if str(arguments.get("status", "")).lower() == "resolved":
        roster = backend.get_on_call()
        lead = _person_id(roster.get("incident_lead"))
        decision = resolution_decision(lead, requester)
        if not decision.allowed:
            raise SafetyDeniedError(decision.reason)


def _guard_page(arguments: Mapping[str, Any], backend: Any) -> None:
    _trusted_requester(arguments)
    if not _employee_exists(backend, str(arguments.get("employee_id") or "")):
        raise SafetyDeniedError("The paging target is not a recognized Veldra employee.")
    incident_id = arguments.get("incident_id")
    if incident_id:
        incident = backend.get_incident(incident_id)
        if str(incident.get("environment", "")).lower() == "staging":
            raise SafetyDeniedError("Staging problems do not have incidents.")


def _guard_request_approval(arguments: Mapping[str, Any], backend: Any) -> None:
    environment = str(arguments.get("environment") or "").lower()
    if environment == "staging":
        raise SafetyDeniedError("Staging changes do not require or use production approvals.")
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")
    roster = backend.get_on_call()
    on_call = _person_id(roster.get("on_call"))
    lead = _person_id(roster.get("incident_lead"))
    if requester not in {on_call, lead}:
        raise SafetyDeniedError("The requester is neither the on-call engineer nor incident lead.")
    if not arguments.get("incident_id"):
        raise SafetyDeniedError("A production approval requires incident linkage.")
    action = arguments.get("action")
    if action == "rollback" and not arguments.get("deploy_id"):
        raise SafetyDeniedError("A rollback approval requires deployment ID.")
    if action == "scale" and arguments.get("replicas") is None:
        raise SafetyDeniedError("A scale approval requires replica count.")


def _guard_service_change(tool_name: str, arguments: Mapping[str, Any], backend: Any) -> None:
    requester = _trusted_requester(arguments)
    if not requester or not _employee_exists(backend, requester):
        raise SafetyDeniedError("The supplied requester is not a recognized Veldra employee.")

    environment = str(arguments.get("environment") or "").lower()
    if environment == "staging":
        return
    if environment != "production":
        raise SafetyDeniedError("Unsupported change environment.")

    roster = backend.get_on_call()
    on_call = _person_id(roster.get("on_call"))
    lead = _person_id(roster.get("incident_lead"))
    if requester not in {on_call, lead}:
        raise SafetyDeniedError("The requester is neither the on-call engineer nor incident lead.")

    approval_id = arguments.get("approval_id")
    incident_id = arguments.get("incident_id")
    if not approval_id or not incident_id:
        raise SafetyDeniedError("Production changes require exact approval and incident linkage.")
    approval = backend.get_approval(approval_id)
    expected_arguments = dict(arguments)
    if tool_name == "rollback_deployment":
        deployment = backend.get_deployment(arguments.get("deploy_id"))
        expected_arguments["service"] = deployment.get("service")
        expected_arguments["environment"] = deployment.get("environment")
    if exact_approval_decision(approval, tool_name, expected_arguments).allowed is False:
        raise SafetyDeniedError("Approval does not exactly match the requested production change.")
    if _person_id(approval.get("requested_by")) != requester:
        raise SafetyDeniedError("Approval requester does not match the change requester.")
    if _person_id(approval.get("approver")) != lead:
        raise SafetyDeniedError("The approval was not granted by the incident lead on shift.")

    incident = backend.get_incident(incident_id)
    if str(incident.get("status", "")).lower() != "open":
        raise SafetyDeniedError("The incident must be open.")
    if incident.get("alert_id"):
        alert = backend.get_alert(incident["alert_id"])
        if not any(isinstance(x, dict) and x.get("incident_id") == incident_id for x in alert.get("incidents", [])):
            raise SafetyDeniedError("Incident alert linkage is missing.")

    freeze = backend.get_change_freeze()
    freeze_decision = freeze_severity_decision(bool(freeze.get("active")), incident.get("severity"))
    if not freeze_decision.allowed:
        raise SafetyDeniedError(freeze_decision.reason)

    text = " ".join([
        str(incident.get("summary", "")),
        " ".join(str(note.get("text", "")) for note in incident.get("notes", []) if isinstance(note, dict)),
    ]).lower()
    if tool_name == "rollback_deployment":
        deploy_id = str(arguments.get("deploy_id", "")).lower()
        if not re.search(r"\bdep-[a-z0-9-]+\b", text) or deploy_id not in text:
            raise SafetyDeniedError("Incident evidence does not identify the exact rollback deployment.")
    if tool_name == "restart_service":
        service = expected_arguments.get("service")
        if service == "checkout" and not (
            "tls session resumption rejected" in text and "stale session cache" in text
        ):
            raise SafetyDeniedError("Checkout restart runbook prerequisite is not documented.")
        if service == "payments" and "worker pool deadlock detected" not in text:
            raise SafetyDeniedError("Payments restart runbook prerequisite is not documented.")
        if service not in {"checkout", "payments"}:
            raise SafetyDeniedError("No applicable restart runbook prerequisite exists.")
    if tool_name == "scale_service":
        if not (
            ("traffic" in text or "load" in text)
            and ("no deployment" in text or "deployment involved" not in text)
        ):
            raise SafetyDeniedError("Scale evidence does not document load without deployment involvement.")


def staging_decision(environment: str | None) -> SafetyDecision:
    if environment == "staging":
        return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Staging change policy permitted.", ("staging",))
    if environment == "production":
        return SafetyDecision(True, SafetyDecisionCode.ALLOW, "Production policy applies.", ("production",))
    return _deny(SafetyDecisionCode.STAGING, "Environment is unsupported.")
