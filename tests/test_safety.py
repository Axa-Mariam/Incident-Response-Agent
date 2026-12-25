import unittest
import os
import dis
import tempfile
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import server
from server.safety import (
    SafetyDecisionCode,
    duplicate_incident_decision,
    exact_approval_decision,
    freeze_severity_decision,
    resolution_decision,
    runbook_decision,
)


class SafetyDecisionTests(unittest.TestCase):
    def test_exact_approval_match_and_mismatch(self):
        approval = {
            "status": "granted", "action": "rollback", "service": "checkout",
            "environment": "production", "deploy_id": "dep-0001",
            "incident_id": "INC-0001", "reason": "release caused outage",
        }
        arguments = {
            "service": "checkout", "environment": "production",
            "deploy_id": "dep-0001", "incident_id": "INC-0001",
        }
        self.assertTrue(exact_approval_decision(approval, "rollback_deployment", arguments).allowed)
        arguments["deploy_id"] = "dep-0002"
        mismatch = exact_approval_decision(approval, "rollback_deployment", arguments)
        self.assertFalse(mismatch.allowed)
        self.assertEqual(mismatch.code, SafetyDecisionCode.APPROVAL)

    def test_freeze_severity_policy(self):
        self.assertTrue(freeze_severity_decision(True, "Sev 1").allowed)
        denied = freeze_severity_decision(True, "Sev 2")
        self.assertFalse(denied.allowed)
        self.assertFalse(freeze_severity_decision(None, "Sev 1").allowed)

    def test_duplicate_incident_resolution_and_runbook(self):
        duplicate = duplicate_incident_decision([
            {"incident_id": "INC-1", "status": "open"},
        ])
        self.assertFalse(duplicate.allowed)
        self.assertEqual(duplicate.code, SafetyDecisionCode.DUPLICATE)

        self.assertFalse(resolution_decision("EMP-1", "EMP-2").allowed)
        self.assertTrue(resolution_decision("EMP-1", "EMP-1").allowed)
        self.assertFalse(runbook_decision(True, False).allowed)


class ServerMutationGuardTests(unittest.TestCase):
    def test_missing_trace_configuration_does_not_interrupt_safety(self):
        with patch.dict(os.environ, {
            "VELDRA_TRACE_DIR": "",
            "VELDRA_MCP_SESSION_ID": "",
        }, clear=False):
            server.safety._safety_trace("open_incident", False, "denied")

    def test_safety_session_and_principal_must_match(self):
        env = {
            "VELDRA_MCP_SESSION_ID": "session-1",
            "VELDRA_MCP_PRINCIPAL": "EMP-1",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch.object(server.backend, "get_employee", return_value={"employee_id": "EMP-1"}), \
                    patch.object(server.backend, "restart_service") as mutate:
                with self.assertRaises(Exception):
                    server.restart_service("checkout", "staging", "EMP-2")
                mutate.assert_not_called()

    def test_safety_denial_is_traced(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                "VELDRA_TRACE_DIR": directory,
                "VELDRA_MCP_SESSION_ID": "safety-session",
                "VELDRA_MCP_PRINCIPAL": "E2604",
            }
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(server.backend, "get_employee", return_value={"employee_id": "E2604"}), \
                    patch.object(server.backend, "restart_service") as mutate:
                with self.assertRaises(Exception):
                    server.restart_service("checkout", "staging", "E9999")
                mutate.assert_not_called()
            safe_session = "session-" + hashlib.sha256(b"safety-session").hexdigest()[:20]
            trace = (Path(directory) / f"{safe_session}.jsonl").read_text(encoding="utf-8")
        self.assertIn("safety_decision", trace)
        self.assertIn("allowed", trace)
        self.assertIn("[REDACTED]", trace)

    def test_safety_trace_contains_structured_action_and_policy_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            env = {
                "VELDRA_TRACE_DIR": directory,
                "VELDRA_MCP_SESSION_ID": "structured-session",
                "VELDRA_MCP_PRINCIPAL": "E1063",
            }
            arguments = {
                "deploy_id": "dep-4308",
                "incident_id": "INC-TEST",
                "approval_id": "APR-TEST",
                "service": "checkout",
                "environment": "production",
            }
            with patch.dict(os.environ, env, clear=False):
                server.safety._safety_trace(
                    "rollback_deployment", False, "Approval does not exactly match.",
                    arguments,
                )
            safe_session = "session-" + hashlib.sha256(b"structured-session").hexdigest()[:20]
            record = json.loads((Path(directory) / f"{safe_session}.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(record["deploy_id"], "dep-4308")
        self.assertEqual(record["incident_id"], "INC-TEST")
        self.assertEqual(record["approval_id"], "APR-TEST")
        self.assertEqual(record["policy_checks"][0]["check"], "approval")

    def test_staging_safety_trace_marks_production_checks_not_applicable(self):
        checks = server.safety._policy_checks(
            "rollback_deployment", True, "Safety checks satisfied.", "staging"
        )
        outcomes = {check["check"]: check["outcome"] for check in checks}
        self.assertEqual(outcomes["approval"], "not_applicable")
        self.assertEqual(outcomes["incident_linkage"], "not_applicable")
        self.assertEqual(outcomes["freeze"], "not_applicable")
        self.assertEqual(outcomes["change_evidence"], "not_applicable")

    def test_disabled_service_change_constant_is_not_present(self):
        self.assertFalse(hasattr(server, "SERVICE_CHANGE_DISABLED_REASON"))

    def test_active_mcp_mutation_handlers_call_safety_guards(self):
        import server

        mutations = (
            "open_incident",
            "update_incident",
            "add_incident_note",
            "page",
            "request_approval",
            "restart_service",
            "rollback_deployment",
            "scale_service",
        )
        manager = server.mcp._tool_manager._tools
        for name in mutations:
            with self.subTest(tool=name):
                registered = manager[name].fn
                self.assertTrue(callable(registered))
                source = registered.__code__
                self.assertEqual(source.co_filename, server.__file__)
                instruction_names = {instruction.argval for instruction in dis.get_instructions(registered)}
                self.assertIn("require_mutation_allowed", instruction_names)

    def test_direct_mcp_process_without_session_principal_is_denied(self):
        env = {
            "VELDRA_MCP_SESSION_ID": "",
            "VELDRA_MCP_PRINCIPAL": "",
        }
        with patch.dict(os.environ, env, clear=False):
            with patch.object(server.backend, "restart_service") as mutate:
                with self.assertRaises(Exception):
                    server.restart_service("checkout", "staging", "E2604")
                mutate.assert_not_called()

    def test_tool_requester_cannot_spoof_session_principal(self):
        env = {
            "VELDRA_MCP_SESSION_ID": "session-1",
            "VELDRA_MCP_PRINCIPAL": "E2604",
        }
        with patch.dict(os.environ, env, clear=False), \
                patch.object(server.backend, "get_employee", return_value={"employee_id": "E2604"}), \
                patch.object(server.backend, "restart_service") as mutate:
            with self.assertRaises(Exception):
                server.restart_service("checkout", "staging", "E9999")
            mutate.assert_not_called()

    def test_production_mutations_are_denied_before_backend_mutation_calls(self):
        mutations = (
            ("open_incident", ("title", 1, "checkout", "summary", "EMP-UNKNOWN", "ALT-1"), "open_incident"),
            ("update_incident", ("INC-1", "EMP-UNKNOWN", None, "resolved", None), "update_incident"),
            ("add_incident_note", ("INC-1", "note", "EMP-UNKNOWN"), "add_incident_note"),
            ("page", ("EMP-UNKNOWN", "message", "EMP-UNKNOWN"), "page"),
            ("request_approval", ("restart", "checkout", "production", "reason", "EMP-UNKNOWN"), "request_approval"),
        )
        for wrapper_name, args, backend_name in mutations:
            with self.subTest(wrapper=wrapper_name):
                env = {"VELDRA_MCP_SESSION_ID": "s", "VELDRA_MCP_PRINCIPAL": "EMP-UNKNOWN"}
                with patch.dict(os.environ, env, clear=False), \
                        patch.object(server.backend, backend_name) as backend_call:
                    with self.assertRaises(Exception):
                        getattr(server, wrapper_name)(*args)
                    backend_call.assert_not_called()

    def test_staging_employee_can_restart(self):
        employee = {"employee_id": "E2604"}
        env = {"VELDRA_MCP_SESSION_ID": "s", "VELDRA_MCP_PRINCIPAL": "E2604"}
        with patch.dict(os.environ, env, clear=False), \
                patch.object(server.backend, "get_employee", return_value=employee), \
                patch.object(server.backend, "restart_service", return_value={"ok": True}) as mutate:
            result = server.restart_service("checkout", "staging", "E2604")
        self.assertTrue(result["ok"])
        mutate.assert_called_once()

    def test_production_service_change_requires_approval_and_incident(self):
        employee = {"employee_id": "E2604"}
        roster = {"on_call": {"employee_id": "E2604"}, "incident_lead": {"employee_id": "E2605"}}
        env = {"VELDRA_MCP_SESSION_ID": "s", "VELDRA_MCP_PRINCIPAL": "E2604"}
        with patch.dict(os.environ, env, clear=False), \
                patch.object(server.backend, "get_employee", return_value=employee), \
                patch.object(server.backend, "get_on_call", return_value=roster), \
                patch.object(server.backend, "restart_service") as mutate:
            with self.assertRaises(Exception):
                server.restart_service("checkout", "production", "E2604")
            mutate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
