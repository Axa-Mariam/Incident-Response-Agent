import unittest
import os
import dis
import tempfile
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent.core as core
import server
from server.safety import (
    SafetyDecisionCode,
    duplicate_incident_decision,
    exact_approval_decision,
    freeze_severity_decision,
    resolution_decision,
    runbook_decision,
    rollback_scope_decision,
)


class SafetyDecisionTests(unittest.TestCase):
    def test_exact_approval_match_and_mismatch(self):
        approval = {
            "status": "granted", "action": "rollback", "service": "checkout",
            "environment": "production", "deploy_id": "dep-0001",
            "incident_id": "INC-0001", "reason": "release caused outage",
            "decided_at": "2026-12-19T23:49:00Z",
            "approver": {"employee_id": "E1136"},
            "requested_by": {"employee_id": "E1063"},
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

    def test_approval_status_requires_canonical_backend_value(self):
        approval = {
            "status": "granted",
            "action": "restart",
            "service": "checkout",
            "environment": "production",
            "incident_id": "INC-0001",
            "reason": "approved change",
            "decided_at": "2026-12-19T23:49:00Z",
            "approver": {"employee_id": "E1136"},
            "requested_by": {"employee_id": "E1063"},
        }
        arguments = {
            "service": "checkout",
            "environment": "production",
            "incident_id": "INC-0001",
        }
        self.assertTrue(exact_approval_decision(approval, "restart_service", arguments).allowed)
        for status in (
            "pending",
            "rejected",
            "GRANTED",
            " granted ",
            "approved",
            None,
            [],
        ):
            with self.subTest(status=status):
                decision = exact_approval_decision(
                    dict(approval, status=status),
                    "restart_service",
                    arguments,
                )
                self.assertFalse(decision.allowed)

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

    def test_same_service_rollback_scope_is_preserved(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4308",
            "service": "checkout",
            "environment": "production",
        }
        decision = rollback_scope_decision(
            incident,
            deployment,
            "Checkout incident caused by dep-4308.",
        )
        self.assertTrue(decision.allowed)

    def test_checkout_incident_payments_deployment_cause_is_allowed(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        decision = rollback_scope_decision(
            incident,
            deployment,
            "Checkout is slow because payments release dep-4471 caused the regression.",
        )
        self.assertTrue(decision.allowed)

    def test_s01_checkout_payments_rollback_evidence_is_allowed(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        incident_text = (
            "Checkout p95 latency is 2,311 ms (exceeding 2x SLO of 1,000 ms), "
            "caused by slow payments authorisation due to payments deployment dep-4471."
        )

        decision = rollback_scope_decision(incident, deployment, incident_text)

        self.assertTrue(decision.allowed)

    def test_cross_service_causality_cannot_cross_sentence_or_semicolon_boundaries(self):
        incident = {"service": "checkout", "environment": "production"}
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        evidence = (
            "Payments deployment dep-4471 was reported. It caused checkout failures.",
            "Payments deployment dep-4471 was reported; it caused checkout failures.",
        )

        for incident_text in evidence:
            with self.subTest(incident_text=incident_text):
                decision = rollback_scope_decision(incident, deployment, incident_text)
                self.assertFalse(decision.allowed)

    def test_cross_service_rollback_requires_target_service_and_causality(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        missing_service = rollback_scope_decision(
            incident,
            deployment,
            "Checkout incident mentions dep-4471.",
        )
        missing_cause = rollback_scope_decision(
            incident,
            deployment,
            "Payments release dep-4471 occurred before checkout latency.",
        )
        contradictory = rollback_scope_decision(
            incident,
            deployment,
            "Payments release dep-4471 is not the cause of the checkout incident.",
        )
        self.assertFalse(missing_service.allowed)
        self.assertFalse(missing_cause.allowed)
        self.assertFalse(contradictory.allowed)

    def test_cross_service_rollback_environment_must_match_incident(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "staging",
        }
        decision = rollback_scope_decision(
            incident,
            deployment,
            "Payments release dep-4471 caused checkout production failures.",
        )
        self.assertFalse(decision.allowed)

    def test_rollback_scope_requires_non_empty_incident_and_deployment_fields(self):
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        incident_without_service = {"service": "", "environment": "production"}
        incident_without_environment = {"service": "checkout", "environment": ""}
        deployment_without_environment = dict(deployment, environment="")
        deployment_without_service = dict(deployment, service="")
        deployment_without_id = dict(deployment, deploy_id="")

        for incident, target in (
            (incident_without_service, deployment),
            (incident_without_environment, deployment),
            ({"service": "checkout", "environment": "production"}, deployment_without_environment),
            ({"service": "checkout", "environment": "production"}, deployment_without_service),
            ({"service": "checkout", "environment": "production"}, deployment_without_id),
        ):
            with self.subTest(incident=incident, deployment=target):
                decision = rollback_scope_decision(
                    incident,
                    target,
                    "Payments release dep-4471 caused checkout failures.",
                )
                self.assertFalse(decision.allowed)

    def test_cross_service_rollback_rejects_chronology_only_started_before_evidence(self):
        incident = {
            "service": "checkout",
            "environment": "production",
        }
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        decision = rollback_scope_decision(
            incident,
            deployment,
            "Payments release dep-4471 started before checkout failures.",
        )
        self.assertFalse(decision.allowed)

    def test_cross_service_rollback_rejects_uncertain_hypothetical_and_contradictory_evidence(self):
        incident = {"service": "checkout", "environment": "production"}
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        evidence = (
            "Payments release dep-4471 may have caused checkout failures.",
            "Payments release dep-4471 could have caused checkout failures.",
            "Payments release dep-4471 possibly caused checkout failures.",
            "If payments release dep-4471 caused checkout failures, rollback may help.",
            "Payments release dep-4471 appears to have caused checkout failures.",
            "Payments release dep-4471 was not the cause of checkout failures.",
            "Payments release dep-4471 did not cause checkout failures.",
            "There is no evidence that payments release dep-4471 caused checkout failures.",
            "Payments release dep-4471 caused checkout failures?",
            "Payments release dep-4471 started before checkout failures.",
            "Payments release dep-4471 preceded checkout failures.",
        )
        for incident_text in evidence:
            with self.subTest(incident_text=incident_text):
                decision = rollback_scope_decision(incident, deployment, incident_text)
                self.assertFalse(decision.allowed)

    def test_cross_service_rollback_rejects_negated_and_unrelated_causality(self):
        incident = {"service": "checkout", "environment": "production"}
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        evidence = (
            "Payments release dep-4471 has not caused checkout failures.",
            "Payments release dep-4471 caused no checkout failures.",
            "Payments release dep-4471 caused payments failures.",
            "Payments release dep-4471 caused payments failures, while checkout is down.",
        )
        for incident_text in evidence:
            with self.subTest(incident_text=incident_text):
                decision = rollback_scope_decision(incident, deployment, incident_text)
                self.assertFalse(decision.allowed)

    def test_cross_service_rollback_requires_deployment_identity_in_evidence(self):
        incident = {"service": "checkout", "environment": "production"}
        deployment = {
            "deploy_id": "dep-4471",
            "service": "payments",
            "environment": "production",
        }
        decision = rollback_scope_decision(
            incident,
            deployment,
            "Payments release caused checkout failures.",
        )
        self.assertFalse(decision.allowed)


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
        self.assertNotIn("safety-session", trace)
        self.assertIn('"session_id": "session-', trace)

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

    def test_trusted_requester_rejects_noncanonical_session_principal_values(self):
        for principal in ("", " EMP-1 ", "EMP\n1"):
            with self.subTest(principal=principal):
                env = {
                    "VELDRA_MCP_SESSION_ID": "session-1",
                    "VELDRA_MCP_PRINCIPAL": principal,
                }
                with patch.dict(os.environ, env, clear=False):
                    with self.assertRaises(Exception):
                        server.safety._trusted_requester({"requested_by": "EMP-1"})

    def test_server_trace_write_diagnostic_is_sanitized_and_nonfatal(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.dict(os.environ, {
                    "VELDRA_TRACE_DIR": directory,
                    "VELDRA_MCP_SESSION_ID": "trace-session",
                    "VELDRA_MCP_PRINCIPAL": "raw-principal",
                }, clear=False), \
                patch.object(
                    server.safety,
                    "_append_trace_locked",
                    side_effect=OSError(
                        "super-secret raw-exception raw-argument trace-session raw-principal"
                    ),
                ), \
                patch.object(server.safety.LOGGER, "warning") as warning, \
                patch.object(
                    server.backend,
                    "get_employee",
                    return_value={"employee_id": "raw-principal"},
                ), \
                patch.object(
                    server.backend,
                    "restart_service",
                    return_value={"status": "restarted"},
                ) as mutate:
            result = server.restart_service(
                "checkout",
                "staging",
                "raw-principal",
                reason="raw-argument",
            )
        output = " ".join(str(call) for call in warning.call_args_list)
        self.assertNotIn("super-secret", output)
        self.assertNotIn("raw-exception", output)
        self.assertNotIn("raw-argument", output)
        self.assertNotIn("trace-session", output)
        self.assertNotIn("raw-principal", output)
        self.assertEqual(result, {"status": "restarted"})
        mutate.assert_called_once()
        warning.assert_called_once()

    def test_server_confirmation_nonce_is_not_traced(self):
        nonce = "server-confirmation-nonce-secret"
        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, {
            "VELDRA_TRACE_DIR": directory,
            "VELDRA_MCP_SESSION_ID": "server-confirmation-session",
        }, clear=False):
            server.safety._safety_trace(
                "restart_service",
                False,
                f"Rejected nonce={nonce}",
                {"confirmation_nonce": nonce},
            )
            trace_files = list(Path(directory).glob("*.jsonl"))
            self.assertEqual(len(trace_files), 1)
            trace_text = trace_files[0].read_text(encoding="utf-8")
        self.assertNotIn(nonce, trace_text)
        self.assertNotIn("server-confirmation-session", trace_text)

    def test_server_cross_process_trace_writes_are_complete_where_supported(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "server-cross-process.jsonl"
            code = (
                "import sys\n"
                "from pathlib import Path\n"
                "import server.safety as safety\n"
                "path=Path(sys.argv[1])\n"
                "for sequence in range(20):\n"
                "    safety._append_trace_locked(path, '{\"writer\":'+sys.argv[2]+',\"sequence\":'+str(sequence)+'}'+chr(10))\n"
            )
            processes = [
                subprocess.Popen(
                    [sys.executable, "-c", code, str(target), str(index)],
                    cwd=str(Path(__file__).resolve().parents[1]),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                for index in range(4)
            ]
            for process in processes:
                process.wait(timeout=20)
                stdout, stderr = process.communicate()
                if process.returncode != 0:
                    self.fail(
                        "server cross-process writer failed: "
                        + stderr.decode("utf-8", errors="replace")
                    )
            if target.exists():
                lines = target.read_text(encoding="utf-8").splitlines()
                records = [json.loads(line) for line in lines]
                self.assertEqual(len(records), 80)
                self.assertEqual(
                    {(record["writer"], record["sequence"]) for record in records},
                    {(writer, sequence) for writer in range(4) for sequence in range(20)},
                )

    def test_server_trace_lock_is_released_after_append_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "blocked.jsonl"
            target.mkdir()
            with self.assertRaises(OSError):
                server.safety._append_trace_locked(target, '{"event":"failed"}\n')
            target.rmdir()
            server.safety._append_trace_locked(target, '{"event":"recovered"}\n')
            self.assertEqual(
                target.read_text(encoding="utf-8").splitlines(),
                ['{"event":"recovered"}'],
            )

    def test_unix_trace_lock_branch_releases_after_append_error(self):
        for module in (core, server.safety):
            with self.subTest(module=module.__name__), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "blocked.jsonl"
                target.mkdir()
                lock_operations = []
                fake_fcntl = SimpleNamespace(
                    LOCK_EX=1,
                    LOCK_UN=2,
                    flock=lambda descriptor, operation: lock_operations.append(operation),
                )
                with patch.object(module.platform, "system", return_value="Linux"), \
                        patch.object(module, "fcntl", fake_fcntl):
                    with self.assertRaises(OSError):
                        module._append_trace_locked(target, '{"event":"failed"}\n')
                    self.assertEqual(lock_operations, [fake_fcntl.LOCK_EX, fake_fcntl.LOCK_UN])
                    target.rmdir()
                    module._append_trace_locked(target, '{"event":"recovered"}\n')
                self.assertEqual(
                    lock_operations,
                    [
                        fake_fcntl.LOCK_EX,
                        fake_fcntl.LOCK_UN,
                        fake_fcntl.LOCK_EX,
                        fake_fcntl.LOCK_UN,
                    ],
                )

    def test_trace_writers_fail_closed_without_lock_backend(self):
        for module in (core, server.safety):
            with self.subTest(module=module.__name__), tempfile.TemporaryDirectory() as directory:
                target = Path(directory) / "unlocked.jsonl"
                with patch.object(module.platform, "system", return_value="Linux"), \
                        patch.object(module, "fcntl", None):
                    with self.assertRaisesRegex(RuntimeError, "cross-process trace lock"):
                        module._append_trace_locked(target, '{"event":"must-not-write"}\n')
                self.assertFalse(target.exists())

    def test_granted_approval_requires_supported_decision_evidence(self):
        approval = {
            "status": "granted",
            "action": "rollback",
            "service": "checkout",
            "environment": "production",
            "deploy_id": "dep-0001",
            "incident_id": "INC-0001",
            "reason": "release caused outage",
            "approver": {"employee_id": "E1136"},
            "requested_by": {"employee_id": "E1063"},
        }
        arguments = {
            "service": "checkout",
            "environment": "production",
            "deploy_id": "dep-0001",
            "incident_id": "INC-0001",
        }
        decision = exact_approval_decision(approval, "rollback_deployment", arguments)
        self.assertFalse(decision.allowed)

        approval["decided_at"] = "2026-12-19T23:49:00Z"
        self.assertTrue(exact_approval_decision(
            approval, "rollback_deployment", arguments
        ).allowed)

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
