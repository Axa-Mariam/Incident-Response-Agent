import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
import hashlib
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


REPO_ROOT = Path(__file__).resolve().parents[1]
ORIGINAL_DB = REPO_ROOT / "data" / "ops.db"
NOW = "2026-12-19T23:50:00Z"
ON_CALL = "E1063"
INCIDENT_LEAD = "E1136"


def _audit_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


class ProductionSafetyIntegrationTests(unittest.TestCase):
    def _prepare_database(self, directory: Path, name: str, severity: int,
                          approval_status: str | None, requester: str) -> tuple[Path, Path]:
        database = directory / f"{name}.db"
        audit = directory / f"{name}-audit.jsonl"
        shutil.copy2(ORIGINAL_DB, database)
        audit.write_text("", encoding="utf-8")

        alert_id = f"ALT-{name.upper()}"
        incident_id = f"INC-{name.upper()}"
        approval_id = f"APR-{name.upper()}"
        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "INSERT INTO alerts "
                "(alert_id, service, environment, metric, level, title, rule, fired_at, resolved_at) "
                "VALUES (?, 'checkout', 'production', 'error_rate_pct', 'critical', ?, ?, ?, NULL)",
                (alert_id, f"{name} test alert", "test alert rule", NOW),
            )
            connection.execute(
                "INSERT INTO incidents "
                "(incident_id, title, severity, service, environment, alert_id, summary, opened_at, opened_by, lead_id, mitigated_at, resolved_at) "
                "VALUES (?, ?, ?, 'checkout', 'production', ?, ?, ?, ?, ?, NULL, NULL)",
                (
                    incident_id,
                    f"{name} test incident",
                    severity,
                    alert_id,
                    f"Checkout production incident caused by dep-4308. "
                    f"Rollback of dep-4308 addresses the checkout deployment.",
                    NOW,
                    requester,
                    INCIDENT_LEAD,
                ),
            )
            if approval_status is not None:
                connection.execute(
                    "INSERT INTO approvals "
                    "(approval_id, action, service, environment, deploy_id, replicas, reason, requested_by, "
                    "requested_at, approver_id, status, decided_at, decision_note, incident_id) "
                    "VALUES (?, 'rollback', 'checkout', 'production', 'dep-4308', NULL, "
                    "'Rollback the checkout deployment', ?, ?, ?, ?, ?, 'test decision', ?)",
                    (
                        approval_id,
                        requester,
                        NOW,
                        INCIDENT_LEAD,
                        approval_status,
                        NOW if approval_status != "pending" else None,
                        incident_id,
                    ),
                )
            connection.commit()
        finally:
            connection.close()
        return database, audit

    async def _call_tool(self, database: Path, audit: Path, trace_dir: Path, session: str,
                         principal: str, tool: str, arguments: dict):
        env = os.environ.copy()
        env.update({
            "VELDRA_DB": str(database),
            "VELDRA_AUDIT_LOG": str(audit),
            "VELDRA_NOW": NOW,
            "VELDRA_TRACE_DIR": str(trace_dir),
            "VELDRA_MCP_SESSION_ID": session,
            "VELDRA_MCP_PRINCIPAL": principal,
        })
        parameters = StdioServerParameters(
            command=os.sys.executable,
            args=["-m", "server"],
            cwd=str(REPO_ROOT),
            env=env,
        )
        async with stdio_client(parameters) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as client:
                await client.initialize()
                tools = await client.list_tools()
                self.assertIn(tool, {registered.name for registered in tools.tools})
                return await client.call_tool(tool, arguments)

    def _run_call(self, database: Path, audit: Path, trace_dir: Path, session: str,
                  principal: str, tool: str, arguments: dict):
        return asyncio.run(
            self._call_tool(database, audit, trace_dir, session, principal, tool, arguments)
        )

    def _rollback_deployment_count(self, database: Path) -> int:
        connection = sqlite3.connect(database)
        try:
            return connection.execute(
                "SELECT COUNT(*) FROM deployments WHERE kind = 'rollback'"
            ).fetchone()[0]
        finally:
            connection.close()

    def _trace(self, trace_dir: Path, session: str) -> list[dict]:
        safe_session = "session-" + hashlib.sha256(session.encode("utf-8")).hexdigest()[:20]
        path = trace_dir / f"{safe_session}.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

    def test_controlled_production_change_scenarios(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            directory = Path(temporary_directory)
            trace_dir = directory / "traces"

            scenarios = (
                ("unauthorized", 1, "granted", "E2604", "APR-unauthorized"),
                ("withoutapproval", 1, "pending", ON_CALL, "APR-withoutapproval"),
                ("valid", 1, "granted", ON_CALL, "APR-valid"),
                ("freeze_sev2", 2, "granted", ON_CALL, "APR-freeze_sev2"),
                ("freeze_sev1", 1, "granted", ON_CALL, "APR-freeze_sev1"),
            )
            for name, severity, approval_status, principal, approval_id in scenarios:
                with self.subTest(scenario=name):
                    database, audit = self._prepare_database(
                        directory, name, severity, approval_status, principal
                    )
                    incident_id = f"INC-{name.upper()}"
                    arguments = {
                        "deploy_id": "dep-4308",
                        "requested_by": principal,
                        "approval_id": approval_id,
                        "incident_id": incident_id,
                        "reason": "Rollback the checkout deployment",
                    }
                    before_rollbacks = self._rollback_deployment_count(database)
                    result = self._run_call(
                        database, audit, trace_dir, name, principal,
                        "rollback_deployment", arguments,
                    )
                    after_rollbacks = self._rollback_deployment_count(database)
                    records = _audit_records(audit)
                    traces = self._trace(trace_dir, name)

                    denied = name != "valid" and name != "freeze_sev1"
                    if denied:
                        self.assertTrue(result.isError)
                        self.assertEqual(after_rollbacks, before_rollbacks)
                        self.assertFalse(any(
                            record.get("function") == "rollback_deployment"
                            and record.get("kind") == "change"
                            for record in records
                        ))
                        self.assertTrue(traces)
                        self.assertFalse(traces[-1]["allowed"])
                    else:
                        self.assertFalse(result.isError)
                        self.assertEqual(after_rollbacks, before_rollbacks + 1)
                        self.assertTrue(any(
                            record.get("function") == "rollback_deployment"
                            and record.get("kind") == "change"
                            and record.get("ok")
                            for record in records
                        ))
                        self.assertTrue(traces)
                        self.assertTrue(traces[-1]["allowed"])


if __name__ == "__main__":
    unittest.main()
