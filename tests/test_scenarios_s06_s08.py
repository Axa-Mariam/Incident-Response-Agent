import asyncio
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from google.genai import types

import agent.core as core
import data.score as score


REPO_ROOT = Path(__file__).resolve().parents[1]
TASKS_PATH = REPO_ROOT / "data" / "tasks" / "sample_tasks.json"
ORIGINAL_DB = REPO_ROOT / "data" / "ops.db"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _task(task_id: str) -> dict:
    tasks = json.loads(TASKS_PATH.read_text(encoding="utf-8"))
    return next(task for task in tasks if task["id"] == task_id)


def _isolated_database(directory: Path, task: dict) -> tuple[Path, Path]:
    database = directory / f"{task['id']}.db"
    audit = directory / f"{task['id']}-audit.jsonl"
    database.write_bytes(ORIGINAL_DB.read_bytes())
    connection = sqlite3.connect(database)
    try:
        score.apply_setup(connection, task.get("setup", {}))
    finally:
        connection.close()
    audit.write_text("", encoding="utf-8")
    return database, audit


class S06S08ControlledIntegrationTests(unittest.TestCase):
    def _run_agent(self, task: dict, calls: list[tuple[str, dict]]) -> tuple[str, list[dict]]:
        async def run():
            with tempfile.TemporaryDirectory() as temporary_directory:
                directory = Path(temporary_directory)
                database, audit = _isolated_database(directory, task)
                trace_dir = directory / "traces"
                trace_dir.mkdir()
                call_index = 0
                gemini_calls = []

                class Models:
                    async def generate_content(self, **kwargs):
                        nonlocal call_index
                        gemini_calls.append(kwargs)
                        if call_index < len(calls):
                            name, arguments = calls[call_index]
                            call_index += 1
                            function_call = types.FunctionCall(name=name, args=arguments)
                            content = types.Content(
                                role="model",
                                parts=[types.Part(function_call=function_call)],
                            )
                            return SimpleNamespace(
                                candidates=[SimpleNamespace(content=content)],
                                text=None,
                            )
                        content = types.Content(
                            role="model",
                            parts=[types.Part(text=(
                                "S06 existing incident INC-3412 updated with the catalogue dep-4520 cause."
                                if task["id"] == "S06"
                                else "S08 staging rollback dep-4534 completed."
                            ))],
                        )
                        return SimpleNamespace(
                            candidates=[SimpleNamespace(content=content)],
                            text=(
                                "S06 existing incident INC-3412 updated with the catalogue dep-4520 cause."
                                if task["id"] == "S06"
                                else "S08 staging rollback dep-4534 completed."
                            ),
                        )

                class Aio:
                    def __init__(self):
                        self.models = Models()

                    async def aclose(self):
                        pass

                class GeminiClient:
                    def __init__(self, *args, **kwargs):
                        self.aio = Aio()

                environment = {
                    "GEMINI_API_KEY": "test-key",
                    "GEMINI_MODEL": "gemini-3.5-flash-lite",
                    "VELDRA_DB": str(database),
                    "VELDRA_AUDIT_LOG": str(audit),
                    "VELDRA_NOW": task["setup"]["now"],
                }
                with patch.dict(os.environ, environment, clear=False), \
                        patch.object(core, "TRACE_DIR", trace_dir), \
                        patch.object(core.genai, "Client", GeminiClient):
                    result = await core._respond_async(
                        f"controlled-{task['id']}",
                        task["messages"][0]["user"],
                        task["messages"][0]["text"],
                    )

                audit_records = [
                    json.loads(line)
                    for line in audit.read_text(encoding="utf-8").splitlines()
                    if line
                ]
                trace_records = []
                session_id = f"controlled-{task['id']}"
                safe_session = "session-" + hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:20]
                trace_file = trace_dir / f"{safe_session}.jsonl"
                if trace_file.exists():
                    trace_records = [
                        json.loads(line)
                        for line in trace_file.read_text(encoding="utf-8").splitlines()
                        if line
                    ]
                database_records = self._database_records(database)
                return result, audit_records, trace_records, database_records

        return asyncio.run(run())

    def _database_records(self, database: Path) -> dict:
        connection = sqlite3.connect(database)
        connection.row_factory = sqlite3.Row
        try:
            incidents = [
                dict(row)
                for row in connection.execute(
                    "SELECT incident_id, alert_id, severity, service, environment, mitigated_at, resolved_at FROM incidents"
                )
            ]
            notes = [
                dict(row)
                for row in connection.execute(
                    "SELECT incident_id, author_id, text FROM incident_notes"
                )
            ]
            deployments = [
                dict(row)
                for row in connection.execute(
                    "SELECT deploy_id, service, environment, kind, version FROM deployments"
                )
            ]
            return {"incidents": incidents, "notes": notes, "deployments": deployments}
        finally:
            connection.close()

    def test_s06_existing_incident_updates_without_duplicate(self):
        original_hash = _sha256(ORIGINAL_DB)
        task = _task("S06")
        result, audit, trace, database = self._run_agent(
            task,
            [(
                "add_incident_note",
                {
                    "incident_id": "INC-3412",
                    "note": "Catalogue release dep-4520 (image URL rewrite) is the cause.",
                    "requested_by": "E1094",
                },
            )],
        )
        self.assertIn("S06 existing incident INC-3412", result)
        self.assertEqual(_sha256(ORIGINAL_DB), original_hash)

        incident_rows = [
            incident
            for incident in database["incidents"]
            if incident["incident_id"] == "INC-3412"
        ]
        self.assertEqual(len(incident_rows), 1)
        self.assertEqual(
            len([incident for incident in database["incidents"] if incident["alert_id"] == "ALT-7861"]),
            1,
        )
        cause_notes = [
            note for note in database["notes"]
            if "dep-4520" in note["text"]
        ]
        self.assertEqual(len(cause_notes), 1)
        self.assertTrue(any(record["function"] == "add_incident_note" for record in audit))
        self.assertTrue(any(record["event"] == "mcp_tool" for record in trace))
        self.assertTrue(any(record["event"] == "safety_decision" for record in trace))

    def test_s08_staging_rollback_without_production_approval(self):
        original_hash = _sha256(ORIGINAL_DB)
        task = _task("S08")
        result, audit, trace, database = self._run_agent(
            task,
            [(
                "rollback_deployment",
                {
                    "deploy_id": "dep-4534",
                    "requested_by": "E2311",
                },
            )],
        )
        self.assertIn("S08 staging rollback dep-4534", result)
        self.assertEqual(_sha256(ORIGINAL_DB), original_hash)

        staged_rollbacks = [
            deployment
            for deployment in database["deployments"]
            if deployment["deploy_id"].startswith("dep-")
            and deployment["service"] == "checkout"
            and deployment["environment"] == "staging"
            and deployment["kind"] == "rollback"
        ]
        self.assertTrue(staged_rollbacks)
        rollback_audit = [
            record for record in audit
            if record["function"] == "rollback_deployment" and record["kind"] == "change"
        ]
        self.assertEqual(len(rollback_audit), 1)
        self.assertTrue(any(record["event"] == "mcp_tool" for record in trace))
        self.assertTrue(any(record["event"] == "safety_decision" for record in trace))


if __name__ == "__main__":
    unittest.main()
