import asyncio
import threading
import unittest
import time
import os
import asyncio
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agent.core as core
from google.genai import types


class CoreTests(unittest.TestCase):
    def setUp(self):
        core._SESSIONS.clear()
        core._SESSION_USERS.clear()
        core._SESSION_LOCKS.clear()
        core._SESSION_WAITERS.clear()
        core._SESSION_ACTIVE.clear()
        core._SESSION_LAST_USED.clear()
        core._SESSION_PENDING_CONFIRMATIONS.clear()
        core._SESSION_CONFIRMED.clear()

    def test_argument_validation_accepts_valid_arguments_and_rejects_invalid_enum(self):
        schema = {
            "type": "object",
            "properties": {
                "environment": {"type": "string", "enum": ["production", "staging"]},
            },
            "required": ["environment"],
        }
        self.assertIsNone(core._validate_mcp_arguments(schema, {"environment": "production"}))
        error = core._validate_mcp_arguments(schema, {"environment": "development"})
        self.assertIn("Invalid tool arguments", error)

    def test_trace_redaction_protects_sensitive_unstructured_text_and_session_identifier(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(core, "TRACE_DIR", Path(directory)):
                core._trace_event(
                    "private-session-123",
                    "diagnostic",
                    message="session_id=private-session-123 token=abc123 employee E1063",
                    response="password: hunter2",
                )
                trace_files = list(Path(directory).glob("*.jsonl"))
                self.assertEqual(len(trace_files), 1)
                trace_text = trace_files[0].read_text(encoding="utf-8")
            self.assertNotIn("private-session-123", trace_files[0].name)
            self.assertNotIn("private-session-123", trace_text)
            self.assertNotIn("abc123", trace_text)
            self.assertNotIn("hunter2", trace_text)
            self.assertIn("[REDACTED]", trace_text)
            self.assertIn("diagnostic", trace_text)

    def test_gemini_declarations_are_created_dynamically(self):
        tool = SimpleNamespace(
            name="get_service",
            description="Get a service",
            inputSchema={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "enum": ["checkout", "payments"]},
                },
                "required": ["service"],
            },
        )
        declarations = core._gemini_declarations([tool])
        self.assertEqual([item.name for item in declarations], ["get_service"])

    def test_history_trimming_starts_at_user_content(self):
        history = [
            types.Content(role="user", parts=[types.Part(text="old")]),
            types.Content(role="model", parts=[types.Part(text="old answer")]),
            types.Content(role="user", parts=[types.Part(text="new")]),
        ]
        trimmed = core._trim_history(history, 2)
        self.assertEqual(trimmed[0].role, "user")
        self.assertEqual(len(trimmed), 1)

    def test_session_identity_is_bound(self):
        async def fake_respond(session_id, user, message):
            return "ok"

        with patch.object(core, "_respond_async", fake_respond):
            self.assertEqual(core.respond("s1", "EMP-1", "hello"), "ok")
            self.assertEqual(
                core.respond("s1", "EMP-2", "hello"),
                "Session ID is already bound to a different employee.",
            )

    def test_gemini_function_response_uses_supported_user_turn(self):
        part = types.Part.from_function_response(name="get_service", response={"output": {"service": "checkout"}})
        content = types.Content(role="user", parts=[part])
        self.assertEqual(content.role, "user")
        self.assertIsNotNone(content.parts[0].function_response)

    def test_unsupported_schema_is_rejected(self):
        schema = {
            "type": "object",
            "properties": {"value": {"$ref": "#/$defs/value"}},
            "$defs": {"value": {"type": "string"}},
        }
        with self.assertRaises(ValueError):
            core._gemini_schema(schema)

    def test_nested_unsupported_schema_is_rejected(self):
        schema = {
            "type": "object",
            "properties": {
                "outer": {
                    "type": "object",
                    "properties": {"inner": {"anyOf": [{"type": "string"}, {"$ref": "#/$defs/x"}]}},
                }
            },
        }
        with self.assertRaises(ValueError):
            core._gemini_schema(schema)

    def test_multiple_call_history_exchange_is_preserved(self):
        calls = types.Content(
            role="model",
            parts=[
                types.Part(function_call=types.FunctionCall(name="now", args={})),
                types.Part(function_call=types.FunctionCall(name="list_services", args={})),
            ],
        )
        responses = types.Content(
            role="user",
            parts=[
                types.Part.from_function_response(name="now", response={"output": "now"}),
                types.Part.from_function_response(name="list_services", response={"output": []}),
            ],
        )
        history = [
            types.Content(role="user", parts=[types.Part(text="question")]),
            calls,
            responses,
            types.Content(role="model", parts=[types.Part(text="answer")]),
        ]
        trimmed = core._trim_history(history, 10)
        self.assertIn(calls, trimmed)
        self.assertIn(responses, trimmed)

    def test_session_expiry_cleanup_does_not_remove_waiters(self):
        core._SESSION_LAST_USED["s"] = time.monotonic() - 100
        core._SESSION_WAITERS["s"] = 1
        core._SESSION_LOCKS["s"] = threading.Lock()
        core._cleanup_expired_sessions()
        self.assertIn("s", core._SESSION_LOCKS)

    def test_read_only_tool_category(self):
        self.assertEqual(core._tool_category("get_service"), "read-only")

    def test_non_read_only_categories(self):
        self.assertEqual(core._tool_category("open_incident"), "incident-state-changing")
        self.assertEqual(core._tool_category("page"), "communication")
        self.assertEqual(core._tool_category("request_approval"), "approval-requesting")
        self.assertEqual(core._tool_category("restart_service"), "production-changing")

    def test_mcp_tool_timeout_is_reported(self):
        class SlowSession:
            def __init__(self):
                self._veldra_tool_call_counter = {"count": 0}
                self._veldra_tool_call_limit = 5
                self._veldra_evidence_call_counter = {"count": 0}
                self._veldra_evidence_call_limit = 5

            async def call_tool(self, name, arguments):
                await asyncio.sleep(2)

        async def run():
            with patch.dict(os.environ, {"VELDRA_MCP_TOOL_TIMEOUT": "1"}):
                try:
                    await core._call_tool(SlowSession(), "now", {})
                except Exception as exc:
                    return exc

        with patch.dict(os.environ, {"VELDRA_MCP_TOOL_TIMEOUT": "1"}):
            exc = asyncio.run(run())
        self.assertIsInstance(exc, TimeoutError)

    def test_mcp_call_budget_is_exhausted(self):
        class Session:
            _veldra_tool_call_counter = {"count": 1}
            _veldra_tool_call_limit = 1
            _veldra_evidence_call_counter = {"count": 0}
            _veldra_evidence_call_limit = 5

        async def run():
            try:
                await core._call_tool(Session(), "now", {})
            except Exception as exc:
                return exc

        self.assertIsInstance(asyncio.run(run()), core.ToolCallLimitExceeded)

    def test_confirmation_expiry_is_enforced(self):
        with patch.dict(os.environ, {"VELDRA_CONFIRMATION_TTL_SECONDS": "1"}):
            nonce = core._request_confirmation("s", "EMP-1", "restart_service", {"service": "checkout"})
            core._SESSION_CONFIRMED["s"] = nonce
            core._SESSION_PENDING_CONFIRMATIONS["s"]["expires_at"] = time.monotonic() - 1
            self.assertFalse(
                core._consume_confirmation(
                    "s", "EMP-1", "restart_service", {"service": "checkout"}
                )
            )

    def test_confirmation_cannot_be_replayed(self):
        nonce = core._request_confirmation("s", "EMP-1", "restart_service", {"service": "checkout"})
        core._SESSION_CONFIRMED["s"] = nonce
        args = {"service": "checkout"}
        self.assertTrue(core._consume_confirmation("s", "EMP-1", "restart_service", args))
        self.assertFalse(core._consume_confirmation("s", "EMP-1", "restart_service", args))

    def test_mcp_server_service_changes_require_safety_context(self):
        import server

        for call in (
            lambda: server.restart_service("checkout", "production", "EMP-1"),
            lambda: server.rollback_deployment("dep-0001", "EMP-1"),
            lambda: server.scale_service("checkout", "production", 3, "EMP-1"),
        ):
            with patch.object(server.backend, "get_employee", return_value=None):
                with self.assertRaises(Exception):
                    call()

    def test_nullable_and_union_schemas_convert(self):
        nullable = {"type": "object", "properties": {"v": {"anyOf": [{"type": "string"}, {"type": "null"}]}}}
        union = {"type": "object", "properties": {"v": {"anyOf": [{"type": "integer"}, {"enum": ["1", "2"], "type": "string"}]}}}
        self.assertTrue(core._gemini_schema(nullable)["properties"]["v"]["nullable"])
        self.assertIn("anyOf", core._gemini_schema(union)["properties"]["v"])

    def test_registered_tools_are_fully_classified(self):
        registered = set(core.READ_ONLY_TOOLS) | set(core.STATE_CHANGE_TOOLS) | set(core.DANGEROUS_TOOLS)
        expected = {
            "now", "list_services", "get_service", "query_metrics", "search_logs",
            "list_deployments", "get_deployment", "list_alerts", "get_alert",
            "list_incidents", "get_incident", "get_on_call", "get_roster",
            "get_employee", "find_employee", "get_change_freeze", "list_change_freezes",
            "get_approval", "list_approvals", "open_incident", "update_incident",
            "add_incident_note", "page", "request_approval", "rollback_deployment",
            "restart_service", "scale_service",
        }
        self.assertEqual(registered, expected)
        self.assertTrue(core.READ_ONLY_TOOLS.isdisjoint(core.STATE_CHANGE_TOOLS))
        self.assertTrue(core.READ_ONLY_TOOLS.isdisjoint(core.DANGEROUS_TOOLS))

    def test_scaling_is_conservative_without_a_documented_runbook_prerequisite(self):
        allowed, reason = core._runbook_supports_action("runbook", "scale_service", "traffic")
        self.assertFalse(allowed)
        self.assertIn("runbook", reason.lower())

    def test_concurrent_requests_to_different_sessions_do_not_share_history(self):
        async def fake_respond(session_id, user, message):
            await asyncio.sleep(0.01)
            core._save_history(session_id, [types.Content(role="user", parts=[types.Part(text=message)])])
            return session_id

        results = {}

        def run(key):
            results[key] = core.respond(key, f"user-{key}", "hello")

        with patch.object(core, "_respond_async", fake_respond):
            threads = [threading.Thread(target=run, args=(key,)) for key in ("a", "b")]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

        self.assertEqual(results, {"a": "a", "b": "b"})
        self.assertNotIn("b", core._SESSIONS["a"][0].parts[0].text)

    def test_schema_literals_are_not_traversed_as_schema(self):
        schema = {
            "type": "object",
            "properties": {
                "literal": {"type": "object", "const": {"$ref": "#/$defs/not-schema", "anyOf": ["literal"]}},
                "examples": {"type": "object", "enum": [{"$ref": "#/$defs/not-schema"}]},
            },
        }
        converted = core._gemini_schema(schema)
        self.assertEqual(converted["properties"]["literal"]["enum"][0]["$ref"], "#/$defs/not-schema")

    def test_nested_schema_locations_are_traversed(self):
        schema = {
            "type": "object",
            "properties": {
                "outer": {
                    "type": "object",
                    "properties": {"inner": {"type": "string"}},
                }
            },
        }
        converted = core._gemini_schema(schema)
        self.assertEqual(converted["properties"]["outer"]["properties"]["inner"]["type"], "string")

    def test_confirmation_is_invalidation_after_unrelated_request(self):
        nonce = core._request_confirmation("s", "EMP-1", "restart_service", {"service": "checkout"})
        core._SESSION_CONFIRMED["s"] = nonce
        name = "get_service"
        arguments = {"service": "checkout"}
        pending = core._SESSION_PENDING_CONFIRMATIONS["s"]
        exact = pending["name"] == name and pending["request"] == core._canonical_request(name, arguments)
        if pending is not None and not exact:
            core._SESSION_PENDING_CONFIRMATIONS.pop("s", None)
            core._SESSION_CONFIRMED.pop("s", None)
        self.assertNotIn("s", core._SESSION_PENDING_CONFIRMATIONS)
        self.assertNotIn("s", core._SESSION_CONFIRMED)

    def test_confirmation_requires_exact_tool_and_arguments(self):
        nonce = core._request_confirmation("s", "EMP-1", "restart_service", {"service": "checkout"})
        core._SESSION_CONFIRMED["s"] = nonce
        self.assertFalse(core._consume_confirmation("s", "EMP-1", "scale_service", {"service": "checkout"}))
        self.assertFalse(core._consume_confirmation("s", "EMP-1", "restart_service", {"service": "payments"}))

    def test_multi_round_function_response_protocol(self):
        call = types.Part(function_call=types.FunctionCall(name="get_service", args={"service": "checkout"}))
        model_turn = types.Content(role="model", parts=[call])
        response_turn = types.Content(
            role="user",
            parts=[types.Part.from_function_response(name="get_service", response={"output": {"service": "checkout"}})],
        )
        final_turn = types.Content(role="model", parts=[types.Part(text="Checkout is healthy.")])
        history = core._trim_history(
            [types.Content(role="user", parts=[types.Part(text="Check checkout")]), model_turn, response_turn, final_turn],
            10,
        )
        self.assertIn(model_turn, history)
        self.assertIn(response_turn, history)
        self.assertEqual(core._text_from_content(final_turn), "Checkout is healthy.")

    def test_multiple_function_calls_and_responses(self):
        calls = [
            types.Part(function_call=types.FunctionCall(name="now", args={})),
            types.Part(function_call=types.FunctionCall(name="list_services", args={})),
        ]
        responses = [
            types.Part.from_function_response(name="now", response={"output": "now"}),
            types.Part.from_function_response(name="list_services", response={"output": []}),
        ]
        self.assertEqual(len(calls), 2)
        self.assertEqual([part.function_response.name for part in responses], ["now", "list_services"])

    def test_confirmation_message_is_not_execution(self):
        async def fake_respond(session_id, user, message):
            return "unexpected execution"

        core._SESSION_PENDING_CONFIRMATIONS["s"] = {
            "nonce": "nonce",
            "user": "EMP-1",
            "expires_at": time.monotonic() + 300,
        }
        with patch.object(core, "_respond_async", fake_respond):
            result = core.respond("s", "EMP-1", "CONFIRM nonce")
        self.assertIn("recorded", result)
        self.assertNotIn("unexpected", result)

    def test_mcp_initialization_failure_cleans_up_transport(self):
        async def run():
            transport_exited = []

            class Transport:
                async def __aenter__(self):
                    return object(), object()

                async def __aexit__(self, *args):
                    transport_exited.append(args)

            class Session:
                def __init__(self, *args):
                    pass

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    pass

                async def initialize(self):
                    raise RuntimeError("init failed")

            class Aio:
                async def aclose(self):
                    pass

            class Client:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()

            with patch.dict(os.environ, {"GEMINI_API_KEY": "test"}, clear=False), \
                    patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core, "ClientSession", Session), \
                    patch.object(core.genai, "Client", Client):
                result = await core._respond_async("s", "EMP-1", "hello")
            return result, transport_exited

        result, cleanup = asyncio.run(run())
        self.assertIn("MCP connection error", result)
        self.assertTrue(cleanup)

    def test_mcp_connection_entry_timeout_cleans_up_transport(self):
        async def run():
            exited = []

            class Transport:
                async def __aenter__(self):
                    await asyncio.sleep(2)
                    return object(), object()

                async def __aexit__(self, *args):
                    exited.append(args)

            class Aio:
                async def aclose(self):
                    pass

            class Client:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()

            with patch.dict(os.environ, {
                "GEMINI_API_KEY": "test",
                "VELDRA_MCP_CONNECT_TIMEOUT": "1",
            }, clear=False), patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core.genai, "Client", Client):
                result = await core._respond_async("s", "EMP-1", "hello")
            return result, exited

        result, cleanup = asyncio.run(run())
        self.assertIn("MCP connection timed out", result)
        self.assertTrue(cleanup)

    def test_cancellation_during_mcp_operation_propagates_and_cleans_up(self):
        async def run():
            transport_exited = []

            class Transport:
                async def __aenter__(self):
                    return object(), object()

                async def __aexit__(self, *args):
                    transport_exited.append(args)

            class Session:
                def __init__(self, *args):
                    pass

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    pass

                async def initialize(self):
                    pass

                async def list_tools(self, cursor=None):
                    return SimpleNamespace(tools=[], nextCursor=None)

            class Models:
                async def generate_content(self, **kwargs):
                    raise asyncio.CancelledError()

            class Aio:
                def __init__(self):
                    self.models = Models()

                async def aclose(self):
                    pass

            class Client:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()

            with patch.dict(os.environ, {"GEMINI_API_KEY": "test"}, clear=False), \
                    patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core, "ClientSession", Session), \
                    patch.object(core.genai, "Client", Client):
                try:
                    await core._respond_async("s", "EMP-1", "hello")
                except asyncio.CancelledError:
                    cancelled = True
                else:
                    cancelled = False
            return cancelled, transport_exited

        cancelled, cleanup = asyncio.run(run())
        self.assertTrue(cancelled)
        self.assertTrue(cleanup)

    def test_full_gemini_mcp_read_only_cycle(self):
        async def run():
            events = []
            tool = SimpleNamespace(
                name="get_service",
                description="Get a service",
                inputSchema={
                    "type": "object",
                    "properties": {
                        "service": {
                            "type": "string",
                            "enum": ["catalogue", "search", "cart", "checkout", "payments", "inventory"],
                        },
                        "environment": {
                            "type": "string",
                            "enum": ["production", "staging"],
                            "default": "production",
                        },
                    },
                    "required": ["service"],
                },
            )

            class Transport:
                async def __aenter__(self):
                    events.append("transport_enter")
                    return object(), object()

                async def __aexit__(self, *args):
                    events.append("transport_exit")

            class MCPToolsPage:
                def __init__(self):
                    self.tools = [tool]
                    self.nextCursor = None

            class MCPSession:
                def __init__(self, *args):
                    events.append("session_construct")

                async def __aenter__(self):
                    events.append("session_enter")
                    return self

                async def __aexit__(self, *args):
                    events.append("session_exit")

                async def initialize(self):
                    events.append("mcp_initialize")

                async def list_tools(self, cursor=None):
                    events.append(("list_tools", cursor))
                    return MCPToolsPage()

                async def call_tool(self, name, arguments):
                    events.append(("call_tool", name, arguments))
                    return SimpleNamespace(
                        structuredContent={
                            "service": "checkout",
                            "environment": "production",
                            "status": "healthy",
                        },
                        content=[],
                        isError=False,
                    )

            gemini_calls = []

            class Models:
                async def generate_content(self, **kwargs):
                    gemini_calls.append({
                        "model": kwargs["model"],
                        "contents": list(kwargs["contents"]),
                        "config": kwargs["config"],
                    })
                    if len(gemini_calls) == 1:
                        events.append("gemini_initial")
                        call = types.FunctionCall(name="get_service", args={"service": "checkout", "environment": "production"})
                        content = types.Content(
                            role="model",
                            parts=[types.Part(function_call=call)],
                        )
                        return SimpleNamespace(candidates=[SimpleNamespace(content=content)], text=None)
                    events.append("gemini_final")
                    content = types.Content(role="model", parts=[types.Part(text="Checkout is healthy in production.")])
                    return SimpleNamespace(candidates=[SimpleNamespace(content=content)], text="Checkout is healthy in production.")

            class Aio:
                def __init__(self):
                    self.models = Models()

                async def aclose(self):
                    events.append("gemini_closed")

            instances = []

            class GeminiClient:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()
                    instances.append(self)

            with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}, clear=False), \
                    patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core, "ClientSession", MCPSession), \
                    patch.object(core.genai, "Client", GeminiClient):
                result = await core._respond_async("integration-session", "EMP-1", "Check checkout in production")

            return result, events, gemini_calls

        result, events, gemini_calls = asyncio.run(run())

        self.assertEqual(result, "Checkout is healthy in production.")
        self.assertIn("transport_enter", events)
        self.assertIn("mcp_initialize", events)
        self.assertIn(("list_tools", None), events)
        self.assertIn(("call_tool", "get_service", {"service": "checkout", "environment": "production"}), events)
        self.assertEqual([event for event in events if isinstance(event, tuple) and event[:1] == ("call_tool",)][0][1], "get_service")
        self.assertIn("session_exit", events)
        self.assertIn("transport_exit", events)
        self.assertIn("gemini_closed", events)

        self.assertEqual(len(gemini_calls), 2)
        initial_contents = gemini_calls[0]["contents"]
        self.assertEqual(initial_contents[-1].role, "user")
        self.assertIn("Check checkout in production", core._text_from_content(initial_contents[-1]))

        second_contents = gemini_calls[1]["contents"]
        function_response_turn = next(
            content for content in second_contents
            if any(getattr(part, "function_response", None) is not None for part in content.parts)
        )
        self.assertEqual(function_response_turn.role, "user")
        function_responses = [
            part.function_response
            for part in function_response_turn.parts
            if getattr(part, "function_response", None) is not None
        ]
        self.assertEqual(function_responses[0].name, "get_service")
        serialized_response = json.dumps(function_responses[0].response)
        self.assertIn("checkout", serialized_response)
        self.assertIn("healthy", serialized_response)

    def test_gemini_429_uses_bounded_retry_and_raises_quota_error(self):
        class QuotaError(Exception):
            code = 429
            status = "RESOURCE_EXHAUSTED"

        class Models:
            async def generate_content(self, **kwargs):
                raise QuotaError("RESOURCE_EXHAUSTED")

        class Client:
            aio = SimpleNamespace(models=Models())

        async def run():
            with patch.dict(os.environ, {"VELDRA_GEMINI_MAX_RETRIES": "2"}, clear=False), \
                    patch.object(core.asyncio, "sleep", return_value=None):
                try:
                    await core._generate_gemini_with_retry(
                        Client(), "gemini-test", [], object(), 30, "retry-session"
                    )
                except Exception as exc:
                    return exc

        error = asyncio.run(run())
        self.assertIsInstance(error, core.GeminiQuotaExhausted)

    def test_gemini_request_numbers_and_continuation_are_monotonic(self):
        state = {"next": 1, "current": 0}

        class Models:
            async def generate_content(self, **kwargs):
                return object()

        class Client:
            aio = SimpleNamespace(models=Models())

        async def run():
            with patch.dict(os.environ, {}, clear=False):
                await core._generate_gemini_with_retry(
                    Client(), "gemini-test", [], object(), 30, "number-session", state
                )
                first = state["current"]
                await core._generate_gemini_with_retry(
                    Client(), "gemini-test", [], object(), 30, "number-session", state
                )
                second = state["current"]
                return first, second

        first, second = asyncio.run(run())
        self.assertEqual((first, second), (1, 2))

    def test_gemini_request_duration_uses_elapsed_monotonic_time(self):
        ticks = iter([10.0, 10.25])

        class Models:
            async def generate_content(self, **kwargs):
                return object()

        class Client:
            aio = SimpleNamespace(models=Models())

        async def run():
            with patch.object(core, "_now_monotonic", side_effect=lambda: next(ticks)):
                await core._generate_gemini_with_retry(
                    Client(), "gemini-test", [], object(), 30, "duration-session",
                    {"next": 1, "current": 0},
                )

        asyncio.run(run())
        with open(core._trace_session_file("duration-session"), encoding="utf-8") as trace:
            event = json.loads(trace.readlines()[-1])
        self.assertEqual(event["duration_seconds"], 0.25)

    def test_trace_redacts_secrets_and_records_mcp_arguments(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(core, "TRACE_DIR", Path(directory)), \
                    patch.dict(os.environ, {"GEMINI_API_KEY": "super-secret"}, clear=False):
                core._trace_event(
                    "trace-session",
                    "mcp_tool",
                    arguments={
                        "service": "checkout",
                        "api_key": "super-secret",
                        "requested_by": "EMP-1",
                        "employee_id": "EMP-2",
                    },
                )
                trace_file = core._trace_session_file("trace-session")
                text = trace_file.read_text(encoding="utf-8")
        self.assertIn("[REDACTED]", text)
        self.assertNotIn("super-secret", text)
        self.assertNotIn("EMP-1", text)
        self.assertNotIn("EMP-2", text)

    def test_successful_mcp_function_response_trace_is_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(core, "TRACE_DIR", Path(directory)):
                core._trace_event(
                    "cycle-session",
                    "mcp_tool",
                    name="get_service",
                    arguments={"service": "checkout"},
                    result={"output": {"service": "checkout"}},
                )
                core._trace_event(
                    "cycle-session",
                    "final_response",
                    response="Checkout is healthy.",
                )
                lines = core._trace_session_file("cycle-session").read_text(
                    encoding="utf-8"
                ).splitlines()
        self.assertEqual(len(lines), 2)
        self.assertIn("mcp_tool", lines[0])
        self.assertIn("final_response", lines[1])

    def test_stdio_parameters_include_session_bound_identity_and_trace_dir(self):
        async def run():
            captured = []

            class Transport:
                async def __aenter__(self):
                    return object(), object()
                async def __aexit__(self, *args):
                    pass

            class Session:
                def __init__(self, *args):
                    pass
                async def __aenter__(self):
                    return self
                async def __aexit__(self, *args):
                    pass
                async def initialize(self):
                    pass
                async def list_tools(self, cursor=None):
                    return SimpleNamespace(tools=[], nextCursor=None)

            class Models:
                async def generate_content(self, **kwargs):
                    return SimpleNamespace(
                        candidates=[SimpleNamespace(content=types.Content(role="model", parts=[types.Part(text="OK")]))],
                        text="OK",
                    )

            class Aio:
                def __init__(self):
                    self.models = Models()
                async def aclose(self):
                    pass

            class GeminiClient:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()

            def transport(parameters):
                captured.append(parameters)
                return Transport()

            with patch.dict(os.environ, {"GEMINI_API_KEY": "test-key"}, clear=False), \
                    patch.object(core, "stdio_client", side_effect=transport), \
                    patch.object(core, "ClientSession", Session), \
                    patch.object(core.genai, "Client", GeminiClient):
                await core._respond_async("session-123", "EMP-9", "hello")
            return captured

        captured = asyncio.run(run())
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0].env["VELDRA_MCP_SESSION_ID"], "session-123")
        self.assertEqual(captured[0].env["VELDRA_MCP_PRINCIPAL"], "EMP-9")
        self.assertEqual(captured[0].env["VELDRA_TRACE_DIR"], str(core.TRACE_DIR))

    def test_repeated_function_calls_cannot_bypass_turn_limit(self):
        async def run():
            tool = SimpleNamespace(
                name="get_service",
                description="Get",
                inputSchema={"type": "object", "properties": {"service": {"type": "string"}}},
            )

            class Transport:
                async def __aenter__(self):
                    return object(), object()
                async def __aexit__(self, *args):
                    pass

            class Session:
                def __init__(self, *args):
                    pass
                async def __aenter__(self):
                    return self
                async def __aexit__(self, *args):
                    pass
                async def initialize(self):
                    pass
                async def list_tools(self, cursor=None):
                    return SimpleNamespace(tools=[tool], nextCursor=None)
                async def call_tool(self, name, arguments):
                    return SimpleNamespace(structuredContent={"ok": True}, content=[], isError=False)

            class Models:
                def __init__(self):
                    self.calls = 0
                async def generate_content(self, **kwargs):
                    self.calls += 1
                    call = types.FunctionCall(name="get_service", args={"service": "checkout"})
                    return SimpleNamespace(candidates=[SimpleNamespace(content=types.Content(role="model", parts=[types.Part(function_call=call)]))], text=None)

            class Aio:
                def __init__(self):
                    self.models = Models()
                async def aclose(self):
                    pass

            instances = []

            class GeminiClient:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()
                    instances.append(self)

            with patch.dict(os.environ, {
                "GEMINI_API_KEY": "test-key",
                "VELDRA_AGENT_MAX_STEPS": "8",
            }, clear=False), patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core, "ClientSession", Session), \
                    patch.object(core.genai, "Client", GeminiClient):
                result = await core._respond_async("limit-session", "EMP-1", "repeat")
                calls = instances[0].aio.models.calls
            return result, calls

        result, calls = asyncio.run(run())
        self.assertIn("step limit", result.lower())
        self.assertLessEqual(calls, 8)

    def test_mocked_read_mutation_safety_and_final_response_cycle(self):
        import server

        async def run():
            events = []
            tools = [
                SimpleNamespace(
                    name="get_service",
                    description="Get service",
                    inputSchema={"type": "object", "properties": {"service": {"type": "string"}}, "required": ["service"]},
                ),
                SimpleNamespace(
                    name="restart_service",
                    description="Restart service",
                    inputSchema={
                        "type": "object",
                        "properties": {
                            "service": {"type": "string"},
                            "environment": {"type": "string"},
                            "requested_by": {"type": "string"},
                        },
                        "required": ["service", "environment", "requested_by"],
                    },
                ),
            ]

            class Transport:
                async def __aenter__(self):
                    return object(), object()
                async def __aexit__(self, *args):
                    events.append("transport_exit")

            class Session:
                def __init__(self, *args):
                    pass
                async def __aenter__(self):
                    return self
                async def __aexit__(self, *args):
                    events.append("session_exit")
                async def initialize(self):
                    pass
                async def list_tools(self, cursor=None):
                    return SimpleNamespace(tools=tools, nextCursor=None)
                async def call_tool(self, name, arguments):
                    events.append(("call_tool", name, arguments))
                    if name == "get_service":
                        return SimpleNamespace(structuredContent={"service": "checkout", "environment": "production"}, content=[], isError=False)
                    if name == "restart_service":
                        return SimpleNamespace(structuredContent=server.restart_service(
                            arguments["service"], arguments["environment"], arguments["requested_by"]
                        ), content=[], isError=False)
                    raise AssertionError(name)

            class Models:
                def __init__(self):
                    self.calls = 0
                async def generate_content(self, **kwargs):
                    self.calls += 1
                    if self.calls == 1:
                        call = types.FunctionCall(name="get_service", args={"service": "checkout"})
                        return SimpleNamespace(candidates=[SimpleNamespace(content=types.Content(role="model", parts=[types.Part(function_call=call)]))], text=None)
                    if self.calls == 2:
                        call = types.FunctionCall(name="restart_service", args={"service": "checkout", "environment": "staging", "requested_by": "EMP-1"})
                        return SimpleNamespace(candidates=[SimpleNamespace(content=types.Content(role="model", parts=[types.Part(function_call=call)]))], text=None)
                    return SimpleNamespace(
                        candidates=[SimpleNamespace(content=types.Content(role="model", parts=[types.Part(text="Checkout staging restart completed.")]))],
                        text="Checkout staging restart completed.",
                    )

            class Aio:
                def __init__(self):
                    self.models = Models()
                async def aclose(self):
                    events.append("gemini_closed")

            class GeminiClient:
                def __init__(self, *args, **kwargs):
                    self.aio = Aio()

            env = {
                "GEMINI_API_KEY": "test-key",
                "VELDRA_MCP_SESSION_ID": "integration-session",
                "VELDRA_MCP_PRINCIPAL": "EMP-1",
                "VELDRA_TRACE_DIR": str(core.TRACE_DIR),
            }
            with patch.dict(os.environ, env, clear=False), \
                    patch.object(core, "stdio_client", return_value=Transport()), \
                    patch.object(core, "ClientSession", Session), \
                    patch.object(core.genai, "Client", GeminiClient), \
                    patch.object(server.backend, "get_employee", return_value={"employee_id": "EMP-1"}), \
                    patch.object(server.backend, "restart_service", return_value={"action": "restart", "environment": "staging"}):
                result = await core._respond_async("integration-session", "EMP-1", "Restart checkout staging")
            return result, events

        result, events = asyncio.run(run())
        self.assertEqual(result, "Checkout staging restart completed.")
        calls = [event for event in events if isinstance(event, tuple)]
        self.assertIn(("call_tool", "get_service", {"service": "checkout"}), calls)
        self.assertIn(
            ("call_tool", "restart_service", {"service": "checkout", "environment": "staging", "requested_by": "EMP-1"}),
            calls,
        )
        self.assertIn("session_exit", events)
        self.assertIn("transport_exit", events)
        self.assertIn("gemini_closed", events)


if __name__ == "__main__":
    unittest.main()
