import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import call, patch

import chat
import run_tasks


class ChatCliTests(unittest.TestCase):
    def test_chat_cli_uses_requested_user_and_session(self):
        replies = []

        def fake_respond(session_id, user, message):
            replies.append((session_id, user, message))
            return "reply"

        with patch.object(chat, "respond", fake_respond), patch("builtins.input", side_effect=["hello", "quit"]):
            with redirect_stdout(io.StringIO()):
                status = chat.main(["--user", "E1063", "--session", "session-123"])
        self.assertEqual(status, 0)
        self.assertEqual(replies, [("session-123", "E1063", "hello")])

    def test_chat_cli_generates_session_when_omitted(self):
        replies = []
        with patch.object(chat.uuid, "uuid4", return_value="generated-session"), \
                patch.object(
                    chat,
                    "respond",
                    side_effect=lambda session_id, user, message: (
                        replies.append((session_id, user, message)) or "reply"
                    ),
                ), \
                patch("builtins.input", side_effect=["hello", "exit"]), \
                redirect_stdout(io.StringIO()) as output:
            status = chat.main(["--user", "E1063"])

        self.assertEqual(status, 0)
        self.assertEqual(replies, [("generated-session", "E1063", "hello")])
        self.assertIn("Session: generated-session", output.getvalue())

    def test_chat_cli_skips_blank_messages(self):
        replies = []
        with patch.object(
            chat,
            "respond",
            side_effect=lambda session_id, user, message: (
                replies.append((session_id, user, message)) or "reply"
            ),
        ), patch("builtins.input", side_effect=[" ", "\t", "", "hello", "quit"]):
            with redirect_stdout(io.StringIO()):
                status = chat.main(["--user", "E1063", "--session", "session-123"])

        self.assertEqual(status, 0)
        self.assertEqual(replies, [("session-123", "E1063", "hello")])

    def test_chat_cli_handles_eof_cleanly_and_explains_platform_shortcuts(self):
        with patch.object(chat, "respond") as respond, \
                patch("builtins.input", side_effect=EOFError), \
                redirect_stdout(io.StringIO()) as output:
            status = chat.main(["--user", "E1063", "--session", "session-123"])

        self.assertEqual(status, 0)
        self.assertIn("Ctrl-D on Unix/macOS", output.getvalue())
        self.assertIn("Ctrl-Z followed by Enter on Windows", output.getvalue())
        respond.assert_not_called()

    def test_chat_cli_exit_commands_are_case_insensitive(self):
        for command in ("EXIT", "QuIt"):
            with self.subTest(command=command), \
                    patch.object(chat, "respond") as respond, \
                    patch("builtins.input", return_value=command):
                with redirect_stdout(io.StringIO()):
                    status = chat.main(["--user", "E1063", "--session", "session-123"])

            self.assertEqual(status, 0)
            respond.assert_not_called()

    def test_chat_cli_handles_ctrl_c_cleanly(self):
        with patch("builtins.input", side_effect=KeyboardInterrupt):
            with redirect_stdout(io.StringIO()) as output:
                status = chat.main(["--user", "E1063", "--session", "session-123"])
        self.assertEqual(status, 0)
        self.assertIn("Stopped.", output.getvalue())


class RunTasksHandlingTests(unittest.TestCase):
    def test_multi_message_task_preserves_session_and_results_format(self):
        with tempfile.TemporaryDirectory() as directory:
            tasks = Path(directory) / "tasks.json"
            results = Path(directory) / "results.json"
            tasks.write_text(json.dumps([{
                "id": "TASK-1",
                "messages": [
                    {"user": "E1063", "text": "First message"},
                    {"user": "E1063", "text": "Second message"},
                ],
            }]), encoding="utf-8")
            with patch(
                "sys.argv",
                ["run_tasks.py", str(tasks), str(results)],
            ), patch.object(
                run_tasks,
                "respond",
                side_effect=["First reply", "Second reply"],
            ) as respond:
                status = run_tasks.main()

            output = json.loads(results.read_text(encoding="utf-8"))

        self.assertEqual(status, 0)
        self.assertEqual(output, [{"id": "TASK-1", "replies": ["First reply", "Second reply"]}])
        self.assertEqual(
            respond.call_args_list,
            [
                call("TASK-1", "E1063", "First message"),
                call("TASK-1", "E1063", "Second message"),
            ],
        )

    def test_response_failure_is_reported_without_overwriting_results(self):
        with tempfile.TemporaryDirectory() as directory:
            tasks = Path(directory) / "tasks.json"
            results = Path(directory) / "results.json"
            tasks.write_text(json.dumps([{
                "id": "TASK-FAIL",
                "messages": [
                    {"user": "E1063", "text": "First message"},
                    {"user": "E1063", "text": "Second message"},
                ],
            }]), encoding="utf-8")
            existing_results = '{"existing": "keep me"}\n'
            results.write_text(existing_results, encoding="utf-8")

            with patch(
                "sys.argv",
                ["run_tasks.py", str(tasks), str(results)],
            ), patch.object(
                run_tasks,
                "respond",
                side_effect=["First reply", RuntimeError("sensitive failure detail")],
            ), patch("sys.stderr", new_callable=io.StringIO) as errors:
                status = run_tasks.main()

            self.assertEqual(results.read_text(encoding="utf-8"), existing_results)

        self.assertEqual(status, 1)
        self.assertIn("TASK-FAIL", errors.getvalue())
        self.assertIn("message 1", errors.getvalue())
        self.assertIn("RuntimeError", errors.getvalue())
        self.assertNotIn("sensitive failure detail", errors.getvalue())

    def test_generated_evaluation_outputs_are_ignored_by_gitignore(self):
        gitignore = (Path(__file__).resolve().parents[1] / ".gitignore").read_text(encoding="utf-8")
        for pattern in ("/results.json", "/results*.json", "/*.jsonl", "/*.log"):
            self.assertIn(pattern, gitignore)

    def test_malformed_json_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            tasks = Path(directory) / "tasks.json"
            tasks.write_text("[", encoding="utf-8")
            with patch("sys.argv", ["run_tasks.py", str(tasks), str(Path(directory) / "results.json")]):
                with patch("sys.stderr", new_callable=io.StringIO) as errors:
                    status = run_tasks.main()
        self.assertEqual(status, 1)
        self.assertIn("Malformed task JSON", errors.getvalue())

    def test_unexpected_task_shape_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            tasks = Path(directory) / "tasks.json"
            tasks.write_text(json.dumps([{"id": "S1", "messages": "not-a-list"}]), encoding="utf-8")
            with patch("sys.argv", ["run_tasks.py", str(tasks), str(Path(directory) / "results.json")]):
                with patch("sys.stderr", new_callable=io.StringIO) as errors:
                    status = run_tasks.main()
        self.assertEqual(status, 1)
        self.assertIn("Unexpected task shape", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
