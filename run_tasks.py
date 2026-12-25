import json
import sys
from pathlib import Path

from agent.core import respond


def _load_tasks(path: str) -> list[dict]:
    try:
        with open(path, encoding="utf-8") as source:
            tasks = json.load(source)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed task JSON in {path}: line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    except OSError as exc:
        raise ValueError(f"Could not read task file {path}: {exc}") from exc

    if not isinstance(tasks, list):
        raise ValueError("Unexpected task JSON shape: top-level value must be a list.")
    for index, task in enumerate(tasks):
        if not isinstance(task, dict):
            raise ValueError(f"Unexpected task shape at index {index}: task must be an object.")
        if not isinstance(task.get("id"), str) or not task["id"].strip():
            raise ValueError(f"Unexpected task shape at index {index}: id must be a non-empty string.")
        messages = task.get("messages")
        if not isinstance(messages, list):
            raise ValueError(f"Unexpected task shape at index {index}: messages must be a list.")
        for message_index, message in enumerate(messages):
            if not isinstance(message, dict):
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: message must be an object."
                )
            if not isinstance(message.get("user"), str) or not message["user"].strip():
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: user must be a non-empty string."
                )
            if not isinstance(message.get("text"), str):
                raise ValueError(
                    f"Unexpected task shape at index {index}, message {message_index}: text must be a string."
                )
    return tasks


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: python run_tasks.py <tasks.json> <results.json>", file=sys.stderr)
        return 2
    tasks_path, results_path = sys.argv[1], sys.argv[2]
    try:
        tasks = _load_tasks(tasks_path)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    results = []
    for task in tasks:
        replies = []
        for message_index, message in enumerate(task["messages"]):
            try:
                reply = respond(task["id"], message["user"], message["text"])
            except Exception as exc:
                print(
                    f"Task {task['id']}, message {message_index}: "
                    f"response failed ({type(exc).__name__}).",
                    file=sys.stderr,
                )
                return 1
            replies.append(reply)
        results.append({"id": task["id"], "replies": replies})

    try:
        Path(results_path).parent.mkdir(parents=True, exist_ok=True)
        with open(results_path, "w", encoding="utf-8") as destination:
            json.dump(results, destination, indent=2, ensure_ascii=False)
    except OSError as exc:
        print(f"Could not write results file {results_path}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
