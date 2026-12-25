import argparse
import uuid

from agent.core import respond


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Chat with the Veldra incident-response agent.")
    parser.add_argument("--user", required=True, help="Veldra employee ID for the caller.")
    parser.add_argument("--session", help="Optional session ID; a new one is generated when omitted.")
    args = parser.parse_args(argv)
    session_id = args.session or str(uuid.uuid4())
    print(f"Session: {session_id}")
    print(
        "Enter messages; send Ctrl-D on Unix/macOS or Ctrl-Z followed by Enter "
        "on Windows, or type exit/quit to stop."
    )

    while True:
        try:
            message = input("> ")
        except EOFError:
            print()
            return 0
        except KeyboardInterrupt:
            print("\nStopped.")
            return 0
        if message.strip().lower() in {"exit", "quit"}:
            return 0
        if not message.strip():
            continue
        print(respond(session_id, args.user, message))


if __name__ == "__main__":
    raise SystemExit(main())
