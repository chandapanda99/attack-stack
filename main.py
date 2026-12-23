"""Start Attack Stack and open it in the browser."""

import argparse
import socket
import sys
import threading
import webbrowser

import uvicorn

from attackstack.server.app import create_app

HOST = "127.0.0.1"
PORT = 8470


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--no-browser", action="store_true", help="only start the server")
    # Used by the Windows app, which starts this program and shows its page in a window.
    parser.add_argument("--desktop", action="store_true", help=argparse.SUPPRESS)
    # Used by the build, to prove that the packed program has every part it needs.
    parser.add_argument("--self-check", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.self_check:
        return self_check()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform != "win32":
        # Lets the app restart at once on the same port. On Windows this would share the port.
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        listener.bind((HOST, 0 if args.desktop else args.port))
    except OSError:
        sys.exit(f"Port {args.port} is already in use. Try: uv run main.py --port {args.port + 1}")
    listener.listen()
    address = f"http://{HOST}:{listener.getsockname()[1]}"
    server = uvicorn.Server(
        uvicorn.Config(create_app(), log_level="warning", timeout_graceful_shutdown=2)
    )

    if args.desktop:
        print(f"READY {address}", flush=True)
        threading.Thread(target=stop_with_window, args=[server], daemon=True).start()
    else:
        print(f"Attack Stack is running at {address}. Press Ctrl+C to stop.")
        if not args.no_browser:
            webbrowser.open(address)
    server.run(sockets=[listener])


def stop_with_window(server: uvicorn.Server) -> None:
    """The window holds our input open. It closes when the window does, even after a crash."""
    sys.stdin.buffer.read()
    server.should_exit = True


def self_check() -> None:
    """Load the web page and every kind of AI service, without contacting any."""
    from typing import get_args

    import keyring

    from attackstack.ai.client import build_model
    from attackstack.ai.connections import Connection, Kind

    create_app()
    for kind in get_args(Kind):
        connection = Connection(name=kind, kind=kind, model="m", address="https://example.com/v1")
        build_model(connection, "no-key")
    print(f"OK, keys go to {type(keyring.get_keyring()).__module__}")


if __name__ == "__main__":
    main()
