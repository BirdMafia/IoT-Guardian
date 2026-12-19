"""Run with python -m iot_guardian."""

import argparse
import json
from pathlib import Path
import random
import sys
import time
from urllib.error import URLError

from .client import PATH, request, send_reading
from .config import load_keys, provision
from .demo import run_demo
from .security import signed_headers
from .server import make_server


def main(argv=None):
    parser = argparse.ArgumentParser(description="IoT Guardian: authenticated telemetry lab")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="Run local success and rejection scenarios")
    demo.add_argument("--output", type=Path, help="Write a sanitized JSON report")
    init = commands.add_parser("init", help="Generate local device keys without printing them")
    init.add_argument("--config", default=".local/devices.json")
    init.add_argument("--devices", nargs="+", default=["sensor-a", "sensor-b"])
    serve = commands.add_parser("serve", help="Run the telemetry receiver")
    serve.add_argument("--config", default=".local/devices.json")
    serve.add_argument("--db", default=".local/telemetry.db")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8765)
    serve.add_argument("--cert")
    serve.add_argument("--key")
    for name in ("simulate", "read"):
        command = commands.add_parser(name, help="Send simulated readings" if name == "simulate" else "Read a device's own history")
        command.add_argument("--config", default=".local/devices.json")
        command.add_argument("--device", default="sensor-a")
        command.add_argument("--url", default="http://127.0.0.1:8765")
        command.add_argument("--ca", help="Trusted CA certificate for HTTPS")
        if name == "simulate":
            command.add_argument("--count", type=int, default=5)
            command.add_argument("--interval", type=float, default=0.25)
    add_hub_commands(commands)
    args = parser.parse_args(argv)
    if hasattr(args, "handler"):
        return run_hub_command(args)
    try:
        if args.command == "demo":
            result = run_demo()
            output = json.dumps(result, indent=2)
            print(output)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(output + "\n", encoding="utf-8")
            return 0 if result["all_passed"] else 1
        if args.command == "init":
            provision(args.config, args.devices)
            print(f"Provisioned {len(args.devices)} devices. Keys saved locally to {args.config}.")
            return 0
        keys = load_keys(args.config)
        if args.command == "serve":
            Path(args.db).parent.mkdir(parents=True, exist_ok=True)
            with make_server(keys, args.db, args.host, args.port, args.cert, args.key) as server:
                scheme = "https" if args.cert else "http"
                print(f"Listening at {scheme}://{args.host}:{server.server_port}", flush=True)
                server.serve_forever()
        else:
            if args.device not in keys:
                raise ValueError("Device is not enrolled in the local configuration")
            key = keys[args.device]
            if args.command == "read":
                status, result = request(args.url, "GET", signed_headers(key, "GET", PATH, args.device), ca=args.ca)
                print(json.dumps({"status": status, **result}, indent=2))
                return 0 if status == 200 else 1
            if not 1 <= args.count <= 10000 or not 0 <= args.interval <= 60:
                raise ValueError("Count must be 1..10000 and interval 0..60 seconds")
            rng = random.Random(42)
            for index in range(args.count):
                reading = {"temperature_c": round(rng.uniform(20, 30), 2),
                           "humidity_pct": round(rng.uniform(35, 60), 2),
                           "battery_v": round(rng.uniform(3.5, 4.2), 2)}
                status, result = send_reading(args.url, args.device, key, reading, args.ca)
                print(json.dumps({"status": status, "reading": reading, **result}))
                if status != 201:
                    return 1
                if index + 1 < args.count:
                    time.sleep(args.interval)
        return 0
    except KeyboardInterrupt:
        print("Stopped.")
        return 0
    except (OSError, ValueError, URLError) as error:
        # Configuration errors are intentionally concise; do not dump key material.
        print(f"Error: {error}", file=sys.stderr)
        return 1


def add_hub_commands(commands):
    hub = commands.add_parser("hub", help="Run the home sensor hub and phone dashboard")
    hub.add_argument("--data", default=".local/hub", help="Folder for the database and keys")
    hub.add_argument("--port", type=int, default=8765, help="Loopback HTTP port for this computer or a local proxy")
    hub.add_argument("--lan", action="store_true", help="Also listen on the home network with HTTPS (for sensors)")
    hub.add_argument("--lan-port", type=int, default=8443)
    hub.add_argument("--hostname", action="append", default=[], help="Extra name for the hub's certificate")
    hub.add_argument("--cert", help="Use your own certificate instead of the hub's local CA")
    hub.add_argument("--key")
    hub.add_argument("--secure-cookies", action="store_true",
                     help="Mark sign-in cookies Secure (use when a local HTTPS proxy such as tailscale serve fronts the hub)")
    hub.set_defaults(handler="hub")

    user = commands.add_parser("user", help="Add a dashboard user or reset a password")
    user.add_argument("name")
    user.add_argument("--data", default=".local/hub")
    user.add_argument("--password-stdin", action="store_true", help="Read the password from standard input")
    user.set_defaults(handler="user")

    trial = commands.add_parser("try", help="Start a throwaway hub with a simulated house and open the dashboard")
    trial.add_argument("--port", type=int, default=8765)
    trial.add_argument("--period", type=float, default=5.0, help="Seconds between simulated reports")
    trial.add_argument("--steps", type=int, help="Stop after this many steps (default: run until Ctrl+C)")
    trial.add_argument("--no-browser", action="store_true")
    trial.set_defaults(handler="try")

    check = commands.add_parser("hub-demo", help="Run automated hub checks and print a JSON report")
    check.add_argument("--output", type=Path, help="Write the report to a file")
    check.set_defaults(handler="hub-demo")


def run_hub_command(args):
    import getpass
    import logging

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s: %(message)s")
    try:
        if args.handler == "hub-demo":
            from .hub.demo import run_hub_demo

            result = run_hub_demo()
            output = json.dumps(result, indent=2)
            print(output)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                args.output.write_text(output + "\n", encoding="utf-8")
            return 0 if result["all_passed"] else 1
        if args.handler == "user":
            from .hub.db import Store

            Path(args.data).mkdir(parents=True, exist_ok=True)
            if args.password_stdin:
                password = sys.stdin.readline().rstrip("\r\n")
            else:
                password = getpass.getpass("New password (10+ characters): ")
                if getpass.getpass("Repeat password: ") != password:
                    raise ValueError("Passwords do not match")
            Store(Path(args.data) / "hub.db").add_user(args.name, password, int(time.time()))
            print(f"User {args.name} can now sign in to the dashboard.")
            return 0
        if args.handler == "hub":
            return run_hub(args)
        if args.handler == "try":
            return run_try(args)
    except KeyboardInterrupt:
        print("Stopped.")
        return 0
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 1


def run_hub(args):
    from .hub.runtime import build_hub, serve
    from .hub.tls import ensure_certificates

    if bool(args.cert) != bool(args.key):
        raise ValueError("Supply both --cert and --key")
    listeners = [("127.0.0.1", args.port, None, None)]
    fingerprint = sensor_url = None
    if args.lan:
        from .hub.tls import lan_addresses

        lan_ip = next((a for a in lan_addresses() if a != "127.0.0.1"), "127.0.0.1")
        sensor_url = f"https://{(args.hostname or [lan_ip])[0]}:{args.lan_port}"
        if args.cert:
            cert, key = args.cert, args.key
        else:
            cert, key, ca, fingerprint = ensure_certificates(Path(args.data) / "tls", args.hostname)
            print(f"Sensors trust this hub through {ca}")
            print(f"CA fingerprint (SHA-256): {fingerprint}")
        listeners.append(("0.0.0.0", args.lan_port, cert, key))
    hub = build_hub(args.data, force_secure_cookies=args.secure_cookies, ca_fingerprint=fingerprint,
                    sensor_url=sensor_url)
    if hub.store.user_count() == 0:
        print("No dashboard users yet. Add one with: iot-guardian user <name>", file=sys.stderr)
    print(f"Dashboard on this computer: http://127.0.0.1:{args.port}")
    if args.lan:
        print(f"Sensors on your network: {sensor_url}")
    try:
        serve(hub.app, listeners)
    finally:
        hub.close()
    return 0


def run_try(args):
    import secrets
    import tempfile
    import threading
    import webbrowser

    from .hub.runtime import build_hub, uvicorn_server
    from .hub.simulator import VirtualHouse

    with tempfile.TemporaryDirectory(prefix="home-guardian-try-") as directory:
        hub = build_hub(directory, tick_interval=5)
        hub.store.update_settings({"door_open_minutes": 1}, int(time.time()), "try")
        hub.store.add_user("demo", secrets.token_urlsafe(24), int(time.time()))
        token = secrets.token_urlsafe(24)
        hub.app.state.one_time_tokens = {token: "demo"}
        server = uvicorn_server(hub.app, "127.0.0.1", args.port)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()
        while not server.started:
            if not thread.is_alive():
                raise OSError(f"Could not listen on port {args.port}; try --port")
            time.sleep(0.05)
        url = f"http://127.0.0.1:{args.port}"
        house = VirtualHouse(hub.store, url).setup()
        link = f"{url}/auth/one-time?token={token}"
        print(f"Dashboard: {link}")
        print("This link signs you in once. Press Ctrl+C to stop; all data is deleted on exit.")
        if not args.no_browser:
            webbrowser.open(link)

        def report(step, attacks):
            if attacks:
                print(f"Step {step}: attacker tried replay, tampering and a forged identity -> {attacks}")

        try:
            house.run(steps=args.steps, period=args.period, on_step=report)
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            hub.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
