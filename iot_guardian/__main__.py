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
    args = parser.parse_args(argv)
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


if __name__ == "__main__":
    sys.exit(main())
