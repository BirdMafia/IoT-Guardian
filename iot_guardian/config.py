"""Local provisioning. Never put generated keys in version control."""

import json
from pathlib import Path
import re
import secrets

from .security import DEVICE_ID


def provision(path, devices):
    devices = list(devices)
    if not devices or len(set(devices)) != len(devices) or any(not DEVICE_ID.fullmatch(d) for d in devices):
        raise ValueError("Use unique device IDs containing letters, numbers, underscores, or hyphens")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    values = {device: secrets.token_hex(32) for device in devices}
    # Exclusive create avoids accidentally replacing enrolled devices' credentials.
    with target.open("x", encoding="utf-8") as stream:
        json.dump({"devices": values}, stream, indent=2)
        stream.write("\n")
    return load_keys(target)


def load_keys(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    values = data.get("devices") if isinstance(data, dict) else None
    if not isinstance(values, dict) or not values:
        raise ValueError("Configuration must contain a nonempty devices mapping")
    keys = {}
    for device, value in values.items():
        if (not DEVICE_ID.fullmatch(device) or not isinstance(value, str)
                or not re.fullmatch(r"[0-9a-f]{64}", value)):
            raise ValueError("Each device needs a valid ID and 32-byte hex key")
        keys[device] = bytes.fromhex(value)
    return keys
