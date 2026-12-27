"""Sync example: statically inspect a script/exe and launch a managed debug session."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pythonhornet import PyHornet


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python debug_launch.py <path-to-script-or-exe>")
        raise SystemExit(1)

    target = Path(sys.argv[1])
    ph = PyHornet()

    inspection = ph.debug.inspect(file=target)
    print("Target inspection:")
    print(json.dumps(inspection, indent=2))

    if not inspection.get("supported"):
        print("Target is not supported for debugging.")
        return

    session = ph.debug.launch(target, stop_on_entry=True)
    print("\nLaunched debug session:")
    print(json.dumps(session, indent=2))

    print("\nTracked sessions:", len(ph.debug.sessions()))


if __name__ == "__main__":
    main()
