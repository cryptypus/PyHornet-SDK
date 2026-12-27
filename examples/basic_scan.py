"""Sync example: check environment, list Python runtimes, scan processes, and detect a file."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pythonhornet import PyHornet


def main() -> None:
    ph = PyHornet()

    print("Version:", ph.version())

    doctor = ph.doctor()
    print("\nDoctor:")
    print(json.dumps({"architecture": doctor.get("architecture"), "windows": doctor.get("windows_version")}, indent=2))

    runtimes = ph.runtimes()
    print(f"\nDiscovered {len(runtimes)} Python runtime(s):")
    for rt in runtimes:
        print(f"  - Python {rt['version']} ({rt['architecture']}): {rt['executable_path']}")

    procs = ph.scan()
    print(f"\nFound {len(procs)} running Python process(es):")
    for proc in procs:
        print(f"  - PID {proc['pid']} {proc['base_name']} ({proc['python_version']}, {proc['runtime_type']})")

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__)
    report = ph.detect(target)
    print(f"\nStatic detection for {target}:")
    print(json.dumps({
        "python_detected": report.get("python_detected"),
        "packaging": report.get("packaging"),
        "confidence": report.get("confidence"),
    }, indent=2))


if __name__ == "__main__":
    main()
