"""Sync example: attach to a running Python PID, run code, and execute a built-in payload."""

from __future__ import annotations

import json
import sys

from pythonhornet import PyHornet


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python inject_code.py <pid>")
        raise SystemExit(1)

    pid = int(sys.argv[1])
    ph = PyHornet()

    info = ph.inject.inspect(pid)
    print(f"Target PID {pid}: {info.get('base_name')} (attachable={info.get('attachable')})")

    ph.inject.attach(pid)
    try:
        res = ph.inject.run(pid, code="import os, sys; print(os.getpid(), sys.version.split()[0])")
        print("\nInline execution result:")
        print(json.dumps(res, indent=2))

        payload_res = ph.inject.payloads.run("runtime-info", pid)
        print("\nPayload 'runtime-info' result:")
        print(json.dumps(payload_res, indent=2))
    finally:
        ph.inject.detach(pid)


if __name__ == "__main__":
    main()
