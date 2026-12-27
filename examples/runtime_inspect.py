"""Sync example: capture a Runtime Inspector snapshot and scan live Python objects."""

from __future__ import annotations

import sys

from pythonhornet import PyHornet


def main() -> None:
    if len(sys.argv) < 2:
        print("Usage: python runtime_inspect.py <pid> [query]")
        raise SystemExit(1)

    pid = int(sys.argv[1])
    query = sys.argv[2] if len(sys.argv) > 2 else ""
    ph = PyHornet()

    snap = ph.inspector.snapshot(pid)
    print(f"Python {snap.get('python_version')} | PID {pid} | {snap.get('duration_ms', 0):.1f} ms")
    print(
        f"  Modules   : {snap.get('modules_total')} "
        f"(entrypoint first: {snap['modules'][0]['name'] if snap.get('modules') else '-'})"
    )
    print(f"  Classes   : {len(snap.get('classes', []))}")
    print(f"  Functions : {len(snap.get('functions', []))}")
    print(f"  Globals   : {len(snap.get('globals', []))}")
    print(f"  Strings   : {len(snap.get('strings', []))}")

    scan = ph.inspector.memory_scan(pid, query=query, value_type="any")
    print(
        f"\nMemory scan for {query!r}: {len(scan.get('matches', []))} match(es) "
        f"across {scan.get('scanned_objects')} object(s) in {scan.get('duration_ms', 0):.1f} ms"
    )
    for match in scan.get("matches", [])[:15]:
        print(
            f"  [{match['location']}:{match['value_type']}] "
            f"{match['owner_name']}.{match['key']} = {match['value']!r}"
        )


if __name__ == "__main__":
    main()
