"""Async example: run discovery calls concurrently with AsyncPyHornet."""

from __future__ import annotations

import asyncio

from pythonhornet import AsyncPyHornet


async def main() -> None:
    ph = AsyncPyHornet()

    version, doctor, runtimes, procs, payloads = await asyncio.gather(
        ph.version(),
        ph.doctor(),
        ph.runtimes(),
        ph.scan(),
        ph.inject.payloads.list(),
    )

    print(f"CLI      : {version}")
    print(f"Arch     : {doctor.get('architecture')}")
    print(f"Runtimes : {len(runtimes)}")
    print(f"Processes: {len(procs)}")
    print(f"Payloads : {len(payloads)}")


if __name__ == "__main__":
    asyncio.run(main())
