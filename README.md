<div align="center">
  <a href="https://github.com/cryptypus/PyHornet">
    <img alt="PyHornet Icon" src="https://raw.githubusercontent.com/cryptypus/PyHornet/main/assets/icons/pyhornet.svg" width="84" />
  </a>

  <h1>PyHornet-SDK</h1>

  <p><strong>Zero-dependency Python SDK (sync &amp; async) for the <a href="https://github.com/cryptypus/PyHornet">PyHornet</a> CLI.</strong></p>

  <p>
    <a href="https://github.com/cryptypus/PyHornet-SDK/releases"><img alt="Release" src="https://img.shields.io/badge/RELEASE-V0.2.0-10b981?style=for-the-badge&labelColor=2b313a" /></a>
    <img alt="Platform" src="https://img.shields.io/badge/PLATFORM-WINDOWS%20X64-2563eb?style=for-the-badge&labelColor=2b313a" />
    <a href="https://github.com/cryptypus/PyHornetMCP"><img alt="MCP Server" src="https://img.shields.io/badge/MCP-PYHORNETMCP-7c3aed?style=for-the-badge&labelColor=2b313a" /></a>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/LICENSE-MIT-64748b?style=for-the-badge&labelColor=2b313a" /></a>
  </p>

  <p>
    <img alt="Python 3.9+" src="https://img.shields.io/badge/Python-3.9+-3776AB?style=flat-square&logo=python&logoColor=white&labelColor=1c2026" />
    <a href="https://github.com/cryptypus/PyHornet"><img alt="PyHornet CLI" src="https://img.shields.io/badge/Backend-PyHornet%20CLI-b7410e?style=flat-square&logo=rust&logoColor=white&labelColor=1c2026" /></a>
    <a href="https://github.com/cryptypus/PyHornet-SDK"><img alt="GitHub" src="https://img.shields.io/badge/Repo-PyHornet--SDK-334155?style=flat-square&logo=github&logoColor=white&labelColor=1c2026" /></a>
    <img alt="API" src="https://img.shields.io/badge/API-sync%20%2B%20async-0284c7?style=flat-square&labelColor=1c2026" />
    <img alt="Zero Dependencies" src="https://img.shields.io/badge/Dependencies-none-10b981?style=flat-square&labelColor=1c2026" />
  </p>

  <p>
    <a href="#install">Install</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#api">API</a> ·
    <a href="#development">Development</a> ·
    <a href="https://github.com/cryptypus/PyHornetMCP">MCP Server</a>
  </p>
</div>

---

## Install

Requires [PyHornet](https://github.com/cryptypus/PyHornet/releases) installed (`pyhornet.exe` on `PATH`, set via `PYHORNET_BIN`, or passed directly as `PyHornet(binary=...)`).

```powershell
pip install pyhornet-sdk
```

## Quick Start

```python
from pythonhornet import PyHornet

ph = PyHornet()

# Discover running Python processes & interpreters
procs = ph.scan()
runtimes = ph.runtimes()

# Static inspection of a script or packaged executable
report = ph.detect(r".\dist\MyApp.exe")

# Run code or a built-in payload inside a live Python process
res = ph.inject.run(pid=4820, code="import sys; print(sys.version)")
info = ph.inject.payloads.run("runtime-info", pid=4820)

# Inspect live modules, classes, functions, globals, and strings
snap = ph.inspector.snapshot(pid=4820)

# Scan and narrow live Python objects (strings, ints, floats, bools)
hits = ph.inspector.memory_scan(pid=4820, query="score", value_type="int")
narrowed = ph.inspector.memory_scan(pid=4820, query="42", value_type="int", narrow_to=hits["matches"])

# Launch & inspect debug sessions
session = ph.debug.launch(r".\app.py", stop_on_entry=True, breakpoints=[18])
sessions = ph.debug.sessions()
```

Async (`AsyncPyHornet` mirrors every sync method and namespace):

```python
import asyncio
from pythonhornet import AsyncPyHornet

async def main() -> None:
    ph = AsyncPyHornet()
    procs, runtimes, payloads = await asyncio.gather(
        ph.scan(),
        ph.runtimes(),
        ph.inject.payloads.list(),
    )

asyncio.run(main())
```

## API

| Namespace | Methods |
| --- | --- |
| `PyHornet` / `AsyncPyHornet` | `version()`, `scan()`, `inspect(path)`, `detect(file)`, `runtimes()`, `runtime_info(pid)`, `launch(script, ...)`, `logs(limit)`, `doctor()`, `raw(args, ...)` |
| `ph.inject` | `list()`, `inspect(pid)`, `attach(pid)`, `status(pid)`, `run(pid, code=..., file=...)`, `history(limit)`, `detach(pid)` |
| `ph.inject.payloads` | `list()`, `show(id)`, `run(id, pid, yes=...)` |
| `ph.inspector` | `snapshot(pid)`, `set_value(pid, source, name, value_literal)`, `memory_scan(pid, query, ...)`, `memory_patch(pid, owner_id, location, key, value_type, new_value)` |
| `ph.debug` | `launch(target, ...)`, `processes()`, `inspect(pid=..., file=...)`, `status(pid)`, `attach(pid)`, `sessions()`, `detach(pid)` |
| `ph.workflows` | `list()`, `run(target)` |

Binary resolution order: `PyHornet(binary=...)` → `PYHORNET_BIN` → `PATH` → standard `%ProgramFiles%` / `%LOCALAPPDATA%` install directories.

Errors inherit from `PyHornetError`: `PyHornetNotFoundError`, `PyHornetCommandError`, and `PyHornetParseError`.

## Examples

- [basic_scan.py](examples/basic_scan.py) — sync environment, runtime, process, and file detection
- [inject_code.py](examples/inject_code.py) — attach, execute inline code, run `runtime-info`, and detach
- [runtime_inspect.py](examples/runtime_inspect.py) — capture runtime snapshot and scan/narrow live objects
- [debug_launch.py](examples/debug_launch.py) — inspect and launch a debug session
- [async_overview.py](examples/async_overview.py) — concurrent discovery with `AsyncPyHornet`

## Development

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m unittest discover -s tests -v
```

To run the optional live CLI smoke test:

```powershell
$env:PYHORNET_BIN = "C:\path\to\pyhornet.exe"
python -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
