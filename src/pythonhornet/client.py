"""Core client and binary discovery for the PyHornet CLI."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from os import PathLike
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from .debug import DebugClient
from .exceptions import PyHornetCommandError, PyHornetNotFoundError, PyHornetParseError
from .inject import InjectClient
from .inspector import InspectorClient
from .workflows import WorkflowClient

StrPath = Union[str, PathLike[str]]

_CREATE_NO_WINDOW = 0x0800_0000


def find_pyhornet_binary(binary: Optional[StrPath] = None) -> Path:
    """Resolve the path to `pyhornet.exe`.

    Search order:
    1. Explicit `binary` argument.
    2. `PYHORNET_BIN` environment variable.
    3. `pyhornet` / `pyhornet.exe` on `PATH`.
    4. Standard install locations under `%ProgramFiles%` and `%LOCALAPPDATA%`.
    """
    candidates: list[Path] = []
    if binary is not None:
        explicit = Path(binary)
        if explicit.is_file():
            return explicit
        raise PyHornetNotFoundError(f"PyHornet binary not found at: {explicit}")

    env_bin = os.environ.get("PYHORNET_BIN")
    if env_bin:
        candidates.append(Path(env_bin))

    for name in ("pyhornet", "pyhornet.exe"):
        found = shutil.which(name)
        if found:
            return Path(found)

    for env_var, rel in (
        ("ProgramFiles", Path("PyHornet") / "cli" / "pyhornet.exe"),
        ("LOCALAPPDATA", Path("Programs") / "PyHornet" / "cli" / "pyhornet.exe"),
        ("LOCALAPPDATA", Path("PyHornet") / "cli" / "pyhornet.exe"),
    ):
        root = os.environ.get(env_var)
        if root:
            candidates.append(Path(root) / rel)

    for candidate in candidates:
        if candidate.is_file():
            return candidate

    raise PyHornetNotFoundError(
        "Could not locate pyhornet.exe. Install PyHornet, add its cli directory to PATH, "
        "set PYHORNET_BIN, or pass binary=... to PyHornet()."
    )


def build_launch_args(
    script: StrPath,
    *,
    debug: bool = False,
    profile: bool = False,
    interpreter: Optional[StrPath] = None,
    level: str = "standard",
) -> list[str]:
    """Build CLI arguments for `pyhornet launch`."""
    cmd = ["launch", str(script)]
    if debug:
        cmd.append("--debug")
    if profile:
        cmd.append("--profile")
    if interpreter is not None:
        cmd.extend(["--interpreter", str(interpreter)])
    if level != "standard":
        cmd.extend(["--level", level])
    return cmd


class PyHornet:
    """High-level Python client around the `pyhornet.exe` CLI."""

    def __init__(
        self,
        binary: Optional[StrPath] = None,
        *,
        timeout: Optional[float] = None,
        quiet: bool = False,
        verbose: bool = False,
    ) -> None:
        self.binary = find_pyhornet_binary(binary)
        self.timeout = timeout
        self.quiet = quiet
        self.verbose = verbose

        self.debug = DebugClient(self)
        self.inject = InjectClient(self)
        self.inspector = InspectorClient(self)
        self.workflows = WorkflowClient(self)

    def raw(
        self,
        args: Sequence[str],
        *,
        as_json: bool = False,
        timeout: Optional[float] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run an arbitrary `pyhornet` CLI invocation and return the completed process."""
        cmd = [str(self.binary)]
        if as_json:
            cmd.append("--json")
        if self.quiet:
            cmd.append("--quiet")
        if self.verbose:
            cmd.append("--verbose")
        cmd.extend(args)

        kwargs: dict[str, Any] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": self.timeout if timeout is None else timeout,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = _CREATE_NO_WINDOW

        proc = subprocess.run(cmd, check=False, **kwargs)
        if proc.returncode != 0:
            raise PyHornetCommandError(cmd, proc.returncode, proc.stdout, proc.stderr)
        return proc

    def _run_json(self, args: Sequence[str], *, timeout: Optional[float] = None) -> Any:
        proc = self.raw(args, as_json=True, timeout=timeout)
        output = proc.stdout.strip()
        if not output:
            return None
        try:
            return json.loads(output)
        except json.JSONDecodeError as exc:
            raise PyHornetParseError([str(self.binary), "--json", *args], proc.stdout, exc) from exc

    def version(self) -> str:
        """Return the `pyhornet --version` string."""
        return self.raw(["--version"]).stdout.strip()

    def scan(self) -> list[dict[str, Any]]:
        """Discover accessible running Python processes."""
        return self._run_json(["scan"])

    def inspect(self, path: StrPath) -> dict[str, Any]:
        """Inspect a Python project directory, dependencies, and issues."""
        return self._run_json(["inspect", str(path)])

    def detect(self, file: StrPath) -> dict[str, Any]:
        """Statically detect whether a file or binary contains Python code or runtimes."""
        return self._run_json(["detect", str(file)])

    def runtimes(self) -> list[dict[str, Any]]:
        """Discover installed Python interpreters on this machine."""
        return self._run_json(["runtimes"])

    def runtime_info(self, pid: int) -> dict[str, Any]:
        """Return detailed modules, threads, and runtime metadata for a PID."""
        return self._run_json(["runtime", "info", str(pid)])

    def launch(
        self,
        script: StrPath,
        *,
        debug: bool = False,
        profile: bool = False,
        interpreter: Optional[StrPath] = None,
        level: str = "standard",
    ) -> dict[str, Any]:
        """Launch a Python script under PyHornet monitoring, profiling, or debugging."""
        return self._run_json(
            build_launch_args(script, debug=debug, profile=profile, interpreter=interpreter, level=level)
        )

    def logs(self, limit: int = 50) -> list[dict[str, Any]]:
        """View stored runtime event logs."""
        return self._run_json(["logs", "--limit", str(limit)])

    def doctor(self) -> dict[str, Any]:
        """Run PyHornet environment diagnostics."""
        return self._run_json(["doctor"])
