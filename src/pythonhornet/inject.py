"""Wrapper for `pyhornet inject` subcommands."""

from __future__ import annotations

from os import PathLike
from typing import TYPE_CHECKING, Any, Optional, Union

if TYPE_CHECKING:
    from .client import PyHornet

StrPath = Union[str, PathLike[str]]


def build_inject_run_args(
    pid: int,
    *,
    code: Optional[str] = None,
    file: Optional[StrPath] = None,
    timeout_ms: int = 15000,
    yes: bool = False,
) -> list[str]:
    """Build CLI arguments for `pyhornet inject run`."""
    if (code is None) == (file is None):
        raise ValueError("Provide exactly one of 'code' or 'file'.")
    cmd = ["inject", "run", "--pid", str(pid)]
    if code is not None:
        cmd.extend(["--code", code])
    else:
        cmd.extend(["--file", str(file)])
    if timeout_ms != 15000:
        cmd.extend(["--timeout-ms", str(timeout_ms)])
    if yes:
        cmd.append("--yes")
    return cmd


def build_payload_run_args(payload_id: str, pid: int, *, yes: bool = False) -> list[str]:
    """Build CLI arguments for `pyhornet inject payloads run`."""
    cmd = ["inject", "payloads", "run", payload_id, "--pid", str(pid)]
    if yes:
        cmd.append("--yes")
    return cmd


class PayloadsClient:
    """List, inspect, and run built-in or custom payloads via `pyhornet inject payloads`."""

    def __init__(self, client: PyHornet) -> None:
        self._client = client

    def list(self) -> list[dict[str, Any]]:
        """List all premade and custom payloads."""
        return self._client._run_json(["inject", "payloads", "list"])

    def show(self, payload_id: str) -> dict[str, Any]:
        """Return metadata and Python source for a payload ID."""
        return self._client._run_json(["inject", "payloads", "show", payload_id])

    def run(self, payload_id: str, pid: int, *, yes: bool = False) -> dict[str, Any]:
        """Execute a payload inside a target PID."""
        return self._client._run_json(build_payload_run_args(payload_id, pid, yes=yes))


class InjectClient:
    """Discover, attach to, and execute Python code inside live processes via `pyhornet inject`."""

    def __init__(self, client: PyHornet) -> None:
        self._client = client
        self.payloads = PayloadsClient(client)

    def list(self) -> list[dict[str, Any]]:
        """List running Python processes and attachment availability."""
        return self._client._run_json(["inject", "list"])

    def inspect(self, pid: int) -> dict[str, Any]:
        """Inspect detailed process info and attachment status for a PID."""
        return self._client._run_json(["inject", "inspect", "--pid", str(pid)])

    def attach(self, pid: int) -> dict[str, Any]:
        """Attach to a running Python process."""
        return self._client._run_json(["inject", "attach", "--pid", str(pid)])

    def status(self, pid: Optional[int] = None) -> list[dict[str, Any]]:
        """Show active attachment session status (for one PID or all tracked PIDs)."""
        cmd = ["inject", "status"]
        if pid is not None:
            cmd.extend(["--pid", str(pid)])
        return self._client._run_json(cmd)

    def run(
        self,
        pid: int,
        *,
        code: Optional[str] = None,
        file: Optional[StrPath] = None,
        timeout_ms: int = 15000,
        yes: bool = False,
    ) -> dict[str, Any]:
        """Execute inline Python code or a script file inside a target PID."""
        return self._client._run_json(
            build_inject_run_args(pid, code=code, file=file, timeout_ms=timeout_ms, yes=yes)
        )

    def history(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return persisted runtime execution history."""
        return self._client._run_json(["inject", "history", "--limit", str(limit)])

    def detach(self, pid: int) -> dict[str, Any]:
        """Detach cleanly from a process without terminating it."""
        return self._client._run_json(["inject", "detach", "--pid", str(pid)])
