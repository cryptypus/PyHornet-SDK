"""Wrapper for `pyhornet debug` subcommands."""

from __future__ import annotations

from os import PathLike
from typing import TYPE_CHECKING, Any, Mapping, Optional, Sequence, Union

if TYPE_CHECKING:
    from .client import PyHornet

StrPath = Union[str, PathLike[str]]


def build_debug_launch_args(
    target: StrPath,
    *,
    args: Optional[str] = None,
    cwd: Optional[StrPath] = None,
    env: Optional[Mapping[str, str]] = None,
    interpreter: Optional[StrPath] = None,
    mode: str = "auto",
    level: str = "standard",
    stop_on_entry: bool = False,
    break_on_exceptions: bool = False,
    external_console: bool = False,
    breakpoints: Optional[Sequence[int]] = None,
    trailing_args: Optional[Sequence[str]] = None,
    debuggable: bool = False,
) -> list[str]:
    """Build CLI arguments for `pyhornet debug launch`."""
    cmd = ["debug", "launch", str(target)]
    if debuggable:
        cmd.append("--debuggable")
    if args is not None:
        cmd.extend(["--args", args])
    if cwd is not None:
        cmd.extend(["--cwd", str(cwd)])
    if env:
        for key, value in env.items():
            cmd.extend(["--env", f"{key}={value}"])
    if interpreter is not None:
        cmd.extend(["--interpreter", str(interpreter)])
    if mode != "auto":
        cmd.extend(["--mode", mode])
    if level != "standard":
        cmd.extend(["--level", level])
    if stop_on_entry:
        cmd.append("--stop-on-entry")
    if break_on_exceptions:
        cmd.append("--break-on-exceptions")
    if external_console:
        cmd.append("--external-console")
    if breakpoints:
        for line in breakpoints:
            cmd.extend(["--bp", str(line)])
    if trailing_args:
        cmd.append("--")
        cmd.extend(trailing_args)
    return cmd


def build_debug_inspect_args(*, pid: Optional[int] = None, file: Optional[StrPath] = None) -> list[str]:
    """Build CLI arguments for `pyhornet debug inspect`."""
    if (pid is None) == (file is None):
        raise ValueError("Provide exactly one of 'pid' or 'file'.")
    cmd = ["debug", "inspect"]
    if pid is not None:
        cmd.extend(["--pid", str(pid)])
    else:
        cmd.extend(["--file", str(file)])
    return cmd


class DebugClient:
    """Manage debug launches, runtime inspection, and attachments via `pyhornet debug`."""

    def __init__(self, client: PyHornet) -> None:
        self._client = client

    def launch(
        self,
        target: StrPath,
        *,
        args: Optional[str] = None,
        cwd: Optional[StrPath] = None,
        env: Optional[Mapping[str, str]] = None,
        interpreter: Optional[StrPath] = None,
        mode: str = "auto",
        level: str = "standard",
        stop_on_entry: bool = False,
        break_on_exceptions: bool = False,
        external_console: bool = False,
        breakpoints: Optional[Sequence[int]] = None,
        trailing_args: Optional[Sequence[str]] = None,
        debuggable: bool = False,
    ) -> Any:
        """Launch a `.py`/`.pyw` script or supported Python `.exe` under PyHornet debugging."""
        cmd = build_debug_launch_args(
            target,
            args=args,
            cwd=cwd,
            env=env,
            interpreter=interpreter,
            mode=mode,
            level=level,
            stop_on_entry=stop_on_entry,
            break_on_exceptions=break_on_exceptions,
            external_console=external_console,
            breakpoints=breakpoints,
            trailing_args=trailing_args,
            debuggable=debuggable,
        )
        return self._client._run_json(cmd)

    def processes(self) -> list[dict[str, Any]]:
        """List running Python processes and their debug compatibility status."""
        return self._client._run_json(["debug", "processes"])

    def inspect(
        self,
        *,
        pid: Optional[int] = None,
        file: Optional[StrPath] = None,
    ) -> dict[str, Any]:
        """Inspect a running process (`pid`) or a file/executable (`file`)."""
        return self._client._run_json(build_debug_inspect_args(pid=pid, file=file))

    def status(self, pid: int) -> dict[str, Any]:
        """Show debug status for a running PID."""
        return self._client._run_json(["debug", "status", "--pid", str(pid)])

    def attach(self, pid: int) -> dict[str, Any]:
        """Attach to an already-running Python process."""
        return self._client._run_json(["debug", "attach", "--pid", str(pid)])

    def sessions(self) -> list[dict[str, Any]]:
        """List tracked PyHornet debug sessions."""
        return self._client._run_json(["debug", "sessions"])

    def detach(self, pid: int) -> dict[str, Any]:
        """Detach from an attached debug session without terminating the target process."""
        return self._client._run_json(["debug", "detach", "--pid", str(pid)])
