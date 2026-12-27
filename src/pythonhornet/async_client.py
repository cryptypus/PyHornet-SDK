"""Asyncio client and sub-clients wrapping the PyHornet CLI."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from typing import Any, Mapping, Optional, Sequence

from .client import _CREATE_NO_WINDOW, StrPath, build_launch_args, find_pyhornet_binary
from .debug import build_debug_inspect_args, build_debug_launch_args
from .exceptions import PyHornetCommandError, PyHornetParseError
from .inject import build_inject_run_args, build_payload_run_args
from .inspector import (
    _check_exec_result,
    build_memory_patch_payload,
    build_memory_scan_payload,
    build_set_value_payload,
    build_snapshot_payload,
    parse_inspector_payload,
    temp_payload_file,
)


class AsyncDebugClient:
    """Async wrapper for `pyhornet debug` subcommands."""

    def __init__(self, client: AsyncPyHornet) -> None:
        self._client = client

    async def launch(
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
        return await self._client._run_json(cmd)

    async def processes(self) -> list[dict[str, Any]]:
        """List running Python processes and their debug compatibility status."""
        return await self._client._run_json(["debug", "processes"])

    async def inspect(
        self,
        *,
        pid: Optional[int] = None,
        file: Optional[StrPath] = None,
    ) -> dict[str, Any]:
        """Inspect a running process (`pid`) or a file/executable (`file`)."""
        return await self._client._run_json(build_debug_inspect_args(pid=pid, file=file))

    async def status(self, pid: int) -> dict[str, Any]:
        """Show debug status for a running PID."""
        return await self._client._run_json(["debug", "status", "--pid", str(pid)])

    async def attach(self, pid: int) -> dict[str, Any]:
        """Attach to an already-running Python process."""
        return await self._client._run_json(["debug", "attach", "--pid", str(pid)])

    async def sessions(self) -> list[dict[str, Any]]:
        """List tracked PyHornet debug sessions."""
        return await self._client._run_json(["debug", "sessions"])

    async def detach(self, pid: int) -> dict[str, Any]:
        """Detach from an attached debug session without terminating the target process."""
        return await self._client._run_json(["debug", "detach", "--pid", str(pid)])


class AsyncPayloadsClient:
    """Async wrapper for `pyhornet inject payloads` subcommands."""

    def __init__(self, client: AsyncPyHornet) -> None:
        self._client = client

    async def list(self) -> list[dict[str, Any]]:
        """List all premade and custom payloads."""
        return await self._client._run_json(["inject", "payloads", "list"])

    async def show(self, payload_id: str) -> dict[str, Any]:
        """Return metadata and Python source for a payload ID."""
        return await self._client._run_json(["inject", "payloads", "show", payload_id])

    async def run(self, payload_id: str, pid: int, *, yes: bool = False) -> dict[str, Any]:
        """Execute a payload inside a target PID."""
        return await self._client._run_json(build_payload_run_args(payload_id, pid, yes=yes))


class AsyncInjectClient:
    """Async wrapper for `pyhornet inject` subcommands."""

    def __init__(self, client: AsyncPyHornet) -> None:
        self._client = client
        self.payloads = AsyncPayloadsClient(client)

    async def list(self) -> list[dict[str, Any]]:
        """List running Python processes and attachment availability."""
        return await self._client._run_json(["inject", "list"])

    async def inspect(self, pid: int) -> dict[str, Any]:
        """Inspect detailed process info and attachment status for a PID."""
        return await self._client._run_json(["inject", "inspect", "--pid", str(pid)])

    async def attach(self, pid: int) -> dict[str, Any]:
        """Attach to a running Python process."""
        return await self._client._run_json(["inject", "attach", "--pid", str(pid)])

    async def status(self, pid: Optional[int] = None) -> list[dict[str, Any]]:
        """Show active attachment session status (for one PID or all tracked PIDs)."""
        cmd = ["inject", "status"]
        if pid is not None:
            cmd.extend(["--pid", str(pid)])
        return await self._client._run_json(cmd)

    async def run(
        self,
        pid: int,
        *,
        code: Optional[str] = None,
        file: Optional[StrPath] = None,
        timeout_ms: int = 15000,
        yes: bool = False,
    ) -> dict[str, Any]:
        """Execute inline Python code or a script file inside a target PID."""
        return await self._client._run_json(
            build_inject_run_args(pid, code=code, file=file, timeout_ms=timeout_ms, yes=yes)
        )

    async def history(self, limit: int = 30) -> list[dict[str, Any]]:
        """Return persisted runtime execution history."""
        return await self._client._run_json(["inject", "history", "--limit", str(limit)])

    async def detach(self, pid: int) -> dict[str, Any]:
        """Detach cleanly from a process without terminating it."""
        return await self._client._run_json(["inject", "detach", "--pid", str(pid)])


class AsyncInspectorClient:
    """Async Runtime Inspector and Memory Scan/Patch client."""

    def __init__(self, client: AsyncPyHornet) -> None:
        self._client = client

    async def snapshot(self, pid: int, *, timeout_ms: int = 15000) -> dict[str, Any]:
        """Capture modules (`__main__` pinned), classes, functions, globals, and strings from `pid`."""
        with temp_payload_file(build_snapshot_payload()) as path:
            exec_res = await self._client.inject.run(pid, file=path, timeout_ms=timeout_ms)
        _check_exec_result(exec_res, "runtime introspection failed")
        parsed = parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "runtime inspector",
        )
        parsed["pid"] = pid
        parsed["duration_ms"] = exec_res.get("duration_ms", 0.0)
        parsed["captured_at"] = exec_res.get("timestamp", "")
        return parsed

    async def set_value(
        self,
        pid: int,
        source: str,
        name: str,
        value_literal: str,
        *,
        timeout_ms: int = 10000,
        yes: bool = True,
    ) -> dict[str, Any]:
        """Safely update a literal value (`source` is `'__main__'`, `'module:...'`, or `'class:...'`)."""
        code = build_set_value_payload(source, name, value_literal)
        with temp_payload_file(code) as path:
            exec_res = await self._client.inject.run(pid, file=path, timeout_ms=timeout_ms, yes=yes)
        _check_exec_result(exec_res, "failed to update runtime value")
        return parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "set-value",
        )

    async def memory_scan(
        self,
        pid: int,
        query: str = "",
        *,
        exact: bool = False,
        case_sensitive: bool = False,
        value_type: str = "any",
        narrow_to: Optional[Sequence[Mapping[str, Any]]] = None,
        timeout_ms: int = 20000,
    ) -> dict[str, Any]:
        """Scan live Python objects for strings, ints, floats, or bools (supports narrowing via `narrow_to`)."""
        code = build_memory_scan_payload(
            query,
            exact=exact,
            case_sensitive=case_sensitive,
            value_type=value_type,
            narrow_to=narrow_to,
        )
        with temp_payload_file(code) as path:
            exec_res = await self._client.inject.run(pid, file=path, timeout_ms=timeout_ms)
        _check_exec_result(exec_res, "memory scan failed")
        parsed = parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "memory scan",
        )
        parsed["duration_ms"] = exec_res.get("duration_ms", 0.0)
        return parsed

    async def memory_patch(
        self,
        pid: int,
        owner_id: str,
        location: str,
        key: str,
        value_type: str,
        new_value: str,
        *,
        timeout_ms: int = 10000,
        yes: bool = True,
    ) -> dict[str, Any]:
        """Patch a live Python object reference returned by `memory_scan` or `snapshot`."""
        code = build_memory_patch_payload(owner_id, location, key, value_type, new_value)
        with temp_payload_file(code) as path:
            exec_res = await self._client.inject.run(pid, file=path, timeout_ms=timeout_ms, yes=yes)
        _check_exec_result(exec_res, "memory patch failed")
        return parse_inspector_payload(
            [str(self._client.binary), "inject", "run", "--pid", str(pid)],
            exec_res.get("stdout", ""),
            "memory patch",
        )


class AsyncWorkflowClient:
    """Async wrapper for `pyhornet workflow` subcommands."""

    def __init__(self, client: AsyncPyHornet) -> None:
        self._client = client

    async def list(self) -> list[dict[str, Any]]:
        """List saved workflows and built-in templates."""
        return await self._client._run_json(["workflow", "list"])

    async def run(self, target: str) -> dict[str, Any]:
        """Execute a workflow or template by ID or name."""
        return await self._client._run_json(["workflow", "run", target])


class AsyncPyHornet:
    """Asyncio client around the `pyhornet.exe` CLI."""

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

        self.debug = AsyncDebugClient(self)
        self.inject = AsyncInjectClient(self)
        self.inspector = AsyncInspectorClient(self)
        self.workflows = AsyncWorkflowClient(self)

    async def raw(
        self,
        args: Sequence[str],
        *,
        as_json: bool = False,
        timeout: Optional[float] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run an arbitrary `pyhornet` CLI invocation asynchronously."""
        cmd = [str(self.binary)]
        if as_json:
            cmd.append("--json")
        if self.quiet:
            cmd.append("--quiet")
        if self.verbose:
            cmd.append("--verbose")
        cmd.extend(args)

        kwargs: dict[str, Any] = {
            "stdout": asyncio.subprocess.PIPE,
            "stderr": asyncio.subprocess.PIPE,
        }
        if sys.platform == "win32":
            kwargs["creationflags"] = _CREATE_NO_WINDOW

        proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=effective_timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            raise

        stdout = stdout_b.decode("utf-8", errors="replace")
        stderr = stderr_b.decode("utf-8", errors="replace")
        returncode = proc.returncode if proc.returncode is not None else -1
        if returncode != 0:
            raise PyHornetCommandError(cmd, returncode, stdout, stderr)
        return subprocess.CompletedProcess(args=cmd, returncode=returncode, stdout=stdout, stderr=stderr)

    async def _run_json(self, args: Sequence[str], *, timeout: Optional[float] = None) -> Any:
        proc = await self.raw(args, as_json=True, timeout=timeout)
        output = proc.stdout.strip()
        if not output:
            return None
        try:
            return json.loads(output)
        except json.JSONDecodeError as exc:
            raise PyHornetParseError([str(self.binary), "--json", *args], proc.stdout, exc) from exc

    async def version(self) -> str:
        """Return the `pyhornet --version` string."""
        return (await self.raw(["--version"])).stdout.strip()

    async def scan(self) -> list[dict[str, Any]]:
        """Discover accessible running Python processes."""
        return await self._run_json(["scan"])

    async def inspect(self, path: StrPath) -> dict[str, Any]:
        """Inspect a Python project directory, dependencies, and issues."""
        return await self._run_json(["inspect", str(path)])

    async def detect(self, file: StrPath) -> dict[str, Any]:
        """Statically detect whether a file or binary contains Python code or runtimes."""
        return await self._run_json(["detect", str(file)])

    async def runtimes(self) -> list[dict[str, Any]]:
        """Discover installed Python interpreters on this machine."""
        return await self._run_json(["runtimes"])

    async def runtime_info(self, pid: int) -> dict[str, Any]:
        """Return detailed modules, threads, and runtime metadata for a PID."""
        return await self._run_json(["runtime", "info", str(pid)])

    async def launch(
        self,
        script: StrPath,
        *,
        debug: bool = False,
        profile: bool = False,
        interpreter: Optional[StrPath] = None,
        level: str = "standard",
    ) -> dict[str, Any]:
        """Launch a Python script under PyHornet monitoring, profiling, or debugging."""
        return await self._run_json(
            build_launch_args(script, debug=debug, profile=profile, interpreter=interpreter, level=level)
        )

    async def logs(self, limit: int = 50) -> list[dict[str, Any]]:
        """View stored runtime event logs."""
        return await self._run_json(["logs", "--limit", str(limit)])

    async def doctor(self) -> dict[str, Any]:
        """Run PyHornet environment diagnostics."""
        return await self._run_json(["doctor"])
