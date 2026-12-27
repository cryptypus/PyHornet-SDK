"""Exceptions raised by the pythonhornet CLI wrapper."""

from __future__ import annotations


class PyHornetError(Exception):
    """Base exception for all pythonhornet errors."""


class PyHornetNotFoundError(PyHornetError):
    """Raised when the `pyhornet.exe` CLI binary cannot be located."""


class PyHornetCommandError(PyHornetError):
    """Raised when a `pyhornet` CLI invocation exits with a non-zero status."""

    def __init__(
        self,
        command: list[str],
        returncode: int,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        self.command = command
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        detail = stderr.strip() or stdout.strip() or f"exit code {returncode}"
        super().__init__(f"pyhornet failed ({returncode}): {detail}")


class PyHornetParseError(PyHornetError):
    """Raised when `pyhornet --json` returns invalid JSON output."""

    def __init__(self, command: list[str], stdout: str, cause: Exception) -> None:
        self.command = command
        self.stdout = stdout
        self.cause = cause
        super().__init__(f"invalid JSON from {' '.join(command)}: {cause}")
