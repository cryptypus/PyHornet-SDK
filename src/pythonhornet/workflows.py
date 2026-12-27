"""Wrapper for `pyhornet workflow` subcommands."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .client import PyHornet


class WorkflowClient:
    """List and run saved workflows or built-in templates via `pyhornet workflow`."""

    def __init__(self, client: PyHornet) -> None:
        self._client = client

    def list(self) -> list[dict[str, Any]]:
        """List saved workflows and built-in templates."""
        return self._client._run_json(["workflow", "list"])

    def run(self, target: str) -> dict[str, Any]:
        """Execute a workflow or template by ID or name."""
        return self._client._run_json(["workflow", "run", target])
