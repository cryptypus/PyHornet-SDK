"""pythonhornet — zero-dependency sync and async Python wrapper for the PyHornet CLI."""

from .async_client import (
    AsyncDebugClient,
    AsyncInjectClient,
    AsyncInspectorClient,
    AsyncPayloadsClient,
    AsyncPyHornet,
    AsyncWorkflowClient,
)
from .client import PyHornet, find_pyhornet_binary
from .debug import DebugClient
from .exceptions import (
    PyHornetCommandError,
    PyHornetError,
    PyHornetNotFoundError,
    PyHornetParseError,
)
from .inject import InjectClient, PayloadsClient
from .inspector import InspectorClient
from .workflows import WorkflowClient

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "PyHornet",
    "AsyncPyHornet",
    "DebugClient",
    "AsyncDebugClient",
    "InjectClient",
    "AsyncInjectClient",
    "InspectorClient",
    "AsyncInspectorClient",
    "PayloadsClient",
    "AsyncPayloadsClient",
    "WorkflowClient",
    "AsyncWorkflowClient",
    "find_pyhornet_binary",
    "PyHornetError",
    "PyHornetNotFoundError",
    "PyHornetCommandError",
    "PyHornetParseError",
]
