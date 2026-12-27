"""Async unit tests (and optional live CLI smoke test) for AsyncPyHornet."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pythonhornet import AsyncPyHornet, PyHornetCommandError, PyHornetParseError


class _FakeProcess:
    def __init__(self, stdout: bytes = b"{}", stderr: bytes = b"", returncode: int = 0) -> None:
        self._stdout = stdout
        self._stderr = stderr
        self.returncode = returncode
        self.killed = False
        self.waited = False

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> int:
        self.waited = True
        return self.returncode


class TestAsyncPyHornetClient(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
        self._tmp.close()
        self.bin_path = Path(self._tmp.name)
        self.client = AsyncPyHornet(binary=self.bin_path)

    def tearDown(self) -> None:
        self.bin_path.unlink(missing_ok=True)

    @mock.patch("pythonhornet.async_client.asyncio.create_subprocess_exec", new_callable=mock.AsyncMock)
    async def test_top_level_commands(self, exec_mock: mock.AsyncMock) -> None:
        exec_mock.return_value = _FakeProcess(json.dumps([{"pid": 123}]).encode())
        self.assertEqual(await self.client.scan(), [{"pid": 123}])
        self.assertEqual(exec_mock.call_args.args, (str(self.bin_path), "--json", "scan"))

        exec_mock.return_value = _FakeProcess(b"pyhornet 0.1.0\n")
        self.assertEqual(await self.client.version(), "pyhornet 0.1.0")
        self.assertEqual(exec_mock.call_args.args, (str(self.bin_path), "--version"))

        exec_mock.return_value = _FakeProcess(json.dumps({"ok": True}).encode())
        await self.client.runtime_info(42)
        self.assertEqual(exec_mock.call_args.args, (str(self.bin_path), "--json", "runtime", "info", "42"))

    @mock.patch("pythonhornet.async_client.asyncio.create_subprocess_exec", new_callable=mock.AsyncMock)
    async def test_inject_debug_and_workflows(self, exec_mock: mock.AsyncMock) -> None:
        exec_mock.return_value = _FakeProcess(json.dumps({"ok": True}).encode())
        await self.client.inject.run(4820, code="1 + 1", timeout_ms=5000, yes=True)
        self.assertEqual(
            exec_mock.call_args.args,
            (
                str(self.bin_path),
                "--json",
                "inject",
                "run",
                "--pid",
                "4820",
                "--code",
                "1 + 1",
                "--timeout-ms",
                "5000",
                "--yes",
            ),
        )

        await self.client.inject.payloads.run("runtime-info", 4820)
        self.assertEqual(
            exec_mock.call_args.args,
            (str(self.bin_path), "--json", "inject", "payloads", "run", "runtime-info", "--pid", "4820"),
        )

        await self.client.debug.launch("app.py", stop_on_entry=True, breakpoints=[10])
        self.assertEqual(
            exec_mock.call_args.args,
            (
                str(self.bin_path),
                "--json",
                "debug",
                "launch",
                "app.py",
                "--stop-on-entry",
                "--bp",
                "10",
            ),
        )

        await self.client.workflows.run("health-check")
        self.assertEqual(
            exec_mock.call_args.args,
            (str(self.bin_path), "--json", "workflow", "run", "health-check"),
        )

        with self.assertRaises(ValueError):
            await self.client.inject.run(4820)
        with self.assertRaises(ValueError):
            await self.client.debug.inspect()

    @mock.patch("pythonhornet.async_client.asyncio.create_subprocess_exec", new_callable=mock.AsyncMock)
    async def test_errors_and_timeout_kill(self, exec_mock: mock.AsyncMock) -> None:
        exec_mock.return_value = _FakeProcess(b"", b"boom", returncode=1)
        with self.assertRaises(PyHornetCommandError) as ctx:
            await self.client.scan()
        self.assertEqual(ctx.exception.returncode, 1)
        self.assertIn("boom", str(ctx.exception))

        exec_mock.return_value = _FakeProcess(b"not-json", b"", returncode=0)
        with self.assertRaises(PyHornetParseError):
            await self.client.scan()

        hanging = _FakeProcess()

        async def _hang() -> tuple[bytes, bytes]:
            await asyncio.sleep(5)
            return b"", b""

        hanging.communicate = _hang  # type: ignore[method-assign]
        exec_mock.return_value = hanging
        with self.assertRaises(asyncio.TimeoutError):
            await self.client.raw(["scan"], timeout=0.05)
        self.assertTrue(hanging.killed)
        self.assertTrue(hanging.waited)


class TestAsyncLiveCliSmoke(unittest.IsolatedAsyncioTestCase):
    async def test_gather_live(self) -> None:
        env_bin = os.environ.get("PYHORNET_BIN")
        if not env_bin or not Path(env_bin).is_file():
            self.skipTest("PYHORNET_BIN not set")
        ph = AsyncPyHornet(binary=env_bin)
        doctor, runtimes, payloads = await asyncio.gather(
            ph.doctor(),
            ph.runtimes(),
            ph.inject.payloads.list(),
        )
        self.assertIn("architecture", doctor)
        self.assertIsInstance(runtimes, list)
        self.assertIsInstance(payloads, list)
        self.assertGreater(len(payloads), 0)


if __name__ == "__main__":
    unittest.main()
