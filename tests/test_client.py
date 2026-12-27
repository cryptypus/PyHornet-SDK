"""Unit tests (and optional live CLI smoke test) for pythonhornet."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pythonhornet import (
    PyHornet,
    PyHornetCommandError,
    PyHornetNotFoundError,
    PyHornetParseError,
    find_pyhornet_binary,
)


def _fake_completed(stdout: str = "{}", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["pyhornet"], returncode=returncode, stdout=stdout, stderr=stderr)


class TestBinaryDiscovery(unittest.TestCase):
    def test_explicit_binary(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
            path = Path(fh.name)
        try:
            self.assertEqual(find_pyhornet_binary(path), path)
        finally:
            path.unlink()

    def test_explicit_binary_missing(self) -> None:
        with self.assertRaises(PyHornetNotFoundError):
            find_pyhornet_binary(r"C:\does\not\exist\pyhornet.exe")

    def test_env_var_fallback(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as fh:
            path = Path(fh.name)
        try:
            with (
                mock.patch.dict(os.environ, {"PYHORNET_BIN": str(path)}, clear=True),
                mock.patch("pythonhornet.client.shutil.which", return_value=None),
            ):
                self.assertEqual(find_pyhornet_binary(), path)
        finally:
            path.unlink()

    def test_not_found_raises(self) -> None:
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch("pythonhornet.client.shutil.which", return_value=None),
        ):
            with self.assertRaises(PyHornetNotFoundError):
                find_pyhornet_binary()


class TestPyHornetClient(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
        self._tmp.close()
        self.bin_path = Path(self._tmp.name)
        self.client = PyHornet(binary=self.bin_path)

    def tearDown(self) -> None:
        self.bin_path.unlink(missing_ok=True)

    @mock.patch("pythonhornet.client.subprocess.run")
    def test_top_level_commands(self, run_mock: mock.MagicMock) -> None:
        run_mock.return_value = _fake_completed(json.dumps([{"pid": 123}]))
        self.assertEqual(self.client.scan(), [{"pid": 123}])
        self.assertEqual(run_mock.call_args.args[0], [str(self.bin_path), "--json", "scan"])

        run_mock.return_value = _fake_completed(json.dumps({"python_detected": True}))
        self.client.detect("app.exe")
        self.assertEqual(run_mock.call_args.args[0], [str(self.bin_path), "--json", "detect", "app.exe"])

        run_mock.return_value = _fake_completed(json.dumps({"ok": True}))
        self.client.runtime_info(42)
        self.assertEqual(run_mock.call_args.args[0], [str(self.bin_path), "--json", "runtime", "info", "42"])

        run_mock.return_value = _fake_completed("pyhornet 0.1.0\n")
        self.assertEqual(self.client.version(), "pyhornet 0.1.0")
        self.assertEqual(run_mock.call_args.args[0], [str(self.bin_path), "--version"])

    @mock.patch("pythonhornet.client.subprocess.run")
    def test_inject_and_payloads(self, run_mock: mock.MagicMock) -> None:
        run_mock.return_value = _fake_completed(json.dumps({"ok": True}))
        self.client.inject.run(4820, code="1 + 1", timeout_ms=5000, yes=True)
        self.assertEqual(
            run_mock.call_args.args[0],
            [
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
            ],
        )

        self.client.inject.payloads.run("runtime-info", 4820)
        self.assertEqual(
            run_mock.call_args.args[0],
            [str(self.bin_path), "--json", "inject", "payloads", "run", "runtime-info", "--pid", "4820"],
        )

        with self.assertRaises(ValueError):
            self.client.inject.run(4820)
        with self.assertRaises(ValueError):
            self.client.inject.run(4820, code="x", file="a.py")

    @mock.patch("pythonhornet.client.subprocess.run")
    def test_debug_launch_and_inspect(self, run_mock: mock.MagicMock) -> None:
        run_mock.return_value = _fake_completed(json.dumps({"session_id": "s1"}))
        self.client.debug.launch(
            "app.py",
            args="--flag val",
            cwd="proj",
            env={"FOO": "bar"},
            mode="dap",
            level="detailed",
            stop_on_entry=True,
            breakpoints=[10, 22],
            trailing_args=["--raw"],
        )
        self.assertEqual(
            run_mock.call_args.args[0],
            [
                str(self.bin_path),
                "--json",
                "debug",
                "launch",
                "app.py",
                "--args",
                "--flag val",
                "--cwd",
                "proj",
                "--env",
                "FOO=bar",
                "--mode",
                "dap",
                "--level",
                "detailed",
                "--stop-on-entry",
                "--bp",
                "10",
                "--bp",
                "22",
                "--",
                "--raw",
            ],
        )

        with self.assertRaises(ValueError):
            self.client.debug.inspect()
        with self.assertRaises(ValueError):
            self.client.debug.inspect(pid=1, file="app.py")

    @mock.patch("pythonhornet.client.subprocess.run")
    def test_workflows(self, run_mock: mock.MagicMock) -> None:
        run_mock.return_value = _fake_completed(json.dumps([]))
        self.client.workflows.list()
        self.assertEqual(run_mock.call_args.args[0], [str(self.bin_path), "--json", "workflow", "list"])
        run_mock.return_value = _fake_completed(json.dumps({"ok": True}))
        self.client.workflows.run("health-check")
        self.assertEqual(
            run_mock.call_args.args[0],
            [str(self.bin_path), "--json", "workflow", "run", "health-check"],
        )

    @mock.patch("pythonhornet.client.subprocess.run")
    def test_error_handling(self, run_mock: mock.MagicMock) -> None:
        run_mock.return_value = _fake_completed(stdout="", stderr="boom", returncode=1)
        with self.assertRaises(PyHornetCommandError) as ctx:
            self.client.scan()
        self.assertEqual(ctx.exception.returncode, 1)
        self.assertIn("boom", str(ctx.exception))

        run_mock.return_value = _fake_completed(stdout="not-json", stderr="", returncode=0)
        with self.assertRaises(PyHornetParseError):
            self.client.scan()


class TestLiveCliSmoke(unittest.TestCase):
    def test_doctor_and_runtimes_live(self) -> None:
        env_bin = os.environ.get("PYHORNET_BIN")
        if not env_bin or not Path(env_bin).is_file():
            self.skipTest("PYHORNET_BIN not set")
        ph = PyHornet(binary=env_bin)
        doctor = ph.doctor()
        self.assertIn("architecture", doctor)
        runtimes = ph.runtimes()
        self.assertIsInstance(runtimes, list)
        payloads = ph.inject.payloads.list()
        self.assertIsInstance(payloads, list)
        self.assertGreater(len(payloads), 0)


if __name__ == "__main__":
    unittest.main()
