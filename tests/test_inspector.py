"""Unit and payload execution tests for InspectorClient and AsyncInspectorClient."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pythonhornet import AsyncPyHornet, PyHornet, PyHornetError, PyHornetParseError, __version__
from pythonhornet.inspector import (
    JSON_SENTINEL,
    build_memory_patch_payload,
    build_memory_scan_payload,
    build_set_value_payload,
    build_snapshot_payload,
    extract_json_line,
)


class TestInspectorHelpers(unittest.TestCase):
    def test_version_bumped(self) -> None:
        self.assertEqual(__version__, "0.2.0")

    def test_extract_json_line(self) -> None:
        noisy = f"1\napp log line\n{JSON_SENTINEL}{{\"ok\": true}}\n"
        self.assertEqual(extract_json_line(noisy), '{"ok": true}')
        self.assertEqual(extract_json_line('{"plain": 1}'), '{"plain": 1}')


class TestInspectorPayloadsRealPython(unittest.TestCase):
    def _run_in_subprocess(self, setup: str, payload: str, *, strip_stdlib: bool = False) -> dict:
        blocker = ""
        if strip_stdlib:
            blocker = (
                "import sys\n"
                "for _m in ('json', 'platform', 'inspect', 'os', 'threading', 'gc', 'ast'):\n"
                "    sys.modules[_m] = None\n"
            )
        script = f"{setup}\n{blocker}\n{payload}\n"
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=True,
        )
        return json.loads(extract_json_line(proc.stdout))

    def test_snapshot_payload_normal_and_stripped(self) -> None:
        setup = (
            "MY_GREETING = 'hello runtime'\n"
            "API_TOKEN = 'super-secret'\n"
            "class Sample:\n"
            "    LABEL = 'inside-class'\n"
            "    def __init__(self):\n"
            "        self.note = 'inside-instance'\n"
            "inst = Sample()\n"
            "def greet(name: str) -> str:\n"
            "    return name\n"
        )
        for strip in (False, True):
            with self.subTest(strip_stdlib=strip):
                snap = self._run_in_subprocess(setup, build_snapshot_payload(), strip_stdlib=strip)
                self.assertEqual(snap["modules"][0]["name"], "__main__")
                self.assertTrue(any(c["name"] == "Sample" for c in snap["classes"]))
                self.assertTrue(any(f["name"] == "greet" for f in snap["functions"]))
                by_name = {s["name"]: s for s in snap["strings"]}
                self.assertEqual(by_name["MY_GREETING"]["value"], "hello runtime")
                self.assertEqual(by_name["API_TOKEN"]["value"], "[REDACTED]")
                self.assertTrue(by_name["API_TOKEN"]["is_redacted"])
                self.assertEqual(by_name["LABEL"]["value"], "inside-class")
                self.assertEqual(by_name["note"]["value"], "inside-instance")

    def test_set_value_payload_normal_and_stripped(self) -> None:
        setup = "COUNT = 1\nTITLE = 'old'\nclass C:\n    X = 'a'\n"
        for strip in (False, True):
            with self.subTest(strip_stdlib=strip):
                res = self._run_in_subprocess(
                    setup,
                    build_set_value_payload("__main__", "COUNT", "42"),
                    strip_stdlib=strip,
                )
                self.assertEqual(res["type_name"], "int")
                self.assertEqual(res["value_preview"], "42")
                self.assertIsNone(res["string_value"])

                res_str = self._run_in_subprocess(
                    setup,
                    build_set_value_payload("class:__main__.C", "X", "'updated'"),
                    strip_stdlib=strip,
                )
                self.assertEqual(res_str["string_value"], "updated")

    def test_memory_scan_and_patch_payloads_normal_and_stripped(self) -> None:
        setup = (
            "MY_SCORE = 1337\n"
            "MY_SECRET = 'hidden'\n"
            "BAG = {'label': 'alpha', 'quote': 'say \"hi\"'}\n"
            "ITEMS = ['first', 'second']\n"
        )
        for strip in (False, True):
            with self.subTest(strip_stdlib=strip):
                # Run scan, narrow scan, and patch in the same process via a temp file so object ids stay valid.
                patch_part = (
                    "_oid = str(id(BAG))\n"
                    + build_memory_patch_payload("0", "dict", "label", "str", 'after "quoted"').replace(
                        "int('0')", "int(_oid)"
                    )
                )
                combined = (
                    f"{setup}\n"
                    + (
                        "import sys\n"
                        "for _m in ('json', 'platform', 'inspect', 'os', 'threading', 'gc', 'ast'):\n"
                        "    sys.modules[_m] = None\n"
                        if strip
                        else ""
                    )
                    + build_memory_scan_payload("1337", exact=True, value_type="int")
                    + "\n_first_matches = [{'owner_id': m['owner_id'], 'key': m['key']} for m in _matches_out]\n"
                    + "print('__FIRST__' + _jval(_matches_out))\n"
                    + build_memory_scan_payload("1337", exact=True, value_type="int").replace(
                        "_narrow = None",
                        "_narrow = _first_matches",
                    )
                    + "\nprint('__NARROW__' + _jval(_matches_out))\n"
                    + patch_part
                )
                with tempfile.NamedTemporaryFile(mode="w", suffix=".py", encoding="utf-8", delete=False) as fh:
                    fh.write(combined)
                    script_path = Path(fh.name)
                try:
                    proc = subprocess.run(
                        [sys.executable, str(script_path)],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                    )
                finally:
                    script_path.unlink(missing_ok=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                first_line = next(l for l in proc.stdout.splitlines() if l.startswith("__FIRST__"))
                narrow_line = next(l for l in proc.stdout.splitlines() if l.startswith("__NARROW__"))
                scan_matches = json.loads(first_line[len("__FIRST__") :])
                narrow_matches = json.loads(narrow_line[len("__NARROW__") :])
                patched = json.loads(extract_json_line(proc.stdout))

                self.assertTrue(any(m["key"] == "MY_SCORE" for m in scan_matches))
                self.assertFalse(any(m["key"] == "MY_SECRET" for m in scan_matches))
                self.assertEqual(len(narrow_matches), len(scan_matches))
                self.assertEqual(patched["new_value"], 'after "quoted"')
                self.assertEqual(patched["location"], "dict")


class TestInspectorClientSync(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
        self._tmp.close()
        self.bin_path = Path(self._tmp.name)
        self.client = PyHornet(binary=self.bin_path)

    def tearDown(self) -> None:
        self.bin_path.unlink(missing_ok=True)

    def test_snapshot_and_temp_cleanup(self) -> None:
        captured_paths: list[Path] = []
        payload_out = {
            "python_version": "3.11.9",
            "modules": [{"name": "__main__"}],
            "classes": [],
            "functions": [],
            "globals": [],
            "strings": [],
        }

        def fake_run(pid: int, *, file=None, code=None, timeout_ms: int = 15000, yes: bool = False):
            assert file is not None
            path = Path(file)
            self.assertTrue(path.is_file())
            captured_paths.append(path)
            return {
                "ok": True,
                "stdout": f"noise\n{JSON_SENTINEL}{json.dumps(payload_out)}\n",
                "duration_ms": 12.5,
                "timestamp": "2026-12-28T00:00:00Z",
            }

        with mock.patch.object(self.client.inject, "run", side_effect=fake_run):
            snap = self.client.inspector.snapshot(999)

        self.assertEqual(snap["pid"], 999)
        self.assertEqual(snap["duration_ms"], 12.5)
        self.assertEqual(snap["captured_at"], "2026-12-28T00:00:00Z")
        self.assertFalse(captured_paths[0].exists())

    def test_set_value_and_memory_patch_pass_yes(self) -> None:
        with mock.patch.object(
            self.client.inject,
            "run",
            return_value={
                "ok": True,
                "stdout": f"{JSON_SENTINEL}{json.dumps({'name': 'X', 'type_name': 'int'})}",
            },
        ) as run_mock:
            res = self.client.inspector.set_value(100, "__main__", "X", "7")
            self.assertEqual(res["name"], "X")
            self.assertTrue(run_mock.call_args.kwargs["yes"])

        with mock.patch.object(
            self.client.inject,
            "run",
            return_value={
                "ok": True,
                "stdout": f"{JSON_SENTINEL}{json.dumps({'new_value': 'ok'})}",
            },
        ) as run_mock:
            res = self.client.inspector.memory_patch(100, "123", "module", "NAME", "str", "ok")
            self.assertEqual(res["new_value"], "ok")
            self.assertTrue(run_mock.call_args.kwargs["yes"])

    def test_error_and_parse_failure(self) -> None:
        with mock.patch.object(
            self.client.inject,
            "run",
            return_value={"ok": False, "exception_message": "boom"},
        ):
            with self.assertRaises(PyHornetError):
                self.client.inspector.snapshot(100)

        with mock.patch.object(
            self.client.inject,
            "run",
            return_value={"ok": True, "stdout": f"{JSON_SENTINEL}not-json"},
        ):
            with self.assertRaises(PyHornetParseError):
                self.client.inspector.memory_scan(100, "abc")


class TestInspectorClientAsync(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.NamedTemporaryFile(suffix=".exe", delete=False)
        self._tmp.close()
        self.bin_path = Path(self._tmp.name)
        self.client = AsyncPyHornet(binary=self.bin_path)

    def tearDown(self) -> None:
        self.bin_path.unlink(missing_ok=True)

    async def test_async_methods(self) -> None:
        with mock.patch.object(
            self.client.inject,
            "run",
            new_callable=mock.AsyncMock,
            return_value={
                "ok": True,
                "stdout": f"{JSON_SENTINEL}{json.dumps({'matches': [], 'scanned_objects': 5, 'truncated': False})}",
                "duration_ms": 4.2,
            },
        ):
            scan = await self.client.inspector.memory_scan(50, "hi")
            self.assertEqual(scan["scanned_objects"], 5)
            self.assertEqual(scan["duration_ms"], 4.2)

        with mock.patch.object(
            self.client.inject,
            "run",
            new_callable=mock.AsyncMock,
            return_value={
                "ok": True,
                "stdout": f"{JSON_SENTINEL}{json.dumps({'python_version': '3.11', 'modules': []})}",
                "duration_ms": 9.0,
                "timestamp": "now",
            },
        ):
            snap = await self.client.inspector.snapshot(50)
            self.assertEqual(snap["pid"], 50)
            self.assertEqual(snap["duration_ms"], 9.0)


if __name__ == "__main__":
    unittest.main()
