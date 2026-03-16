import contextlib
import subprocess
import shutil
import sys
import unittest
import uuid
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]

sys.path.insert(0, str(REPO_ROOT))

import vdbg


class FakeSegment:
    def __init__(self, start_virtual_address, data):
        self.start_virtual_address = start_virtual_address
        self.size = len(data)
        self._data = data

    def read(self, address, size, _handle):
        offset = address - self.start_virtual_address
        return self._data[offset : offset + size]


class FakeSegments:
    def __init__(self, segments):
        self.memory_segments = segments


class FakeMinidump:
    def __init__(self, segments):
        self.memory_segments_64 = FakeSegments(segments)


class VdbgUnitTests(unittest.TestCase):
    @contextlib.contextmanager
    def temp_dir(self):
        root = REPO_ROOT / "vdbg_temp" / f"unit_{uuid.uuid4().hex}"
        root.mkdir(parents=True, exist_ok=False)
        try:
            yield str(root)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def test_workspace_creation_builds_expected_directories(self):
        with self.temp_dir() as temp_dir:
            workspace = vdbg.ensure_workspace(temp_dir)
            self.assertTrue(workspace.root.exists())
            self.assertTrue(workspace.tools.exists())
            self.assertTrue(workspace.dumps.exists())
            self.assertTrue(workspace.symbols.exists())
            self.assertTrue(workspace.logs.exists())

    def test_build_symbol_path_includes_server_cache_and_unique_local_dirs(self):
        with self.temp_dir() as temp_dir:
            cache_dir = Path(temp_dir) / "symbols"
            local_dir = Path(temp_dir) / "build" / "Debug"
            local_dir.mkdir(parents=True)
            symbol_path = vdbg.build_symbol_path(
                cache_dir,
                [local_dir, local_dir, Path(temp_dir)],
                use_symbol_server=True,
                extra_symbol_path="C:\\extra_symbols",
            )
            self.assertIn(vdbg.DEFAULT_SYMBOL_SERVER, symbol_path)
            self.assertIn(str(cache_dir.resolve()), symbol_path)
            self.assertEqual(symbol_path.count(str(local_dir.resolve())), 1)
            self.assertIn("C:\\extra_symbols", symbol_path)

    def test_build_symbol_path_can_disable_server(self):
        with self.temp_dir() as temp_dir:
            symbol_path = vdbg.build_symbol_path(Path(temp_dir), [], use_symbol_server=False)
            self.assertNotIn(vdbg.DEFAULT_SYMBOL_SERVER, symbol_path)

    def test_parse_context_bytes_extracts_expected_registers(self):
        raw = bytearray(0x200)
        values = {
            "rsp": 0x1000,
            "rbp": 0x2000,
            "rip": 0x3000,
            "rcx": 0x4000,
            "r9": 0x5000,
        }
        offsets = {"rcx": 0x80, "rsp": 0x98, "rbp": 0xA0, "r9": 0xC0, "rip": 0xF8}
        for register, offset in offsets.items():
            raw[offset : offset + 8] = int(values[register]).to_bytes(8, byteorder="little")
        parsed = vdbg.parse_context_bytes(bytes(raw))
        for register, value in values.items():
            self.assertEqual(parsed[register], value)

    def test_reconstruct_stack_deduplicates_symbols(self):
        rsp = 0x1000
        pointers = (
            (0xAA00).to_bytes(8, byteorder="little")
            + (0xBB00).to_bytes(8, byteorder="little")
            + (0xAA00).to_bytes(8, byteorder="little")
        )
        minidump = FakeMinidump([FakeSegment(rsp, pointers)])

        def resolver(address):
            mapping = {
                0xAA00: {"name": "frame_a", "file": "crash.cpp", "line": 14},
                0xBB00: {"name": "frame_b", "file": "crash.cpp", "line": 30},
            }
            return mapping.get(address)

        frames = vdbg.reconstruct_stack(minidump, None, rsp, resolver)
        self.assertEqual([frame.display for frame in frames], ["frame_a [crash.cpp:14]", "frame_b [crash.cpp:30]"])

    def test_format_analysis_result_includes_locals(self):
        result = vdbg.AnalysisResult(
            dump_path=Path("sample.dmp"),
            crash="deep_crash [crash.cpp:14]",
            rip=0x1234,
            rsp=0x5678,
            frames=[vdbg.FrameInfo(address=0x1234, display="deep_crash [crash.cpp:14]")],
            locals=[vdbg.LocalVariable(name="mirrored_id", value="14 (0xe)", location="0x1000")],
            warnings=["example warning"],
        )
        formatted = vdbg.format_analysis_result(result, show_locals=True, verbose=True)
        self.assertIn("--- LOCALS ---", formatted)
        self.assertIn("mirrored_id = 14 (0xe) @ 0x1000", formatted)
        self.assertIn("--- WARNINGS ---", formatted)

    def test_format_typed_value_decodes_booleans_floats_and_pointers(self):
        self.assertEqual(vdbg.format_typed_value(b"\x01", "bool"), "true")
        self.assertEqual(vdbg.format_typed_value(b"\x00", "bool"), "false")
        self.assertEqual(vdbg.format_typed_value((0x1234).to_bytes(8, "little"), "int *"), "0x1234")

        float_value = vdbg.format_typed_value(b"\x00\x00\x20\x40", "float")
        double_value = vdbg.format_typed_value(b"\x00\x00\x00\x00\x00\x00\x08\x40", "double")
        self.assertEqual(float_value, "2.5")
        self.assertEqual(double_value, "3")

    def test_format_typed_value_decodes_signed_and_string_data(self):
        self.assertEqual(vdbg.format_typed_value(((-2) & 0xFFFFFFFF).to_bytes(4, "little"), "int"), "-2 (0xfffffffe)")
        self.assertEqual(vdbg.format_typed_value(b"hello\x00", "char[6]"), '"hello"')
        self.assertEqual(vdbg.format_typed_value("ok\x00".encode("utf-16-le"), "wchar_t[3]"), '"ok"')

    def test_resolve_procdump_prefers_cached_copy(self):
        with self.temp_dir() as temp_dir:
            workspace = vdbg.ensure_workspace(temp_dir)
            cached = workspace.tools / "procdump64.exe"
            cached.write_bytes(b"binary")
            resolved = vdbg.resolve_procdump_path(None, workspace, allow_download=False)
            self.assertEqual(resolved, cached)

    def test_resolve_procdump_uses_path_when_cache_missing(self):
        with self.temp_dir() as temp_dir:
            workspace = vdbg.ensure_workspace(temp_dir)
            with self.temp_dir() as path_dir:
                system_copy = Path(path_dir) / "procdump64.exe"
                system_copy.write_bytes(b"binary")
                with mock.patch("shutil.which", return_value=str(system_copy)):
                    resolved = vdbg.resolve_procdump_path(None, workspace, allow_download=False)
            self.assertEqual(resolved.name, "procdump64.exe")
            self.assertTrue((workspace.tools / "procdump64.exe").exists())

    def test_capture_dump_writes_logs_and_returns_new_dump(self):
        with self.temp_dir() as temp_dir:
            workspace = vdbg.ensure_workspace(temp_dir)
            procdump = workspace.tools / "procdump64.exe"
            procdump.write_bytes(b"binary")
            target = workspace.root / "fixture.exe"
            target.write_bytes(b"binary")

            def fake_run(command, **kwargs):
                dump_path = workspace.dumps / "fixture_001.dmp"
                dump_path.write_bytes(b"dump")
                return subprocess.CompletedProcess(command, 1, stdout="stdout text", stderr="stderr text")

            with mock.patch("subprocess.run", side_effect=fake_run):
                dump_path, result = vdbg.capture_dump(procdump, target, ["--flag"], workspace)

            self.assertEqual(result.returncode, 1)
            self.assertEqual(dump_path, workspace.dumps / "fixture_001.dmp")
            self.assertTrue(any(workspace.logs.glob("*_stdout.log")))
            self.assertTrue(any(workspace.logs.glob("*_stderr.log")))

    def test_argument_parser_supports_new_flags(self):
        parser = vdbg.build_argument_parser()
        parsed = parser.parse_args(
            [
                "--work-dir",
                "temp_root",
                "--no-symbol-server",
                "--locals",
                "--dump-only",
                "crash_test.exe",
                "--extra-spicey",
            ]
        )
        self.assertEqual(parsed.work_dir, "temp_root")
        self.assertTrue(parsed.no_symbol_server)
        self.assertTrue(parsed.locals)
        self.assertTrue(parsed.dump_only)
        self.assertEqual(parsed.exe, "crash_test.exe")
        self.assertIn("--extra-spicey", parsed.args)


if __name__ == "__main__":
    unittest.main()
