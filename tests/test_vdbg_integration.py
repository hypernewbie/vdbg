import contextlib
import io
import os
import shutil
import sys
import types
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


class FakeThreadContext:
    def __init__(self, rva, size):
        self.Rva = rva
        self.DataSize = size


class FakeExceptionRecord:
    def __init__(self, thread_context):
        self.ThreadContext = thread_context


class FakeModules:
    def __init__(self):
        self.modules = [types.SimpleNamespace(name="fixture.exe", baseaddress=0x10000000, size=0x4000)]


class FakeMinidump:
    def __init__(self, context_bytes, stack_bytes, rsp):
        self.exception = types.SimpleNamespace(exception_records=[FakeExceptionRecord(FakeThreadContext(0, len(context_bytes)))])
        self.modules = FakeModules()
        self.memory_segments_64 = types.SimpleNamespace(memory_segments=[FakeSegment(rsp, stack_bytes)])
        self._context_bytes = context_bytes


class FakeDbgHelpSession:
    def __init__(self, symbol_path, verbose=False):
        self.symbol_path = symbol_path
        self.verbose = verbose
        self.warnings = []
        self.loaded_modules = []

    def load_module(self, path, base_addr, size):
        self.loaded_modules.append((path, base_addr, size))

    def resolve_symbol(self, address):
        mapping = {
            0x401000: {"name": "deep_crash", "file": "crash.cpp", "line": 14},
            0x401100: {"name": "deep_crash", "file": "crash.cpp", "line": 18},
            0x401200: {"name": "main", "file": "crash.cpp", "line": 32},
        }
        return mapping.get(address)

    def enumerate_locals(self, frame_address, registers, _memory_reader):
        if frame_address != 0x401000:
            return []
        return [
            vdbg.LocalVariable(name="mirrored_id", value="14 (0xe)", location="0x5000"),
            vdbg.LocalVariable(name="mixed_scale", value="0x0000000000002840 [double]", location="0x5008"),
        ]


class VdbgIntegrationTests(unittest.TestCase):
    @contextlib.contextmanager
    def temp_dir(self):
        root = REPO_ROOT / "vdbg_temp" / f"integration_{uuid.uuid4().hex}"
        root.mkdir(parents=True, exist_ok=False)
        try:
            yield str(root)
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def _fake_context(self, rsp, rbp, rip):
        raw = bytearray(0x200)
        for offset, value in ((0x98, rsp), (0xA0, rbp), (0xF8, rip)):
            raw[offset : offset + 8] = int(value).to_bytes(8, byteorder="little")
        return bytes(raw)

    def test_analyze_dump_end_to_end_with_mocks(self):
        rsp = 0x7000
        context = self._fake_context(rsp=rsp, rbp=0x7100, rip=0x401000)
        stack = (0x401100).to_bytes(8, byteorder="little") + (0x401200).to_bytes(8, byteorder="little")
        fake_minidump = FakeMinidump(context, stack, rsp)

        with self.temp_dir() as temp_dir:
            workspace = vdbg.ensure_workspace(temp_dir)
            dump_path = workspace.dumps / "fixture.dmp"
            dump_path.write_bytes(context)

            with mock.patch.object(vdbg, "MinidumpFile", types.SimpleNamespace(parse=lambda _path: fake_minidump)):
                with mock.patch.object(vdbg, "DbgHelpSession", FakeDbgHelpSession):
                    result = vdbg.analyze_dump(dump_path, workspace, enable_locals=True, verbose=True)

            formatted = vdbg.format_analysis_result(result, show_locals=True, verbose=True)
            self.assertIn("deep_crash [crash.cpp:14]", formatted)
            self.assertIn("main [crash.cpp:32]", formatted)
            self.assertIn("mirrored_id = 14 (0xe) @ 0x5000", formatted)

    def test_main_dump_only_uses_workspace_and_keeps_root_clean(self):
        with self.temp_dir() as temp_dir:
            work_dir = Path(temp_dir) / "vdbg_temp"
            root_dump_snapshot = {path.name for path in Path.cwd().glob("*.dmp")}
            created_dump = work_dir / "dumps" / "generated.dmp"

            def fake_capture(_procdump, _target, _args, workspace, verbose=False):
                del verbose
                workspace.dumps.mkdir(parents=True, exist_ok=True)
                created_dump.write_bytes(b"dump")
                return created_dump, types.SimpleNamespace(returncode=1)

            with mock.patch.object(vdbg, "resolve_target_executable", return_value=Path(temp_dir) / "fixture.exe"):
                with mock.patch.object(vdbg, "resolve_procdump_path", return_value=Path(temp_dir) / "procdump64.exe"):
                    with mock.patch.object(vdbg, "capture_dump", side_effect=fake_capture):
                        stdout = io.StringIO()
                        with contextlib.redirect_stdout(stdout):
                            exit_code = vdbg.main(["--work-dir", str(work_dir), "--dump-only", "fixture.exe"])

            self.assertEqual(exit_code, 0)
            self.assertTrue(created_dump.exists())
            self.assertEqual(root_dump_snapshot, {path.name for path in Path.cwd().glob("*.dmp")})
            self.assertIn("Dump captured at", stdout.getvalue())

    def test_main_analyze_dump_path_prints_locals(self):
        with self.temp_dir() as temp_dir:
            work_dir = Path(temp_dir) / "vdbg_temp"
            dump_path = Path(temp_dir) / "existing.dmp"
            dump_path.write_bytes(b"placeholder")
            fake_result = vdbg.AnalysisResult(
                dump_path=dump_path,
                crash="deep_crash [crash.cpp:14]",
                rip=0x401000,
                rsp=0x7000,
                frames=[vdbg.FrameInfo(address=0x401100, display="main [crash.cpp:32]")],
                locals=[vdbg.LocalVariable(name="mirrored_id", value="14 (0xe)", location="0x5000")],
            )
            with mock.patch.object(vdbg, "analyze_dump", return_value=fake_result):
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    exit_code = vdbg.main(["--work-dir", str(work_dir), "--analyze-dump", str(dump_path), "--locals"])
            self.assertEqual(exit_code, 0)
            output = stdout.getvalue()
            self.assertIn("Locals / arguments", output)
            self.assertIn("mirrored_id = 14 (0xe) @ 0x5000", output)
            self.assertTrue((work_dir / "symbols").exists())
            self.assertTrue(any((work_dir / "logs").glob("*.report.txt")))
            self.assertTrue(any((work_dir / "logs").glob("*.report.json")))

    def test_real_fixture_analysis_if_environment_supports_it(self):
        build_dir = os.environ.get("VDBG_BUILD_DIR")
        if not build_dir:
            self.skipTest("VDBG_BUILD_DIR is not set by CTest.")
        if vdbg.MinidumpFile is None:
            self.skipTest("minidump Python dependency is not installed.")

        exe_path = Path(build_dir) / "Debug" / "crash_test.exe"
        if not exe_path.exists():
            self.skipTest(f"Missing crash fixture executable: {exe_path}")

        procdump_available = False
        for name in vdbg.preferred_procdump_names():
            if shutil.which(name) or (vdbg.repo_root() / name).exists():
                procdump_available = True
                break
        if not procdump_available:
            self.skipTest("ProcDump is not available locally; skipping offline integration capture test.")

        with self.temp_dir() as temp_dir:
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = vdbg.main(["--work-dir", temp_dir, str(exe_path), "--extra-spicey"])
            self.assertEqual(exit_code, 0)
            self.assertIn("Summary", stdout.getvalue())
            self.assertIn("Crash:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
