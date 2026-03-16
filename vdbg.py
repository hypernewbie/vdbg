import argparse
import ctypes
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import time
import urllib.request
import zipfile
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Callable, Iterable, Optional

try:
    from minidump.minidumpfile import MinidumpFile
except ImportError as exc:
    MinidumpFile = None
    MINIDUMP_IMPORT_ERROR = exc
else:
    MINIDUMP_IMPORT_ERROR = None


DEFAULT_SYMBOL_SERVER = "https://msdl.microsoft.com/download/symbols"
DEFAULT_PROCDUMP_URL = "https://download.sysinternals.com/files/Procdump.zip"
STACK_SCAN_BYTES = 16384
KEEP_FILE_LIMIT = 25
DEFAULT_BACKEND = "auto"
DEFAULT_REPORT_FORMAT = "both"
DEFAULT_STATUS_FORMAT = "text"
DEFAULT_LOCALS_SCOPE = "crash"
DEFAULT_ARGS_SCOPE = "crash"
DEFAULT_THREAD_SELECTOR = "crash"
DEFAULT_FRAME_SELECTOR = "top"
DEFAULT_SOURCE_CONTEXT_LINES = 3
DEFAULT_DISASM_INSTR = 8
DEFAULT_DISASM_BYTES = 64
DEFAULT_MAX_STRING_BYTES = 128
DEFAULT_MAX_ARRAY_ITEMS = 16
DEFAULT_MAX_DEREF_DEPTH = 2
DEFAULT_MAX_CHILDREN = 16
SEM_FAILCRITICALERRORS = 0x0001
SEM_NOGPFAULTERRORBOX = 0x0002
SEM_NOOPENFILEERRORBOX = 0x8000

SYMOPT_UNDNAME = 0x00000002
SYMOPT_DEFERRED_LOADS = 0x00000004
SYMOPT_LOAD_LINES = 0x00000010
SYMOPT_INCLUDE_32BIT_MODULES = 0x00002000

SYMFLAG_REGISTER = 0x00000008
SYMFLAG_REGREL = 0x00000010
SYMFLAG_PARAMETER = 0x00000040
SYMFLAG_LOCAL = 0x00000080

TI_GET_SYMNAME = 1

CV_AMD64_RIP = 33
CV_AMD64_RAX = 328
CV_AMD64_RBX = 329
CV_AMD64_RCX = 330
CV_AMD64_RDX = 331
CV_AMD64_RSI = 332
CV_AMD64_RDI = 333
CV_AMD64_RBP = 334
CV_AMD64_RSP = 335
CV_AMD64_R8 = 336
CV_AMD64_R9 = 337
CV_AMD64_R10 = 338
CV_AMD64_R11 = 339
CV_AMD64_R12 = 340
CV_AMD64_R13 = 341
CV_AMD64_R14 = 342
CV_AMD64_R15 = 343

CV_REGISTER_NAMES = {
    CV_AMD64_RIP: "rip",
    CV_AMD64_RAX: "rax",
    CV_AMD64_RBX: "rbx",
    CV_AMD64_RCX: "rcx",
    CV_AMD64_RDX: "rdx",
    CV_AMD64_RSI: "rsi",
    CV_AMD64_RDI: "rdi",
    CV_AMD64_RBP: "rbp",
    CV_AMD64_RSP: "rsp",
    CV_AMD64_R8: "r8",
    CV_AMD64_R9: "r9",
    CV_AMD64_R10: "r10",
    CV_AMD64_R11: "r11",
    CV_AMD64_R12: "r12",
    CV_AMD64_R13: "r13",
    CV_AMD64_R14: "r14",
    CV_AMD64_R15: "r15",
}

EXCEPTION_CODE_NAMES = {
    0x80000003: "Breakpoint",
    0xC0000005: "Access Violation",
    0xC000001D: "Illegal Instruction",
    0xC0000094: "Integer Divide By Zero",
    0xC00000FD: "Stack Overflow",
    0xC0000409: "Stack Buffer Overrun",
    0xE06D7363: "MSVC C++ EH",
}

PROCESSOR_ARCH_NAMES = {
    0: "x86",
    5: "ARM",
    6: "IA64",
    9: "x64",
    12: "ARM64",
}


class SYMBOL_INFO(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", ctypes.c_ulong),
        ("TypeIndex", ctypes.c_ulong),
        ("Reserved", ctypes.c_ulonglong * 2),
        ("Index", ctypes.c_ulong),
        ("Size", ctypes.c_ulong),
        ("ModBase", ctypes.c_ulonglong),
        ("Flags", ctypes.c_ulong),
        ("Value", ctypes.c_ulonglong),
        ("Address", ctypes.c_ulonglong),
        ("Register", ctypes.c_ulong),
        ("Scope", ctypes.c_ulong),
        ("Tag", ctypes.c_ulong),
        ("NameLen", ctypes.c_ulong),
        ("MaxNameLen", ctypes.c_ulong),
        ("Name", ctypes.c_char * 2048),
    ]


class IMAGEHLP_LINE64(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", ctypes.c_ulong),
        ("Key", ctypes.c_void_p),
        ("LineNumber", ctypes.c_ulong),
        ("FileName", ctypes.c_char_p),
        ("Address", ctypes.c_ulonglong),
    ]


class IMAGEHLP_STACK_FRAME(ctypes.Structure):
    _fields_ = [
        ("InstructionOffset", ctypes.c_ulonglong),
        ("ReturnOffset", ctypes.c_ulonglong),
        ("FrameOffset", ctypes.c_ulonglong),
        ("StackOffset", ctypes.c_ulonglong),
        ("BackingStoreOffset", ctypes.c_ulonglong),
        ("FuncTableEntry", ctypes.c_ulonglong),
        ("Params", ctypes.c_ulonglong * 4),
        ("Reserved", ctypes.c_ulonglong * 5),
        ("Virtual", ctypes.c_int),
        ("Reserved2", ctypes.c_ulong),
    ]


PSYM_ENUMERATESYMBOLS_CALLBACK = ctypes.WINFUNCTYPE(
    ctypes.c_bool,
    ctypes.POINTER(SYMBOL_INFO),
    ctypes.c_ulong,
    ctypes.c_void_p,
)


@dataclass
class WorkspacePaths:
    root: Path
    tools: Path
    dumps: Path
    symbols: Path
    logs: Path


@dataclass
class ToolCapability:
    name: str
    available: bool = False
    path: Optional[str] = None
    version: Optional[str] = None
    reason: Optional[str] = None


@dataclass
class CapabilityReport:
    python_version: str
    minidump_available: bool
    minidump_error: Optional[str] = None
    procdump: ToolCapability = field(default_factory=lambda: ToolCapability(name="procdump"))
    dbghelp: ToolCapability = field(default_factory=lambda: ToolCapability(name="dbghelp"))
    llvm_symbolizer: ToolCapability = field(default_factory=lambda: ToolCapability(name="llvm-symbolizer"))
    llvm_pdbutil: ToolCapability = field(default_factory=lambda: ToolCapability(name="llvm-pdbutil"))
    lldb: ToolCapability = field(default_factory=lambda: ToolCapability(name="lldb"))
    backend_requested: str = DEFAULT_BACKEND
    backend_selected: str = "unknown"
    backend_reason: str = ""


@dataclass
class StatusEvent:
    phase: str
    state: str
    timestamp: str
    message: Optional[str] = None
    backend: Optional[str] = None
    tool: Optional[str] = None
    duration_ms: Optional[int] = None
    degraded: bool = False


@dataclass
class SourceContext:
    file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    lines: list[str] = field(default_factory=list)


@dataclass
class LocalVariable:
    name: str
    value: str
    readable: bool = True
    location: Optional[str] = None
    type_name: Optional[str] = None
    kind: str = "local"
    backend: str = "unknown"
    warning: Optional[str] = None


@dataclass
class FrameInfo:
    address: int
    display: str
    index: int = 0
    thread_id: Optional[int] = None
    function: Optional[str] = None
    module: Optional[str] = None
    source_file: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    displacement: Optional[int] = None
    backend: str = "unknown"
    confidence: str = "raw"
    inline: bool = False
    source_context: SourceContext = field(default_factory=SourceContext)
    locals: list[LocalVariable] = field(default_factory=list)
    arguments: list[LocalVariable] = field(default_factory=list)


@dataclass
class ModuleInfo:
    name: str
    base_address: int
    size: int
    image_path: Optional[str] = None
    pdb_path: Optional[str] = None
    backend: str = "minidump"
    symbol_quality: Optional[str] = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class ThreadInfo:
    thread_id: Optional[int]
    is_crash: bool = False
    stop_reason: Optional[str] = None
    backend: str = "unknown"
    registers: dict[str, int] = field(default_factory=dict)
    frames: list[FrameInfo] = field(default_factory=list)


@dataclass
class EvaluationResult:
    expression: str
    value: str
    readable: bool = True
    type_name: Optional[str] = None
    backend: str = "unknown"
    thread: Optional[str] = None
    frame: Optional[str] = None
    warning: Optional[str] = None


@dataclass
class MemorySnippet:
    label: str
    address: int
    size: int
    hex_bytes: str
    ascii_text: Optional[str] = None
    utf16_text: Optional[str] = None
    backend: str = "minidump"
    note: Optional[str] = None


@dataclass
class DisassemblySnippet:
    label: str
    address: int
    instructions: list[str] = field(default_factory=list)
    backend: str = "unknown"
    note: Optional[str] = None


@dataclass
class FingerprintInfo:
    signature: str
    key: str
    normalized_frames: list[str] = field(default_factory=list)
    synopsis: Optional[str] = None


@dataclass
class ExceptionInfo:
    code: Optional[int] = None
    code_name: Optional[str] = None
    flags: Optional[int] = None
    parameters: list[str] = field(default_factory=list)
    fault_address: Optional[int] = None
    access_operation: Optional[str] = None
    access_address: Optional[int] = None
    dump_timestamp: Optional[str] = None
    architecture: Optional[str] = None
    process_path: Optional[str] = None
    command_line: Optional[str] = None
    dump_type: Optional[str] = None


@dataclass
class SummaryInfo:
    crash: str
    backend_requested: str = DEFAULT_BACKEND
    backend_selected: str = "unknown"
    backend_reason: str = ""
    dump_path: Optional[str] = None
    crash_module: Optional[str] = None
    crash_function: Optional[str] = None
    crash_location: Optional[str] = None
    synopsis: Optional[str] = None


@dataclass
class AnalysisResult:
    dump_path: Path
    crash: str = "<unknown>"
    rip: int = 0
    rsp: int = 0
    frames: list[FrameInfo] = field(default_factory=list)
    locals: list[LocalVariable] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    status: list[StatusEvent] = field(default_factory=list)
    summary: Optional[SummaryInfo] = None
    exception: Optional[ExceptionInfo] = None
    crash_thread: Optional[ThreadInfo] = None
    threads: list[ThreadInfo] = field(default_factory=list)
    modules: list[ModuleInfo] = field(default_factory=list)
    evaluations: list[EvaluationResult] = field(default_factory=list)
    memory: list[MemorySnippet] = field(default_factory=list)
    disassembly: list[DisassemblySnippet] = field(default_factory=list)
    fingerprint: Optional[FingerprintInfo] = None
    capabilities: Optional[CapabilityReport] = None
    backend: str = "unknown"

    def __post_init__(self) -> None:
        self.dump_path = Path(self.dump_path)
        if self.summary is None:
            self.summary = SummaryInfo(
                crash=self.crash,
                backend_selected=self.backend,
                dump_path=str(self.dump_path),
            )
        if not self.crash and self.summary.crash:
            self.crash = self.summary.crash
        if not self.summary.crash:
            self.summary.crash = self.crash
        if self.crash_thread is None:
            self.crash_thread = ThreadInfo(
                thread_id=None,
                is_crash=True,
                backend=self.backend,
                registers={"rip": self.rip, "rsp": self.rsp},
                frames=list(self.frames),
            )
        else:
            self.rip = self.crash_thread.registers.get("rip", self.rip)
            self.rsp = self.crash_thread.registers.get("rsp", self.rsp)
            if not self.frames:
                self.frames = list(self.crash_thread.frames)
        if not self.threads and self.crash_thread is not None:
            self.threads = [self.crash_thread]
        if self.frames and self.locals and not self.frames[0].locals:
            self.frames[0].locals = list(self.locals)
        if self.frames and not self.locals:
            top_frame = self.frames[0]
            self.locals = [item for item in top_frame.locals if item.kind != "argument"]
        if self.backend == "unknown" and self.summary.backend_selected:
            self.backend = self.summary.backend_selected


@dataclass
class AnalysisOptions:
    backend: str = DEFAULT_BACKEND
    no_llvm: bool = False
    llvm_symbolizer: Optional[str] = None
    llvm_pdbutil: Optional[str] = None
    lldb: Optional[str] = None
    use_symbol_server: bool = True
    extra_symbol_path: Optional[str] = None
    locals_scope: str = DEFAULT_LOCALS_SCOPE
    args_scope: str = DEFAULT_ARGS_SCOPE
    thread_selector: str = DEFAULT_THREAD_SELECTOR
    frame_selector: str = DEFAULT_FRAME_SELECTOR
    eval_expressions: list[str] = field(default_factory=list)
    source_context_lines: int = DEFAULT_SOURCE_CONTEXT_LINES
    disasm_instr: int = DEFAULT_DISASM_INSTR
    disasm_bytes: int = DEFAULT_DISASM_BYTES
    max_string_bytes: int = DEFAULT_MAX_STRING_BYTES
    max_array_items: int = DEFAULT_MAX_ARRAY_ITEMS
    max_deref_depth: int = DEFAULT_MAX_DEREF_DEPTH
    max_children: int = DEFAULT_MAX_CHILDREN
    verbose_input: bool = False
    verbose_output: bool = False
    report_format: str = DEFAULT_REPORT_FORMAT
    output: Optional[str] = None
    json_out: Optional[str] = None


class StatusEmitter:
    def __init__(
        self,
        quiet: bool = False,
        status_format: str = DEFAULT_STATUS_FORMAT,
        status_file: Optional[str] = None,
    ):
        self.quiet = quiet
        self.status_format = status_format
        self.status_file = Path(status_file).expanduser().resolve() if status_file else None
        self.events: list[StatusEvent] = []
        if self.status_file is not None:
            self.status_file.parent.mkdir(parents=True, exist_ok=True)

    def emit(
        self,
        phase: str,
        state: str,
        message: Optional[str] = None,
        backend: Optional[str] = None,
        tool: Optional[str] = None,
        duration_ms: Optional[int] = None,
        degraded: bool = False,
    ) -> StatusEvent:
        event = StatusEvent(
            phase=phase,
            state=state,
            timestamp=datetime.now(UTC).isoformat(),
            message=message,
            backend=backend,
            tool=tool,
            duration_ms=duration_ms,
            degraded=degraded,
        )
        self.events.append(event)
        if self.status_file is not None:
            line = self._format_for_file(event)
            with self.status_file.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        if not self.quiet:
            print(self._format_for_console(event))
        return event

    @contextmanager
    def phase(self, phase: str, message: Optional[str] = None, backend: Optional[str] = None, tool: Optional[str] = None):
        handle = _PhaseHandle(self, phase=phase, backend=backend, tool=tool)
        start = time.perf_counter()
        self.emit(phase, "start", message=message, backend=backend, tool=tool)
        try:
            yield handle
        except Exception as exc:
            duration_ms = int((time.perf_counter() - start) * 1000)
            self.emit(
                phase,
                "error",
                message=str(exc),
                backend=handle.backend or backend,
                tool=handle.tool or tool,
                duration_ms=duration_ms,
                degraded=True,
            )
            raise
        else:
            duration_ms = int((time.perf_counter() - start) * 1000)
            self.emit(
                phase,
                "end",
                message=handle.message or message,
                backend=handle.backend or backend,
                tool=handle.tool or tool,
                duration_ms=duration_ms,
                degraded=handle.degraded,
            )

    def _format_for_console(self, event: StatusEvent) -> str:
        parts = [f"[status] {event.phase} {event.state}"]
        if event.backend:
            parts.append(f"backend={event.backend}")
        if event.tool:
            parts.append(f"tool={event.tool}")
        if event.duration_ms is not None:
            parts.append(f"duration={event.duration_ms}ms")
        if event.degraded:
            parts.append("degraded=yes")
        if event.message:
            parts.append(f"- {event.message}")
        return " ".join(parts)

    def _format_for_file(self, event: StatusEvent) -> str:
        if self.status_format == "jsonl":
            return json.dumps(dataclass_to_jsonable(event), sort_keys=True)
        return self._format_for_console(event)


class _PhaseHandle:
    def __init__(self, emitter: StatusEmitter, phase: str, backend: Optional[str], tool: Optional[str]):
        self.emitter = emitter
        self.phase = phase
        self.backend = backend
        self.tool = tool
        self.message: Optional[str] = None
        self.degraded = False

    def update(
        self,
        message: Optional[str] = None,
        backend: Optional[str] = None,
        tool: Optional[str] = None,
        degraded: Optional[bool] = None,
    ) -> None:
        if message is not None:
            self.message = message
        if backend is not None:
            self.backend = backend
        if tool is not None:
            self.tool = tool
        if degraded is not None:
            self.degraded = degraded


def is_windows() -> bool:
    return os.name == "nt"


def repo_root() -> Path:
    return Path(__file__).resolve().parent


def default_workspace_root() -> Path:
    return repo_root() / "vdbg_temp"


def timestamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")


def dedupe_paths(paths: Iterable[Path | str]) -> list[str]:
    seen = set()
    unique = []
    for value in paths:
        if not value:
            continue
        raw = str(value)
        normalized = raw if raw.startswith("srv*") else str(Path(raw).resolve())
        lowered = normalized.lower()
        if lowered in seen:
            continue
        seen.add(lowered)
        unique.append(normalized)
    return unique


def ensure_workspace(root: Path | str) -> WorkspacePaths:
    root_path = Path(root).resolve()
    workspace = WorkspacePaths(
        root=root_path,
        tools=root_path / "tools",
        dumps=root_path / "dumps",
        symbols=root_path / "symbols",
        logs=root_path / "logs",
    )
    for directory in (workspace.root, workspace.tools, workspace.dumps, workspace.symbols, workspace.logs):
        directory.mkdir(parents=True, exist_ok=True)
    return workspace


def prune_old_files(directory: Path, keep_limit: int = KEEP_FILE_LIMIT) -> None:
    files = [path for path in directory.iterdir() if path.is_file()]
    if len(files) <= keep_limit:
        return
    files.sort(key=lambda item: item.stat().st_mtime, reverse=True)
    for stale in files[keep_limit:]:
        try:
            stale.unlink()
        except OSError:
            pass


def prune_workspace(workspace: WorkspacePaths, keep_temp: bool) -> None:
    if keep_temp:
        return
    for directory in (workspace.dumps, workspace.logs):
        prune_old_files(directory)


def build_local_symbol_dirs(target_exe: Optional[Path] = None) -> list[str]:
    roots = [
        repo_root(),
        repo_root() / "build",
        repo_root() / "build" / "Debug",
        repo_root() / "build" / "RelWithDebInfo",
        Path.cwd(),
    ]
    if target_exe is not None:
        roots.append(target_exe.resolve().parent)
    return dedupe_paths(roots)


def build_symbol_path(
    symbol_cache_dir: Path | str,
    local_dirs: Iterable[Path | str],
    use_symbol_server: bool = True,
    extra_symbol_path: Optional[str] = None,
) -> str:
    parts: list[str] = []
    cache_path = str(Path(symbol_cache_dir).resolve())
    if use_symbol_server:
        parts.append(f"srv*{cache_path}*{DEFAULT_SYMBOL_SERVER}")
    parts.extend(dedupe_paths(local_dirs))
    if extra_symbol_path:
        parts.extend(part for part in extra_symbol_path.split(";") if part)
    return ";".join(dedupe_paths(parts))


def preferred_procdump_names() -> list[str]:
    machine = platform.machine().lower()
    if "arm" in machine:
        return ["procdump64a.exe", "procdump64.exe", "procdump.exe"]
    return ["procdump64.exe", "procdump.exe", "procdump64a.exe"]


def find_cached_procdump(tools_dir: Path) -> Optional[Path]:
    for name in preferred_procdump_names():
        candidate = tools_dir / name
        if candidate.exists():
            return candidate
    return None


def copy_into_tools(source: Path, tools_dir: Path) -> Path:
    destination = tools_dir / source.name
    if source.resolve() != destination.resolve():
        shutil.copy2(source, destination)
    return destination


def find_legacy_repo_procdump() -> Optional[Path]:
    for name in preferred_procdump_names():
        candidate = repo_root() / name
        if candidate.exists():
            return candidate
    return None


def download_procdump_archive(archive_path: Path) -> Path:
    with urllib.request.urlopen(DEFAULT_PROCDUMP_URL) as response, archive_path.open("wb") as handle:
        handle.write(response.read())
    return archive_path


def extract_procdump_archive(archive_path: Path, tools_dir: Path) -> Path:
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        for preferred in preferred_procdump_names():
            if preferred in names:
                archive.extract(preferred, path=tools_dir)
                return tools_dir / preferred
    raise FileNotFoundError("Downloaded ProcDump archive did not contain a supported executable.")


def resolve_procdump_path(
    explicit_path: Optional[str],
    workspace: WorkspacePaths,
    allow_download: bool = True,
) -> Path:
    if explicit_path:
        candidate = Path(explicit_path).expanduser().resolve()
        if not candidate.exists():
            raise FileNotFoundError(f"Explicit ProcDump path does not exist: {candidate}")
        return candidate

    cached = find_cached_procdump(workspace.tools)
    if cached:
        return cached

    for name in preferred_procdump_names():
        found = shutil.which(name)
        if found:
            return copy_into_tools(Path(found), workspace.tools)

    legacy = find_legacy_repo_procdump()
    if legacy:
        return copy_into_tools(legacy, workspace.tools)

    if not allow_download:
        raise FileNotFoundError("ProcDump was not found in the workspace cache or on PATH.")

    archive_path = workspace.tools / "Procdump.zip"
    if not archive_path.exists():
        download_procdump_archive(archive_path)
    return extract_procdump_archive(archive_path, workspace.tools)


def ensure_minidump_available() -> None:
    if MinidumpFile is None:
        raise RuntimeError(
            "The Python 'minidump' package is required to analyze dumps. "
            f"Import error: {MINIDUMP_IMPORT_ERROR}"
        )


def resolve_target_executable(target: str) -> Path:
    original = Path(target)
    candidates = []
    if original.suffix.lower() == ".exe":
        candidates.append(original)
    else:
        candidates.extend([original, original.with_suffix(".exe")])

    search_roots = [
        Path.cwd(),
        repo_root(),
        repo_root() / "build",
        repo_root() / "build" / "Debug",
        repo_root() / "build" / "RelWithDebInfo",
    ]

    for candidate in candidates:
        if candidate.exists():
            return candidate.resolve()
        for root in search_roots:
            nested = root / candidate
            if nested.exists():
                return nested.resolve()
    raise FileNotFoundError(f"Could not find executable: {target}")


def newest_dump(dumps_dir: Path, before: Optional[set[str]] = None) -> Optional[Path]:
    candidates = list(dumps_dir.glob("*.dmp"))
    if before is not None:
        candidates = [path for path in candidates if path.name not in before]
    if not candidates:
        return None
    return max(candidates, key=lambda item: item.stat().st_mtime)


def write_log(path: Path, content: str) -> None:
    path.write_text(content or "", encoding="utf-8")


def capture_dump(
    procdump_path: Path,
    target_exe: Path,
    target_args: list[str],
    workspace: WorkspacePaths,
) -> tuple[Optional[Path], subprocess.CompletedProcess[str]]:
    before = {path.name for path in workspace.dumps.glob("*.dmp")}
    cmd = [
        str(procdump_path),
        "-ma",
        "-e",
        "1",
        "-x",
        str(workspace.dumps),
        "-accepteula",
        str(target_exe),
        *target_args,
    ]
    completed = safe_subprocess_run(
        cmd,
        cwd=str(target_exe.parent),
    )
    stamp = timestamp()
    write_log(workspace.logs / f"procdump_{stamp}_stdout.log", completed.stdout)
    write_log(workspace.logs / f"procdump_{stamp}_stderr.log", completed.stderr)
    return newest_dump(workspace.dumps, before=before) or newest_dump(workspace.dumps), completed


def symbol_name_from_info(symbol: SYMBOL_INFO) -> str:
    raw = bytes(symbol.Name[: symbol.NameLen])
    return raw.decode(errors="replace")


def parse_context_bytes(context_bytes: bytes) -> dict[str, int]:
    if len(context_bytes) < 0x100:
        raise ValueError("Unsupported context record size; expected an x64 CONTEXT record.")
    return {
        "rax": struct.unpack_from("<Q", context_bytes, 0x78)[0],
        "rcx": struct.unpack_from("<Q", context_bytes, 0x80)[0],
        "rdx": struct.unpack_from("<Q", context_bytes, 0x88)[0],
        "rbx": struct.unpack_from("<Q", context_bytes, 0x90)[0],
        "rsp": struct.unpack_from("<Q", context_bytes, 0x98)[0],
        "rbp": struct.unpack_from("<Q", context_bytes, 0xA0)[0],
        "rsi": struct.unpack_from("<Q", context_bytes, 0xA8)[0],
        "rdi": struct.unpack_from("<Q", context_bytes, 0xB0)[0],
        "r8": struct.unpack_from("<Q", context_bytes, 0xB8)[0],
        "r9": struct.unpack_from("<Q", context_bytes, 0xC0)[0],
        "r10": struct.unpack_from("<Q", context_bytes, 0xC8)[0],
        "r11": struct.unpack_from("<Q", context_bytes, 0xD0)[0],
        "r12": struct.unpack_from("<Q", context_bytes, 0xD8)[0],
        "r13": struct.unpack_from("<Q", context_bytes, 0xE0)[0],
        "r14": struct.unpack_from("<Q", context_bytes, 0xE8)[0],
        "r15": struct.unpack_from("<Q", context_bytes, 0xF0)[0],
        "rip": struct.unpack_from("<Q", context_bytes, 0xF8)[0],
    }


def read_exception_context(minidump, handle) -> dict[str, int]:
    if not getattr(minidump, "exception", None) or not getattr(minidump.exception, "exception_records", None):
        raise RuntimeError("The minidump does not contain exception records.")
    exception = minidump.exception.exception_records[0]
    thread_context = exception.ThreadContext
    handle.seek(thread_context.Rva)
    context_bytes = handle.read(thread_context.DataSize)
    return parse_context_bytes(context_bytes)


def iter_memory_segments(minidump) -> list:
    if getattr(minidump, "memory_segments_64", None) and getattr(minidump.memory_segments_64, "memory_segments", None):
        return list(minidump.memory_segments_64.memory_segments)
    if getattr(minidump, "memory_segments", None) and getattr(minidump.memory_segments, "memory_segments", None):
        return list(minidump.memory_segments.memory_segments)
    return []


def read_memory(minidump, handle, address: int, size: int) -> Optional[bytes]:
    for segment in iter_memory_segments(minidump):
        start = int(segment.start_virtual_address)
        end = start + int(segment.size)
        if start <= address < end:
            read_size = min(size, end - address)
            return segment.read(address, read_size, handle)
    return None


def format_symbol(symbol_info: Optional[dict], address: int) -> str:
    if not symbol_info:
        return hex(address)
    name = symbol_info.get("name") or symbol_info.get("function") or hex(address)
    source_file = symbol_info.get("file") or symbol_info.get("source_file")
    line = symbol_info.get("line")
    if source_file and line:
        return f"{name} [{Path(source_file).name}:{line}]"
    module = symbol_info.get("module")
    displacement = symbol_info.get("displacement")
    if module and displacement:
        return f"{module}!{name}+0x{int(displacement):x}"
    return name


def format_scalar_value(raw: bytes) -> str:
    length = len(raw)
    if length in (1, 2, 4, 8):
        value = int.from_bytes(raw, byteorder="little", signed=False)
        return f"{value} (0x{value:x})"
    if length <= 16:
        return "0x" + raw.hex()
    preview = raw[:16].hex()
    return f"0x{preview}... ({length} bytes)"


def normalize_type_name(type_name: Optional[str]) -> Optional[str]:
    if not type_name:
        return None
    cleaned = (
        type_name.replace("const ", "")
        .replace(" volatile", "")
        .replace("__ptr64", "")
        .replace("__cdecl", "")
        .strip()
    )
    return " ".join(cleaned.split())


def decode_char_bytes(raw: bytes) -> Optional[str]:
    text = raw.split(b"\x00", 1)[0]
    if not text:
        return '""'
    if all(32 <= byte < 127 for byte in text):
        return f'"{text.decode("ascii")}"'
    return None


def decode_wchar_bytes(raw: bytes) -> Optional[str]:
    truncated = raw[: len(raw) - (len(raw) % 2)]
    if not truncated:
        return '""'
    text = truncated.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
    return f'"{text}"' if text else '""'


def format_typed_value(raw: bytes, type_name: Optional[str] = None) -> str:
    normalized = normalize_type_name(type_name)
    lowered = normalized.lower() if normalized else ""
    length = len(raw)
    if not raw:
        return "<empty>"

    if lowered == "bool":
        return "true" if raw[0] else "false"

    if lowered == "float" and length >= 4:
        return f"{struct.unpack('<f', raw[:4])[0]:.6g}"

    if lowered == "double" and length >= 8:
        return f"{struct.unpack('<d', raw[:8])[0]:.6g}"

    if normalized and normalized.endswith("*") and length >= 8:
        pointer = int.from_bytes(raw[:8], byteorder="little", signed=False)
        return hex(pointer)

    if lowered in {"char", "signed char"} and length >= 1:
        decoded = decode_char_bytes(raw[:1])
        if decoded and decoded != '""':
            return f"{decoded} ({int.from_bytes(raw[:1], 'little', signed=True)})"
        value = int.from_bytes(raw[:1], byteorder="little", signed=True)
        return f"{value} (0x{value & 0xFF:x})"

    if lowered == "unsigned char" and length >= 1:
        decoded = decode_char_bytes(raw[:1])
        if decoded and decoded != '""':
            return f"{decoded} ({raw[0]})"
        return f"{raw[0]} (0x{raw[0]:x})"

    if normalized and "wchar_t" in lowered:
        return decode_wchar_bytes(raw) or format_scalar_value(raw)

    if normalized and "char[" in lowered:
        return decode_char_bytes(raw) or format_scalar_value(raw)

    signed_integer_tokens = ("short", "int", "long", "__int64", "ptrdiff_t", "intptr_t")
    unsigned_integer_tokens = ("unsigned", "uint", "ulong", "size_t", "uintptr_t")
    if normalized and any(token in lowered for token in unsigned_integer_tokens) and length in (1, 2, 4, 8):
        value = int.from_bytes(raw[:length], byteorder="little", signed=False)
        return f"{value} (0x{value:x})"
    if normalized and any(token in lowered for token in signed_integer_tokens) and length in (1, 2, 4, 8):
        value = int.from_bytes(raw[:length], byteorder="little", signed=True)
        unsigned = int.from_bytes(raw[:length], byteorder="little", signed=False)
        return f"{value} (0x{unsigned:x})"

    return format_scalar_value(raw)


def dataclass_to_jsonable(value):
    if is_dataclass(value):
        return {key: dataclass_to_jsonable(item) for key, item in asdict(value).items()}
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): dataclass_to_jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [dataclass_to_jsonable(item) for item in value]
    return value


@contextmanager
def suppress_windows_error_dialogs():
    if not is_windows():
        yield
        return

    kernel32 = ctypes.windll.kernel32
    requested_mode = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
    restore_callback = None
    try:
        set_thread_error_mode = getattr(kernel32, "SetThreadErrorMode", None)
        if set_thread_error_mode is not None:
            previous_mode = ctypes.c_uint(0)
            set_thread_error_mode.argtypes = [ctypes.c_uint, ctypes.POINTER(ctypes.c_uint)]
            set_thread_error_mode.restype = ctypes.c_bool
            if set_thread_error_mode(requested_mode, ctypes.byref(previous_mode)):
                restore_callback = lambda: set_thread_error_mode(previous_mode.value, None)
        if restore_callback is None:
            kernel32.SetErrorMode.argtypes = [ctypes.c_uint]
            kernel32.SetErrorMode.restype = ctypes.c_uint
            previous_mode = kernel32.SetErrorMode(requested_mode)
            restore_callback = lambda: kernel32.SetErrorMode(previous_mode)
        yield
    finally:
        if restore_callback is not None:
            try:
                restore_callback()
            except Exception:
                pass


def safe_subprocess_run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    run_kwargs = {
        "capture_output": True,
        "text": True,
        "check": False,
    }
    run_kwargs.update(kwargs)
    if is_windows() and "creationflags" not in run_kwargs:
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    with suppress_windows_error_dialogs():
        return subprocess.run(command, **run_kwargs)


def run_command(command: list[str], timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return safe_subprocess_run(command, timeout=timeout)


def first_line(text: str) -> Optional[str]:
    stripped = (text or "").strip()
    if not stripped:
        return None
    return stripped.splitlines()[0]


def probe_external_tool(name: str, explicit_path: Optional[str], candidates: list[str]) -> ToolCapability:
    capability = ToolCapability(name=name)
    resolved_path = None
    if explicit_path:
        candidate = Path(explicit_path).expanduser().resolve()
        if candidate.exists():
            resolved_path = str(candidate)
        else:
            capability.reason = f"explicit path not found: {candidate}"
            return capability
    else:
        for candidate_name in candidates:
            found = shutil.which(candidate_name)
            if found:
                resolved_path = found
                break

    if not resolved_path:
        capability.reason = "not found on PATH"
        return capability

    capability.available = True
    capability.path = resolved_path
    try:
        completed = run_command([resolved_path, "--version"], timeout=10)
        version = first_line(completed.stdout or completed.stderr or "")
        if completed.returncode != 0 and not version:
            capability.available = False
            capability.reason = f"launch failed with exit code {completed.returncode}"
            return capability
        if version:
            capability.version = version
    except Exception as exc:
        capability.available = False
        capability.reason = f"version probe failed: {exc}"
    return capability


def probe_dbghelp() -> ToolCapability:
    capability = ToolCapability(name="dbghelp")
    if not is_windows():
        capability.reason = "Windows-only"
        return capability
    try:
        ctypes.windll.dbghelp
    except Exception as exc:
        capability.reason = str(exc)
        return capability
    capability.available = True
    capability.path = "dbghelp.dll"
    capability.version = "system"
    return capability


def probe_procdump(workspace: WorkspacePaths, explicit_path: Optional[str]) -> ToolCapability:
    capability = ToolCapability(name="procdump")
    try:
        path = resolve_procdump_path(explicit_path, workspace, allow_download=False)
    except Exception as exc:
        capability.reason = str(exc)
        return capability
    capability.available = True
    capability.path = str(path)
    capability.version = path.name
    return capability


def probe_capabilities(
    workspace: WorkspacePaths,
    options: AnalysisOptions,
    procdump_path: Optional[str] = None,
) -> CapabilityReport:
    capabilities = CapabilityReport(
        python_version=sys.version.split()[0],
        minidump_available=MinidumpFile is not None,
        minidump_error=str(MINIDUMP_IMPORT_ERROR) if MINIDUMP_IMPORT_ERROR else None,
        backend_requested=options.backend,
    )
    capabilities.procdump = probe_procdump(workspace, procdump_path)
    capabilities.dbghelp = probe_dbghelp()
    if options.no_llvm:
        disabled_reason = "disabled by --no-llvm"
        capabilities.llvm_symbolizer = ToolCapability(name="llvm-symbolizer", reason=disabled_reason)
        capabilities.llvm_pdbutil = ToolCapability(name="llvm-pdbutil", reason=disabled_reason)
        capabilities.lldb = ToolCapability(name="lldb", reason=disabled_reason)
    else:
        capabilities.llvm_symbolizer = probe_external_tool(
            "llvm-symbolizer",
            options.llvm_symbolizer,
            ["llvm-symbolizer.exe", "llvm-symbolizer"],
        )
        capabilities.llvm_pdbutil = probe_external_tool(
            "llvm-pdbutil",
            options.llvm_pdbutil,
            ["llvm-pdbutil.exe", "llvm-pdbutil"],
        )
        capabilities.lldb = probe_external_tool(
            "lldb",
            options.lldb,
            ["lldb.exe", "lldb"],
        )
    selected, reason = select_backend(options.backend, capabilities, no_llvm=options.no_llvm)
    capabilities.backend_selected = selected
    capabilities.backend_reason = reason
    return capabilities


def select_backend(requested: str, capabilities: CapabilityReport, no_llvm: bool = False) -> tuple[str, str]:
    llvm_available = any(
        tool.available
        for tool in (capabilities.llvm_symbolizer, capabilities.llvm_pdbutil, capabilities.lldb)
    )
    dbghelp_available = capabilities.dbghelp.available
    if requested == "auto":
        if is_windows():
            if dbghelp_available:
                if llvm_available and not no_llvm:
                    return "hybrid", "Windows defaulted to hybrid because DbgHelp and LLVM tooling are available."
                return "hybrid", "Windows defaulted to hybrid; LLVM tooling is missing so DbgHelp will provide the baseline."
            if llvm_available and not no_llvm:
                return "llvm", "Windows auto fell back to LLVM because DbgHelp is unavailable."
            return "hybrid", "Windows defaulted to hybrid, but no symbol backends were detected; raw minidump evidence only."
        if llvm_available and not no_llvm:
            return "llvm", "Non-Windows auto selected LLVM tooling."
        if dbghelp_available:
            return "dbghelp", "Non-Windows auto selected DbgHelp-compatible baseline."
        return "llvm", "No preferred backend was fully available; LLVM mode will emit degraded raw evidence."

    if requested == "hybrid":
        return "hybrid", "Hybrid backend explicitly requested."
    if requested == "llvm":
        if no_llvm:
            return "llvm", "LLVM backend explicitly requested, but LLVM tooling was disabled."
        return "llvm", "LLVM backend explicitly requested."
    return "dbghelp", "DbgHelp backend explicitly requested."


def module_pdb_path(module) -> Optional[str]:
    for attribute_name in ("cv_record", "CvRecord", "CodeViewRecord"):
        record = getattr(module, attribute_name, None)
        if record is None:
            continue
        for field_name in ("pdb_file_name", "PdbFileName", "filename", "Filename"):
            value = getattr(record, field_name, None)
            if value:
                return str(value)
    image_path = getattr(module, "name", None)
    if image_path:
        candidate = Path(image_path).with_suffix(".pdb")
        if candidate.exists():
            return str(candidate)
    return None


def build_module_records(minidump) -> list[ModuleInfo]:
    records = []
    for module in getattr(getattr(minidump, "modules", None), "modules", []):
        image_path = getattr(module, "name", None)
        pdb_path = module_pdb_path(module)
        warnings = []
        symbol_quality = "matched"
        if not pdb_path:
            symbol_quality = "missing-pdb"
            warnings.append("No matching PDB path was discovered for this module.")
        records.append(
            ModuleInfo(
                name=Path(image_path).name if image_path else f"module_{len(records)}",
                base_address=int(getattr(module, "baseaddress", 0) or 0),
                size=int(getattr(module, "size", 0) or 0),
                image_path=str(image_path) if image_path else None,
                pdb_path=pdb_path,
                symbol_quality=symbol_quality,
                warnings=warnings,
            )
        )
    return records


def find_module_for_address(address: int, modules: list[ModuleInfo]) -> Optional[ModuleInfo]:
    for module in modules:
        start = module.base_address
        end = module.base_address + module.size
        if start <= address < end:
            return module
    return None


def read_exception_metadata(minidump, dump_path: Path, target_exe: Optional[Path]) -> ExceptionInfo:
    exception = ExceptionInfo(dump_type="full-memory" if getattr(minidump, "memory_segments_64", None) else "minidump")
    exception.process_path = str(target_exe) if target_exe else None
    try:
        timestamp_value = getattr(getattr(minidump, "header", None), "TimeDateStamp", None)
        if timestamp_value:
            exception.dump_timestamp = datetime.fromtimestamp(int(timestamp_value), tz=UTC).isoformat()
    except Exception:
        pass
    sysinfo = getattr(minidump, "sysinfo", None)
    architecture_value = getattr(sysinfo, "ProcessorArchitecture", None)
    if architecture_value is not None:
        exception.architecture = PROCESSOR_ARCH_NAMES.get(int(architecture_value), str(architecture_value))
    stream = getattr(minidump, "exception", None)
    if stream is None or not getattr(stream, "exception_records", None):
        return exception
    record = stream.exception_records[0]
    exception.code = int(getattr(record, "ExceptionCode", 0) or 0)
    exception.code_name = EXCEPTION_CODE_NAMES.get(exception.code, "Unknown Exception")
    exception.flags = int(getattr(record, "ExceptionFlags", 0) or 0)
    exception.fault_address = int(getattr(record, "ExceptionAddress", 0) or 0)
    parameters = getattr(record, "ExceptionInformation", None) or getattr(record, "exception_information", None) or []
    exception.parameters = [hex(int(value)) for value in parameters]
    if exception.code == 0xC0000005 and len(parameters) >= 2:
        access_kind = int(parameters[0])
        exception.access_operation = {0: "read", 1: "write", 8: "execute"}.get(access_kind, f"unknown({access_kind})")
        exception.access_address = int(parameters[1])
    command_line = getattr(getattr(minidump, "misc_info", None), "CommandLine", None)
    if command_line:
        exception.command_line = str(command_line)
    if not exception.process_path:
        exception.process_path = str(dump_path)
    return exception


def normalize_symbol_info(symbol_info: Optional[dict], address: int, modules: list[ModuleInfo], backend: str) -> dict:
    module = find_module_for_address(address, modules)
    normalized = {
        "name": None,
        "file": None,
        "line": None,
        "column": None,
        "displacement": None,
        "module": module.name if module else None,
        "backend": backend,
    }
    if symbol_info:
        normalized["name"] = symbol_info.get("name") or symbol_info.get("function")
        normalized["file"] = symbol_info.get("file") or symbol_info.get("source_file")
        normalized["line"] = symbol_info.get("line")
        normalized["column"] = symbol_info.get("column")
        normalized["displacement"] = symbol_info.get("displacement")
        normalized["module"] = symbol_info.get("module") or normalized["module"]
    return normalized


def build_source_context(source_file: Optional[str], line: Optional[int], context_lines: int) -> SourceContext:
    if not source_file or not line:
        return SourceContext(file=source_file, line=line)
    candidates = [Path(source_file), repo_root() / source_file, repo_root() / "build" / source_file]
    resolved = next((candidate for candidate in candidates if candidate.exists()), None)
    if resolved is None:
        return SourceContext(file=source_file, line=line)
    content = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(line - context_lines - 1, 0)
    end = min(line + context_lines, len(content))
    lines = [f"{index + 1}: {content[index]}" for index in range(start, end)]
    return SourceContext(file=str(resolved), line=line, lines=lines)


def build_frame(
    address: int,
    index: int,
    thread_id: Optional[int],
    symbol_info: Optional[dict],
    modules: list[ModuleInfo],
    backend: str,
    source_context_lines: int,
    inline: bool = False,
) -> FrameInfo:
    normalized = normalize_symbol_info(symbol_info, address, modules, backend)
    display = format_symbol(normalized, address)
    frame = FrameInfo(
        address=address,
        display=display,
        index=index,
        thread_id=thread_id,
        function=normalized["name"],
        module=normalized["module"],
        source_file=normalized["file"],
        line=normalized["line"],
        column=normalized["column"],
        displacement=normalized["displacement"],
        backend=backend,
        confidence="high" if normalized["file"] and normalized["line"] else ("medium" if normalized["name"] else "raw"),
        inline=inline,
    )
    frame.source_context = build_source_context(frame.source_file, frame.line, source_context_lines)
    return frame


def reconstruct_stack(
    minidump,
    handle,
    rsp: int,
    resolver: Callable[[int], Optional[dict]],
) -> list[FrameInfo]:
    frames = []
    seen = set()
    for segment in iter_memory_segments(minidump):
        start = int(segment.start_virtual_address)
        end = start + int(segment.size)
        if not (start <= rsp < end):
            continue
        read_size = min(STACK_SCAN_BYTES, end - rsp)
        raw = segment.read(rsp, read_size, handle)
        for offset in range(0, len(raw), 8):
            if offset + 8 > len(raw):
                continue
            pointer = struct.unpack_from("<Q", raw, offset)[0]
            symbol_info = resolver(pointer)
            if not symbol_info:
                continue
            display = format_symbol(symbol_info, pointer)
            if display in seen:
                continue
            seen.add(display)
            frames.append(FrameInfo(address=pointer, display=display))
        break
    return frames


class DbgHelpSession:
    def __init__(self, symbol_path: str, verbose: bool = False):
        self.symbol_path = symbol_path
        self.verbose = verbose
        self.available = is_windows()
        self.warnings: list[str] = []
        self.dbghelp = None
        self.h_process = ctypes.c_void_p(0x1234)
        self._enum_callback = None
        if not self.available:
            self.warnings.append("DbgHelp is only available on Windows; symbol resolution disabled.")
            return
        self.dbghelp = ctypes.windll.dbghelp
        self._configure_dbghelp()
        os.environ["_NT_SYMBOL_PATH"] = symbol_path
        options = SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES | SYMOPT_INCLUDE_32BIT_MODULES
        self.dbghelp.SymSetOptions(options)
        if not self.dbghelp.SymInitialize(self.h_process, None, False):
            self.warnings.append("SymInitialize failed; symbol resolution will be limited.")

    def _configure_dbghelp(self) -> None:
        self.dbghelp.SymInitialize.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_bool]
        self.dbghelp.SymInitialize.restype = ctypes.c_bool
        self.dbghelp.SymCleanup.argtypes = [ctypes.c_void_p]
        self.dbghelp.SymCleanup.restype = ctypes.c_bool
        self.dbghelp.SymSetOptions.argtypes = [ctypes.c_ulong]
        self.dbghelp.SymSetOptions.restype = ctypes.c_ulong
        self.dbghelp.SymLoadModuleEx.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_ulonglong,
            ctypes.c_ulong,
            ctypes.c_void_p,
            ctypes.c_ulong,
        ]
        self.dbghelp.SymLoadModuleEx.restype = ctypes.c_ulonglong
        self.dbghelp.SymFromAddr.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulonglong,
            ctypes.POINTER(ctypes.c_ulonglong),
            ctypes.POINTER(SYMBOL_INFO),
        ]
        self.dbghelp.SymFromAddr.restype = ctypes.c_bool
        self.dbghelp.SymGetLineFromAddr64.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulonglong,
            ctypes.POINTER(ctypes.c_ulong),
            ctypes.POINTER(IMAGEHLP_LINE64),
        ]
        self.dbghelp.SymGetLineFromAddr64.restype = ctypes.c_bool
        self.dbghelp.SymSetContext.argtypes = [ctypes.c_void_p, ctypes.POINTER(IMAGEHLP_STACK_FRAME), ctypes.c_void_p]
        self.dbghelp.SymSetContext.restype = ctypes.c_bool
        self.dbghelp.SymEnumSymbols.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulonglong,
            ctypes.c_char_p,
            PSYM_ENUMERATESYMBOLS_CALLBACK,
            ctypes.c_void_p,
        ]
        self.dbghelp.SymEnumSymbols.restype = ctypes.c_bool
        self.dbghelp.SymGetTypeInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.c_ulonglong,
            ctypes.c_ulong,
            ctypes.c_int,
            ctypes.c_void_p,
        ]
        self.dbghelp.SymGetTypeInfo.restype = ctypes.c_bool

    def cleanup(self) -> None:
        if self.dbghelp is not None:
            self.dbghelp.SymCleanup(self.h_process)

    def __del__(self):
        try:
            self.cleanup()
        except Exception:
            pass

    def load_module(self, path: str, base_addr: int, size: int) -> None:
        if self.dbghelp is None:
            return
        result = self.dbghelp.SymLoadModuleEx(
            self.h_process,
            None,
            path.encode(errors="replace"),
            None,
            ctypes.c_ulonglong(base_addr),
            ctypes.c_ulong(size),
            None,
            0,
        )
        if not result and self.verbose:
            self.warnings.append(f"Unable to load symbols for module: {path}")

    def resolve_symbol(self, address: int) -> Optional[dict]:
        if self.dbghelp is None:
            return None
        symbol = SYMBOL_INFO()
        symbol.SizeOfStruct = SYMBOL_INFO.Name.offset
        symbol.MaxNameLen = len(symbol.Name)
        displacement = ctypes.c_ulonglong(0)
        if not self.dbghelp.SymFromAddr(
            self.h_process,
            ctypes.c_ulonglong(address),
            ctypes.byref(displacement),
            ctypes.byref(symbol),
        ):
            return None
        line = IMAGEHLP_LINE64()
        line.SizeOfStruct = ctypes.sizeof(IMAGEHLP_LINE64)
        line_displacement = ctypes.c_ulong(0)
        result = {
            "name": symbol_name_from_info(symbol),
            "file": None,
            "line": None,
            "displacement": int(displacement.value),
        }
        if self.dbghelp.SymGetLineFromAddr64(
            self.h_process,
            ctypes.c_ulonglong(address),
            ctypes.byref(line_displacement),
            ctypes.byref(line),
        ):
            result["file"] = line.FileName.decode(errors="replace") if line.FileName else None
            result["line"] = int(line.LineNumber)
        return result

    def try_get_type_name(self, symbol: SYMBOL_INFO) -> Optional[str]:
        if self.dbghelp is None or not symbol.ModBase or not symbol.TypeIndex:
            return None
        type_name = ctypes.c_wchar_p()
        success = self.dbghelp.SymGetTypeInfo(
            self.h_process,
            ctypes.c_ulonglong(symbol.ModBase),
            ctypes.c_ulong(symbol.TypeIndex),
            TI_GET_SYMNAME,
            ctypes.byref(type_name),
        )
        if not success or not type_name.value:
            return None
        return type_name.value

    def enumerate_locals(
        self,
        frame_address: int,
        registers: dict[str, int],
        memory_reader: Callable[[int, int], Optional[bytes]],
    ) -> list[LocalVariable]:
        if self.dbghelp is None:
            return []

        stack_frame = IMAGEHLP_STACK_FRAME()
        stack_frame.InstructionOffset = frame_address
        stack_frame.FrameOffset = registers.get("rbp", 0)
        stack_frame.StackOffset = registers.get("rsp", 0)
        if not self.dbghelp.SymSetContext(self.h_process, ctypes.byref(stack_frame), None):
            self.warnings.append("SymSetContext failed; local variables unavailable.")
            return []

        collected: list[LocalVariable] = []
        seen = set()

        def callback(symbol_ptr, _symbol_size, _user_context):
            symbol = symbol_ptr.contents
            if not (symbol.Flags & (SYMFLAG_LOCAL | SYMFLAG_PARAMETER | SYMFLAG_REGREL | SYMFLAG_REGISTER)):
                return True
            name = symbol_name_from_info(symbol)
            if not name or name in seen:
                return True
            seen.add(name)
            collected.append(self._materialize_local(symbol, name, registers, memory_reader))
            return True

        self._enum_callback = PSYM_ENUMERATESYMBOLS_CALLBACK(callback)
        if not self.dbghelp.SymEnumSymbols(self.h_process, 0, None, self._enum_callback, None):
            self.warnings.append("SymEnumSymbols failed; local variable list may be incomplete.")
        return sorted(collected, key=lambda item: (item.kind, item.name.lower()))

    def _materialize_local(
        self,
        symbol: SYMBOL_INFO,
        name: str,
        registers: dict[str, int],
        memory_reader: Callable[[int, int], Optional[bytes]],
    ) -> LocalVariable:
        size = max(int(symbol.Size), 1)
        type_name = self.try_get_type_name(symbol)
        location = None
        kind = "argument" if (symbol.Flags & SYMFLAG_PARAMETER) else "local"

        if symbol.Flags & SYMFLAG_REGISTER:
            register_name = CV_REGISTER_NAMES.get(int(symbol.Register), f"reg:{symbol.Register}")
            location = register_name
            register_value = registers.get(register_name)
            if register_value is None:
                return LocalVariable(
                    name=name,
                    value=f"<register value unavailable{f' ({type_name})' if type_name else ''}>",
                    readable=False,
                    location=location,
                    type_name=type_name,
                    kind=kind,
                    backend="dbghelp",
                )
            raw = int(register_value).to_bytes(8, byteorder="little", signed=False)[:size]
            return LocalVariable(
                name=name,
                value=f"{format_typed_value(raw, type_name)}{f' [{type_name}]' if type_name else ''}",
                location=location,
                type_name=type_name,
                kind=kind,
                backend="dbghelp",
            )

        address = None
        if symbol.Flags & SYMFLAG_REGREL:
            register_name = CV_REGISTER_NAMES.get(int(symbol.Register))
            base_value = registers.get(register_name) if register_name else None
            location = f"{register_name or f'reg:{symbol.Register}'}+{ctypes.c_longlong(symbol.Address).value}"
            if base_value is not None:
                address = (base_value + ctypes.c_longlong(symbol.Address).value) & 0xFFFFFFFFFFFFFFFF
        elif symbol.Address:
            address = int(symbol.Address)
            location = hex(address)

        if address is None:
            return LocalVariable(
                name=name,
                value=f"<value unavailable{f' [{type_name}]' if type_name else ''}>",
                readable=False,
                location=location,
                type_name=type_name,
                kind=kind,
                backend="dbghelp",
            )

        raw = memory_reader(address, min(size, 32))
        if not raw:
            return LocalVariable(
                name=name,
                value=f"<memory unreadable at {hex(address)}{f' [{type_name}]' if type_name else ''}>",
                readable=False,
                location=hex(address),
                type_name=type_name,
                kind=kind,
                backend="dbghelp",
                warning="memory unreadable",
            )
        return LocalVariable(
            name=name,
            value=f"{format_typed_value(raw, type_name)}{f' [{type_name}]' if type_name else ''}",
            location=hex(address),
            type_name=type_name,
            kind=kind,
            backend="dbghelp",
        )


def parse_llvm_symbolizer_json_output(payload: str) -> list[dict]:
    stripped = payload.strip()
    if not stripped:
        return []
    items = []
    if stripped[0] in "[{":
        parsed = json.loads(stripped)
        if isinstance(parsed, list):
            items = parsed
        else:
            items = [parsed]
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            items.append(json.loads(line))

    normalized_frames = []
    for item in items:
        if not isinstance(item, dict):
            continue
        module_name = item.get("ModuleName") or item.get("module") or item.get("Module")
        address_value = item.get("Address") or item.get("address")
        raw_frames = item.get("Frames") or item.get("frames") or item.get("Symbol") or item.get("symbol") or []
        if isinstance(raw_frames, dict):
            raw_frames = [raw_frames]
        if not raw_frames:
            raw_frames = [item]
        for index, raw_frame in enumerate(raw_frames):
            if not isinstance(raw_frame, dict):
                continue
            normalized_frames.append(
                {
                    "address": parse_int_value(raw_frame.get("Address") or address_value),
                    "module": raw_frame.get("ModuleName") or raw_frame.get("module") or module_name,
                    "name": raw_frame.get("FunctionName")
                    or raw_frame.get("Function")
                    or raw_frame.get("function")
                    or raw_frame.get("Symbol")
                    or raw_frame.get("symbol"),
                    "file": raw_frame.get("FileName") or raw_frame.get("file") or raw_frame.get("File"),
                    "line": parse_int_value(raw_frame.get("Line") or raw_frame.get("LineNumber")),
                    "column": parse_int_value(raw_frame.get("Column") or raw_frame.get("ColumnNumber")),
                    "inline": bool(raw_frame.get("Inline", index > 0)),
                }
            )
    return normalized_frames


def parse_int_value(value) -> Optional[int]:
    if value is None or value == "":
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        value = value.strip()
        base = 16 if value.lower().startswith("0x") else 10
        try:
            return int(value, base)
        except ValueError:
            return None
    return None


def module_relative_address(address: int, module: Optional[ModuleInfo]) -> tuple[str, Optional[str]]:
    if module is None:
        return hex(address), None
    relative = max(address - module.base_address, 0)
    return hex(relative), module.image_path


def apply_llvm_symbolization(
    frames: list[FrameInfo],
    modules: list[ModuleInfo],
    capabilities: CapabilityReport,
    options: AnalysisOptions,
    warnings: list[str],
    status_emitter: Optional[StatusEmitter] = None,
) -> list[FrameInfo]:
    if not frames:
        return frames
    tool_path = capabilities.llvm_symbolizer.path
    if not tool_path or not capabilities.llvm_symbolizer.available:
        warnings.append("llvm-symbolizer is unavailable; inline/source symbolization is missing.")
        return frames

    symbolized_frames: list[FrameInfo] = []
    for frame in frames:
        module = find_module_for_address(frame.address, modules)
        relative_address, object_path = module_relative_address(frame.address, module)
        if object_path is None:
            symbolized_frames.append(frame)
            continue
        command = [
            tool_path,
            "--functions",
            "--inlines",
            "--output-style=JSON",
            "--pretty-print",
            f"--print-source-context-lines={options.source_context_lines}",
            f"--obj={object_path}",
        ]
        if is_windows():
            command.append("--dia")
        try:
            completed = safe_subprocess_run(
                command,
                input=relative_address + "\n",
                timeout=15,
            )
        except Exception as exc:
            warnings.append(f"llvm-symbolizer failed for {object_path}: {exc}")
            symbolized_frames.append(frame)
            continue
        if completed.returncode != 0 or not completed.stdout.strip():
            stderr = first_line(completed.stderr or "") or "no output"
            warnings.append(f"llvm-symbolizer could not resolve {object_path} @ {relative_address}: {stderr}")
            symbolized_frames.append(frame)
            continue

        normalized = parse_llvm_symbolizer_json_output(completed.stdout)
        if not normalized:
            symbolized_frames.append(frame)
            continue

        for inline_index, entry in enumerate(normalized):
            symbolized_frames.append(
                FrameInfo(
                    address=entry.get("address") or frame.address,
                    display=format_symbol(entry, entry.get("address") or frame.address),
                    index=frame.index + inline_index,
                    thread_id=frame.thread_id,
                    function=entry.get("name"),
                    module=entry.get("module") or frame.module,
                    source_file=entry.get("file"),
                    line=entry.get("line"),
                    column=entry.get("column"),
                    displacement=frame.displacement,
                    backend="llvm",
                    confidence="high" if entry.get("file") and entry.get("line") else "medium",
                    inline=bool(entry.get("inline")),
                    source_context=build_source_context(entry.get("file"), entry.get("line"), options.source_context_lines),
                    locals=list(frame.locals),
                    arguments=list(frame.arguments),
                )
            )
        if status_emitter and options.verbose_input:
            status_emitter.emit(
                "LLVM symbolization",
                "update",
                message=f"Resolved {object_path} @ {relative_address}",
                backend="llvm",
                tool="llvm-symbolizer",
            )

    for index, frame in enumerate(symbolized_frames):
        frame.index = index
    return symbolized_frames


def enrich_modules_with_pdbutil(
    modules: list[ModuleInfo],
    capabilities: CapabilityReport,
    warnings: list[str],
) -> None:
    tool_path = capabilities.llvm_pdbutil.path
    if not tool_path or not capabilities.llvm_pdbutil.available:
        return
    for module in modules:
        if not module.pdb_path:
            continue
        try:
            completed = run_command([tool_path, "dump", "-summary", module.pdb_path], timeout=15)
        except Exception as exc:
            module.warnings.append(f"llvm-pdbutil failed: {exc}")
            continue
        if completed.returncode != 0:
            detail = first_line(completed.stderr or completed.stdout or "") or "unknown failure"
            module.warnings.append(f"llvm-pdbutil could not inspect PDB: {detail}")
            continue
        module.backend = "llvm-pdbutil"
        module.symbol_quality = "pdb-validated"
        summary = first_line(completed.stdout)
        if summary:
            module.warnings.append(f"PDB inspected by llvm-pdbutil: {summary}")
    if not any(module.backend == "llvm-pdbutil" for module in modules):
        warnings.append("llvm-pdbutil did not enrich any module metadata.")


def parse_lldb_value_output(payload: str, default_kind: str, backend: str) -> list[LocalVariable]:
    results = []
    for line in payload.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("(") and "=" not in stripped:
            continue
        match = re.match(r"^(?:\((?P<type>[^)]+)\)\s+)?(?P<name>[\w:\.\->\[\]\"']+)\s*=\s*(?P<value>.+)$", stripped)
        if not match:
            continue
        results.append(
            LocalVariable(
                name=match.group("name"),
                value=match.group("value").strip(),
                type_name=match.group("type"),
                kind=default_kind,
                backend=backend,
            )
        )
    return results


def parse_lldb_eval_output(payload: str) -> list[EvaluationResult]:
    results = []
    for line in payload.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = re.match(r"^\((?P<type>[^)]+)\)\s+\$[0-9]+\s*=\s*(?P<value>.+)$", stripped)
        if match:
            results.append(
                EvaluationResult(
                    expression="<lldb-expression>",
                    value=match.group("value").strip(),
                    type_name=match.group("type"),
                    backend="lldb",
                )
            )
    return results


def parse_lldb_disassembly(payload: str) -> list[str]:
    instructions = []
    for line in payload.splitlines():
        stripped = line.rstrip()
        if not stripped:
            continue
        if re.match(r"^\s*0x[0-9a-fA-F]+", stripped):
            instructions.append(stripped.strip())
    return instructions


def run_lldb_batch(
    dump_path: Path,
    target_exe: Optional[Path],
    capabilities: CapabilityReport,
    commands: list[str],
) -> subprocess.CompletedProcess[str]:
    if not capabilities.lldb.path:
        raise FileNotFoundError("lldb is unavailable")
    lldb_command = [capabilities.lldb.path, "--batch"]
    target_command = f'target create --core "{dump_path}"'
    if target_exe is not None:
        target_command += f' "{target_exe}"'
    lldb_command.extend(["-o", target_command])
    for command in commands:
        lldb_command.extend(["-o", command])
    return safe_subprocess_run(lldb_command, timeout=30)


def selector_to_lldb_thread(selector: str, crash_thread: ThreadInfo) -> Optional[str]:
    if selector == "crash":
        return str(crash_thread.thread_id) if crash_thread.thread_id is not None else None
    if selector == "all":
        return None
    return selector


def selector_to_lldb_frame(selector: str) -> Optional[str]:
    if selector == "top":
        return "0"
    if selector == "all":
        return None
    return selector


def enrich_with_lldb(
    result: AnalysisResult,
    dump_path: Path,
    target_exe: Optional[Path],
    capabilities: CapabilityReport,
    options: AnalysisOptions,
    warnings: list[str],
) -> None:
    if not capabilities.lldb.available or not capabilities.lldb.path:
        if options.eval_expressions:
            warnings.append("LLDB is unavailable; explicit expression evaluation was skipped.")
        return
    commands = []
    thread_selector = selector_to_lldb_thread(options.thread_selector, result.crash_thread or ThreadInfo(None))
    frame_selector = selector_to_lldb_frame(options.frame_selector)
    if thread_selector:
        commands.append(f"thread select {thread_selector}")
    if frame_selector:
        commands.append(f"frame select {frame_selector}")
    if options.locals_scope != "none" or options.args_scope != "none":
        commands.append("frame variable")
    if options.disasm_instr > 0:
        commands.append(f"disassemble --pc --count {options.disasm_instr}")
    for expression in options.eval_expressions:
        commands.append(f"expression -- {expression}")
    if not commands:
        return
    try:
        completed = run_lldb_batch(dump_path, target_exe, capabilities, commands)
    except Exception as exc:
        warnings.append(f"LLDB postmortem inspection failed: {exc}")
        return
    if completed.returncode != 0:
        detail = first_line(completed.stderr or completed.stdout or "") or "unknown failure"
        warnings.append(f"LLDB postmortem inspection failed: {detail}")
        return

    payload = completed.stdout
    if options.locals_scope != "none" or options.args_scope != "none":
        values = parse_lldb_value_output(payload, default_kind="local", backend="lldb")
        if result.frames and values:
            locals_values = [item for item in values if item.kind == "local"]
            result.frames[0].locals.extend(locals_values)
            result.locals = [item for item in result.frames[0].locals if item.kind != "argument"]
    if options.disasm_instr > 0:
        instructions = parse_lldb_disassembly(payload)
        if instructions:
            result.disassembly.append(
                DisassemblySnippet(
                    label="RIP",
                    address=result.rip,
                    instructions=instructions[: options.disasm_instr],
                    backend="lldb",
                )
            )
    if options.eval_expressions:
        parsed = parse_lldb_eval_output(payload)
        queue = list(parsed)
        for expression in options.eval_expressions:
            match = queue.pop(0) if queue else None
            if match is None:
                result.evaluations.append(
                    EvaluationResult(
                        expression=expression,
                        value="<unavailable>",
                        readable=False,
                        backend="lldb",
                        warning="no LLDB result",
                    )
                )
            else:
                match.expression = expression
                match.thread = options.thread_selector
                match.frame = options.frame_selector
                result.evaluations.append(match)


def build_memory_snippet(minidump, handle, address: int, size: int, label: str, note: Optional[str] = None) -> Optional[MemorySnippet]:
    raw = read_memory(minidump, handle, address, size)
    if not raw:
        return None
    ascii_text = decode_char_bytes(raw[:DEFAULT_MAX_STRING_BYTES])
    utf16_text = decode_wchar_bytes(raw[:DEFAULT_MAX_STRING_BYTES])
    return MemorySnippet(
        label=label,
        address=address,
        size=len(raw),
        hex_bytes=raw.hex(),
        ascii_text=ascii_text,
        utf16_text=utf16_text,
        note=note,
    )


def collect_pointer_memory_snippets(
    items: Iterable[LocalVariable],
    minidump,
    handle,
    max_count: int = 4,
) -> list[MemorySnippet]:
    snippets = []
    for item in items:
        if len(snippets) >= max_count:
            break
        if not item.type_name or not normalize_type_name(item.type_name) or not normalize_type_name(item.type_name).endswith("*"):
            continue
        try:
            address = int(str(item.value).split()[0], 16)
        except Exception:
            continue
        snippet = build_memory_snippet(minidump, handle, address, DEFAULT_DISASM_BYTES, f"{item.name}*", note="pointer dereference preview")
        if snippet:
            snippets.append(snippet)
    return snippets


def normalize_frame_name(frame: FrameInfo) -> str:
    value = frame.function or frame.display or hex(frame.address)
    value = value.split("[", 1)[0].strip().lower()
    return re.sub(r"\+0x[0-9a-f]+$", "", value)


def build_fingerprint(exception: ExceptionInfo, frames: list[FrameInfo], crash_module: Optional[str]) -> FingerprintInfo:
    normalized_frames = [normalize_frame_name(frame) for frame in frames[:5]]
    key = "|".join(
        [
            hex(exception.code or 0),
            (crash_module or "unknown").lower(),
            *normalized_frames[:3],
        ]
    )
    signature = hashlib.sha1(key.encode("utf-8")).hexdigest()[:16]
    synopsis = None
    if normalized_frames:
        synopsis = f"{exception.code_name or 'Unknown exception'} in {crash_module or 'unknown module'} through {' -> '.join(normalized_frames[:3])}"
    return FingerprintInfo(signature=signature, key=key, normalized_frames=normalized_frames, synopsis=synopsis)


def default_synopsis(result: AnalysisResult) -> str:
    exception_name = result.exception.code_name if result.exception else "Unknown exception"
    crash_module = result.summary.crash_module or "unknown module"
    crash_location = result.summary.crash_location or result.crash
    evidence_gap_count = len(result.warnings)
    return (
        f"{exception_name} at {crash_location} in {crash_module}. "
        f"Recovered {len(result.frames)} frame(s), {len(result.locals)} local(s), "
        f"and {len(result.modules)} module(s); {evidence_gap_count} evidence gap(s) remain."
    )


def report_to_dict(result: AnalysisResult) -> dict:
    return {
        "summary": dataclass_to_jsonable(result.summary),
        "status": dataclass_to_jsonable(result.status),
        "exception": dataclass_to_jsonable(result.exception),
        "crash_thread": dataclass_to_jsonable(result.crash_thread),
        "threads": dataclass_to_jsonable(result.threads),
        "modules": dataclass_to_jsonable(result.modules),
        "evaluations": dataclass_to_jsonable(result.evaluations),
        "memory": dataclass_to_jsonable(result.memory),
        "disassembly": dataclass_to_jsonable(result.disassembly),
        "fingerprint": dataclass_to_jsonable(result.fingerprint),
        "warnings": list(result.warnings),
        "capabilities": dataclass_to_jsonable(result.capabilities),
    }


def emit_key_value(lines: list[str], label: str, value: Optional[str]) -> None:
    if value is None or value == "":
        return
    lines.append(f"  {label}: {value}")


def format_analysis_result(
    result: AnalysisResult,
    show_locals: bool = False,
    verbose: bool = False,
) -> str:
    include_verbose_output = verbose or (result.summary and result.summary.backend_selected == "hybrid")
    lines = ["Summary", "-------"]
    emit_key_value(lines, "Crash", result.summary.crash if result.summary else result.crash)
    emit_key_value(lines, "Dump", str(result.dump_path))
    emit_key_value(lines, "Backend requested", result.summary.backend_requested if result.summary else None)
    emit_key_value(lines, "Backend selected", result.summary.backend_selected if result.summary else result.backend)
    emit_key_value(lines, "Backend reason", result.summary.backend_reason if result.summary else None)
    emit_key_value(lines, "Synopsis", result.summary.synopsis if result.summary else None)

    lines.extend(["", "Status / backend decisions", "--------------------------"])
    if result.capabilities:
        emit_key_value(lines, "Python", result.capabilities.python_version)
        emit_key_value(lines, "DbgHelp", describe_tool_capability(result.capabilities.dbghelp))
        emit_key_value(lines, "llvm-symbolizer", describe_tool_capability(result.capabilities.llvm_symbolizer))
        emit_key_value(lines, "llvm-pdbutil", describe_tool_capability(result.capabilities.llvm_pdbutil))
        emit_key_value(lines, "lldb", describe_tool_capability(result.capabilities.lldb))
    if result.status:
        for event in result.status:
            message = event.message or ""
            duration = f" ({event.duration_ms}ms)" if event.duration_ms is not None else ""
            backend = f" backend={event.backend}" if event.backend else ""
            tool = f" tool={event.tool}" if event.tool else ""
            lines.append(f"  - {event.phase}: {event.state}{duration}{backend}{tool}{' - ' + message if message else ''}")
    else:
        lines.append("  <no status events recorded>")

    lines.extend(["", "Exception", "---------"])
    if result.exception:
        code_display = hex(result.exception.code) if result.exception.code is not None else None
        emit_key_value(lines, "Code", code_display)
        emit_key_value(lines, "Name", result.exception.code_name)
        emit_key_value(lines, "Flags", hex(result.exception.flags) if result.exception.flags is not None else None)
        emit_key_value(lines, "Fault address", hex(result.exception.fault_address) if result.exception.fault_address is not None else None)
        emit_key_value(lines, "Access", result.exception.access_operation)
        emit_key_value(lines, "Access address", hex(result.exception.access_address) if result.exception.access_address is not None else None)
        emit_key_value(lines, "Architecture", result.exception.architecture)
        emit_key_value(lines, "Process path", result.exception.process_path)
        emit_key_value(lines, "Command line", result.exception.command_line)
        emit_key_value(lines, "Dump timestamp", result.exception.dump_timestamp)
        emit_key_value(lines, "Dump type", result.exception.dump_type)
        if result.exception.parameters:
            lines.append(f"  Parameters: {', '.join(result.exception.parameters)}")
    else:
        lines.append("  <no exception record>")

    lines.extend(["", "Crash location", "--------------"])
    emit_key_value(lines, "RIP", hex(result.rip) if result.rip else None)
    emit_key_value(lines, "RSP", hex(result.rsp) if result.rsp else None)
    emit_key_value(lines, "Location", result.summary.crash_location if result.summary else result.crash)
    emit_key_value(lines, "Module", result.summary.crash_module if result.summary else None)
    emit_key_value(lines, "Function", result.summary.crash_function if result.summary else None)

    lines.extend(["", "Threads", "-------"])
    for thread in result.threads:
        marker = " (crash)" if thread.is_crash else ""
        lines.append(f"  Thread {thread.thread_id if thread.thread_id is not None else '?'}{marker}: {thread.stop_reason or 'unknown stop reason'}")
        if thread.registers:
            register_preview = ", ".join(f"{name}={hex(value)}" for name, value in sorted(thread.registers.items()))
            lines.append(f"    Registers: {register_preview}")
        if thread.frames:
            lines.append(f"    Top frame: {thread.frames[0].display}")

    lines.extend(["", "Stack traces", "------------"])
    if result.frames:
        for frame in result.frames:
            inline = " [inline]" if frame.inline else ""
            source = ""
            if frame.source_file and frame.line:
                source = f" [{Path(frame.source_file).name}:{frame.line}]"
            confidence = f" ({frame.backend}/{frame.confidence})"
            lines.append(f"  #{frame.index} {hex(frame.address)} {frame.function or frame.display}{source}{inline}{confidence}")
    else:
        lines.append("  <no stack frames reconstructed>")

    lines.extend(["", "Locals / arguments", "------------------"])
    if show_locals or include_verbose_output:
        frame = result.frames[0] if result.frames else None
        locals_values = frame.locals if frame else []
        args_values = frame.arguments if frame else []
        if locals_values:
            lines.append("  Locals:")
            for local in locals_values:
                suffix = f" @ {local.location}" if local.location else ""
                lines.append(f"    {local.name} = {local.value}{suffix}")
        else:
            lines.append("  Locals: <none>")
        if args_values:
            lines.append("  Arguments:")
            for argument in args_values:
                suffix = f" @ {argument.location}" if argument.location else ""
                lines.append(f"    {argument.name} = {argument.value}{suffix}")
        else:
            lines.append("  Arguments: <none>")
    else:
        lines.append("  <suppressed; use --verbose-output or --locals/--args>")

    lines.extend(["", "Explicit evaluations", "--------------------"])
    if result.evaluations:
        for evaluation in result.evaluations:
            warning = f" [{evaluation.warning}]" if evaluation.warning else ""
            lines.append(f"  {evaluation.expression} => {evaluation.value}{warning}")
    else:
        lines.append("  <no explicit evaluations>")

    lines.extend(["", "Modules / symbols", "-----------------"])
    if result.modules:
        for module in result.modules:
            lines.append(
                f"  {module.name} @ {hex(module.base_address)} size=0x{module.size:x} "
                f"backend={module.backend} quality={module.symbol_quality or 'unknown'}"
            )
            if module.image_path:
                lines.append(f"    image: {module.image_path}")
            if module.pdb_path:
                lines.append(f"    pdb: {module.pdb_path}")
            for warning in module.warnings:
                lines.append(f"    warning: {warning}")
    else:
        lines.append("  <no modules>")

    lines.extend(["", "Code / source / memory context", "----------------------------"])
    if result.frames and result.frames[0].source_context.lines:
        lines.append("  Source context:")
        for source_line in result.frames[0].source_context.lines:
            lines.append(f"    {source_line}")
    else:
        lines.append("  Source context: <unavailable>")
    if result.disassembly:
        lines.append("  Disassembly:")
        for snippet in result.disassembly:
            lines.append(f"    {snippet.label} @ {hex(snippet.address)} ({snippet.backend})")
            for instruction in snippet.instructions:
                lines.append(f"      {instruction}")
    else:
        lines.append("  Disassembly: <unavailable>")
    if result.memory:
        lines.append("  Memory:")
        for snippet in result.memory:
            lines.append(f"    {snippet.label} @ {hex(snippet.address)} size={snippet.size}")
            lines.append(f"      hex: {snippet.hex_bytes}")
            if snippet.ascii_text:
                lines.append(f"      ascii: {snippet.ascii_text}")
            if snippet.utf16_text:
                lines.append(f"      utf16: {snippet.utf16_text}")
            if snippet.note:
                lines.append(f"      note: {snippet.note}")
    else:
        lines.append("  Memory: <unavailable>")

    lines.extend(["", "Fingerprint", "-----------"])
    if result.fingerprint:
        emit_key_value(lines, "Signature", result.fingerprint.signature)
        emit_key_value(lines, "Key", result.fingerprint.key)
        emit_key_value(lines, "Synopsis", result.fingerprint.synopsis)
        if result.fingerprint.normalized_frames:
            lines.append(f"  Normalized frames: {', '.join(result.fingerprint.normalized_frames)}")
    else:
        lines.append("  <not generated>")

    lines.extend(["", "Warnings / missing evidence", "---------------------------"])
    if result.warnings:
        for warning in result.warnings:
            lines.append(f"  - {warning}")
    else:
        lines.append("  <none>")
    return "\n".join(lines)


def describe_tool_capability(capability: ToolCapability) -> str:
    if capability.available:
        version = f" ({capability.version})" if capability.version else ""
        path = f" [{capability.path}]" if capability.path else ""
        return f"available{version}{path}"
    return capability.reason or "unavailable"


def format_json_report(result: AnalysisResult) -> str:
    return json.dumps(report_to_dict(result), indent=2, sort_keys=True)


def apply_symbol_cache_override(workspace: WorkspacePaths, symbol_cache: Optional[str]) -> WorkspacePaths:
    if not symbol_cache:
        return workspace
    updated = WorkspacePaths(
        root=workspace.root,
        tools=workspace.tools,
        dumps=workspace.dumps,
        symbols=Path(symbol_cache).expanduser().resolve(),
        logs=workspace.logs,
    )
    updated.symbols.mkdir(parents=True, exist_ok=True)
    return updated


def collect_eval_expressions(eval_expressions: Optional[list[str]], eval_file: Optional[str]) -> list[str]:
    expressions = list(eval_expressions or [])
    if eval_file:
        file_path = Path(eval_file).expanduser().resolve()
        for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if stripped:
                expressions.append(stripped)
    return expressions


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VDBG: Headless crash analysis for Windows dumps")
    parser.add_argument("exe", nargs="?", help="Executable to run under ProcDump")
    parser.add_argument("args", nargs=argparse.REMAINDER, help="Arguments passed to the executable")
    parser.add_argument("--work-dir", default=str(default_workspace_root()), help="Workspace root (default: vdbg_temp)")
    parser.add_argument("--procdump", help="Path to an explicit ProcDump executable")
    parser.add_argument("--symbol-cache", help="Override the symbol cache directory")
    parser.add_argument("--symbol-path", help="Additional symbol path entries to append")
    parser.add_argument("--no-symbol-server", action="store_true", help="Disable Microsoft symbol server access")
    parser.add_argument("--analyze-dump", help="Analyze an existing dump instead of launching a target")
    parser.add_argument("--dump-only", action="store_true", help="Capture a dump and skip analysis")
    parser.add_argument("--keep-temp", action="store_true", help="Keep all temp artifacts in the workspace")
    parser.add_argument("--backend", choices=["auto", "dbghelp", "llvm", "hybrid"], default=DEFAULT_BACKEND)
    parser.add_argument("--llvm-symbolizer", help="Path to llvm-symbolizer")
    parser.add_argument("--llvm-pdbutil", help="Path to llvm-pdbutil")
    parser.add_argument("--lldb", help="Path to lldb")
    parser.add_argument("--no-llvm", action="store_true", help="Disable LLVM augmentation even if tools are present")
    parser.add_argument("--locals", nargs="?", const="crash", default=DEFAULT_LOCALS_SCOPE, choices=["none", "crash", "thread", "all"])
    parser.add_argument("--args", dest="args_scope", nargs="?", const="crash", default=DEFAULT_ARGS_SCOPE, choices=["none", "crash", "thread", "all"])
    parser.add_argument("--thread", default=DEFAULT_THREAD_SELECTOR, help="Thread selector for evaluation: crash, all, or an LLDB thread id")
    parser.add_argument("--frame", default=DEFAULT_FRAME_SELECTOR, help="Frame selector for evaluation: top, all, or a numeric frame index")
    parser.add_argument("--eval", dest="eval_expressions", action="append", help="Explicit expression to evaluate")
    parser.add_argument("--eval-file", help="File containing one expression per line")
    parser.add_argument("--report-format", choices=["text", "json", "both"], default=DEFAULT_REPORT_FORMAT)
    parser.add_argument("--output", help="Write the text report to this path")
    parser.add_argument("--json-out", help="Write the JSON report to this path")
    parser.add_argument("--status-format", choices=["text", "jsonl"], default=DEFAULT_STATUS_FORMAT)
    parser.add_argument("--status-file", help="Write progress events to this path")
    parser.add_argument("--source-context-lines", type=int, default=DEFAULT_SOURCE_CONTEXT_LINES)
    parser.add_argument("--disasm-instr", type=int, default=DEFAULT_DISASM_INSTR)
    parser.add_argument("--disasm-bytes", type=int, default=DEFAULT_DISASM_BYTES)
    parser.add_argument("--max-string-bytes", type=int, default=DEFAULT_MAX_STRING_BYTES)
    parser.add_argument("--max-array-items", type=int, default=DEFAULT_MAX_ARRAY_ITEMS)
    parser.add_argument("--max-deref-depth", type=int, default=DEFAULT_MAX_DEREF_DEPTH)
    parser.add_argument("--max-children", type=int, default=DEFAULT_MAX_CHILDREN)
    parser.add_argument("--verbose-input", action="store_true", help="Print backend/tool workflow diagnostics")
    parser.add_argument("--verbose-output", action="store_true", help="Print fuller crash evidence sections")
    parser.add_argument("--verbose", action="store_true", help="Enable both --verbose-input and --verbose-output")
    parser.add_argument("--quiet", action="store_true", help="Suppress status chatter but keep final reports and errors")
    return parser


def options_to_analysis_options(options: argparse.Namespace) -> AnalysisOptions:
    if options.verbose:
        options.verbose_input = True
        options.verbose_output = True
    return AnalysisOptions(
        backend=options.backend,
        no_llvm=options.no_llvm,
        llvm_symbolizer=options.llvm_symbolizer,
        llvm_pdbutil=options.llvm_pdbutil,
        lldb=options.lldb,
        use_symbol_server=not options.no_symbol_server,
        extra_symbol_path=options.symbol_path,
        locals_scope=options.locals,
        args_scope=options.args_scope,
        thread_selector=options.thread,
        frame_selector=options.frame,
        eval_expressions=collect_eval_expressions(options.eval_expressions, options.eval_file),
        source_context_lines=max(options.source_context_lines, 0),
        disasm_instr=max(options.disasm_instr, 0),
        disasm_bytes=max(options.disasm_bytes, 0),
        max_string_bytes=max(options.max_string_bytes, 1),
        max_array_items=max(options.max_array_items, 1),
        max_deref_depth=max(options.max_deref_depth, 0),
        max_children=max(options.max_children, 1),
        verbose_input=options.verbose_input,
        verbose_output=options.verbose_output,
        report_format=options.report_format,
        output=options.output,
        json_out=options.json_out,
    )


def default_report_paths(workspace: WorkspacePaths, dump_path: Path, options: AnalysisOptions) -> tuple[Optional[Path], Optional[Path]]:
    base_name = f"{dump_path.stem}_{timestamp()}"
    text_path = Path(options.output).expanduser().resolve() if options.output else None
    json_path = Path(options.json_out).expanduser().resolve() if options.json_out else None
    if options.report_format in {"text", "both"} and text_path is None:
        text_path = workspace.logs / f"{base_name}.report.txt"
    if options.report_format in {"json", "both"} and json_path is None:
        json_path = workspace.logs / f"{base_name}.report.json"
    return text_path, json_path


def write_report_outputs(result: AnalysisResult, workspace: WorkspacePaths, options: AnalysisOptions) -> tuple[Optional[Path], Optional[Path], str, str]:
    text_report = format_analysis_result(result, show_locals=options.locals_scope != "none", verbose=options.verbose_output)
    json_report = format_json_report(result)
    text_path, json_path = default_report_paths(workspace, result.dump_path, options)
    if text_path is not None:
        text_path.parent.mkdir(parents=True, exist_ok=True)
        text_path.write_text(text_report, encoding="utf-8")
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json_report, encoding="utf-8")
    return text_path, json_path, text_report, json_report


def analyze_dump(
    dump_path: Path | str,
    workspace: WorkspacePaths,
    target_exe: Optional[Path] = None,
    enable_locals: bool = False,
    use_symbol_server: bool = True,
    extra_symbol_path: Optional[str] = None,
    verbose: bool = False,
    analysis_options: Optional[AnalysisOptions] = None,
    capabilities: Optional[CapabilityReport] = None,
    status_emitter: Optional[StatusEmitter] = None,
) -> AnalysisResult:
    ensure_minidump_available()
    dump_path = Path(dump_path).resolve()
    options = analysis_options or AnalysisOptions(
        backend=DEFAULT_BACKEND,
        use_symbol_server=use_symbol_server,
        extra_symbol_path=extra_symbol_path,
        locals_scope="crash" if enable_locals else "none",
        verbose_input=verbose,
        verbose_output=verbose,
    )
    if capabilities is None:
        capabilities = probe_capabilities(workspace, options)
    warnings: list[str] = []
    if not options.use_symbol_server:
        warnings.append("Microsoft symbol server disabled for this run.")
    local_dirs = build_local_symbol_dirs(target_exe=target_exe)
    symbol_path = build_symbol_path(
        workspace.symbols,
        local_dirs,
        use_symbol_server=options.use_symbol_server,
        extra_symbol_path=options.extra_symbol_path,
    )
    dbghelp = DbgHelpSession(symbol_path, verbose=options.verbose_input)
    warnings.extend(dbghelp.warnings)

    with (status_emitter.phase("dump parse", backend=capabilities.backend_selected) if status_emitter else nullcontext()):
        with dump_path.open("rb") as handle:
            minidump = MinidumpFile.parse(str(dump_path))
            modules = build_module_records(minidump)
            crash_exception = read_exception_metadata(minidump, dump_path, target_exe)

            if status_emitter:
                with status_emitter.phase("module load", backend=capabilities.backend_selected, tool="dbghelp") as phase:
                    for module in getattr(getattr(minidump, "modules", None), "modules", []):
                        dbghelp.load_module(module.name, module.baseaddress, module.size)
                    phase.update(message=f"loaded {len(modules)} module(s)")
            else:
                for module in getattr(getattr(minidump, "modules", None), "modules", []):
                    dbghelp.load_module(module.name, module.baseaddress, module.size)

            registers = read_exception_context(minidump, handle)
            crash_thread_id = getattr(getattr(minidump, "exception", None), "ThreadId", None)
            crash_symbol = None
            base_frames: list[FrameInfo] = []
            if capabilities.backend_selected in {"dbghelp", "hybrid"}:
                if status_emitter:
                    with status_emitter.phase("DbgHelp analysis", backend="dbghelp", tool="dbghelp"):
                        crash_symbol = dbghelp.resolve_symbol(registers["rip"])
                        reconstructed = reconstruct_stack(minidump, handle, registers["rsp"], dbghelp.resolve_symbol)
                else:
                    crash_symbol = dbghelp.resolve_symbol(registers["rip"])
                    reconstructed = reconstruct_stack(minidump, handle, registers["rsp"], dbghelp.resolve_symbol)
                base_frames = [
                    build_frame(
                        registers["rip"],
                        index=0,
                        thread_id=crash_thread_id,
                        symbol_info=crash_symbol,
                        modules=modules,
                        backend="dbghelp",
                        source_context_lines=options.source_context_lines,
                    )
                ]
                for frame_index, frame in enumerate(reconstructed, start=1):
                    symbol_info = dbghelp.resolve_symbol(frame.address)
                    base_frames.append(
                        build_frame(
                            frame.address,
                            index=frame_index,
                            thread_id=crash_thread_id,
                            symbol_info=symbol_info,
                            modules=modules,
                            backend="dbghelp",
                            source_context_lines=options.source_context_lines,
                        )
                    )
            else:
                base_frames = [FrameInfo(address=registers["rip"], display=hex(registers["rip"]), index=0, thread_id=crash_thread_id)]

            if base_frames and options.locals_scope != "none" and capabilities.backend_selected in {"dbghelp", "hybrid"}:
                local_values = dbghelp.enumerate_locals(
                    registers["rip"],
                    registers,
                    lambda address, size: read_memory(minidump, handle, address, size),
                )
                if local_values:
                    base_frames[0].locals = [item for item in local_values if item.kind != "argument"]
                    base_frames[0].arguments = [item for item in local_values if item.kind == "argument"]
                else:
                    warnings.append("No local variables were recovered for the crashing frame.")

            if capabilities.backend_selected in {"llvm", "hybrid"}:
                if status_emitter:
                    with status_emitter.phase("LLVM symbolization", backend="llvm", tool="llvm-symbolizer") as phase:
                        base_frames = apply_llvm_symbolization(base_frames, modules, capabilities, options, warnings, status_emitter)
                        phase.update(degraded=not capabilities.llvm_symbolizer.available)
                else:
                    base_frames = apply_llvm_symbolization(base_frames, modules, capabilities, options, warnings)
                enrich_modules_with_pdbutil(modules, capabilities, warnings)

            crash_thread = ThreadInfo(
                thread_id=int(crash_thread_id) if crash_thread_id is not None else None,
                is_crash=True,
                stop_reason=crash_exception.code_name or "exception",
                backend=capabilities.backend_selected,
                registers=registers,
                frames=base_frames,
            )
            threads = [crash_thread]
            thread_stream = getattr(getattr(minidump, "threads", None), "threads", None) or []
            for thread in thread_stream:
                thread_id = int(getattr(thread, "ThreadId", 0) or 0)
                if crash_thread.thread_id is not None and thread_id == crash_thread.thread_id:
                    continue
                threads.append(
                    ThreadInfo(
                        thread_id=thread_id,
                        is_crash=False,
                        stop_reason="not crashing thread",
                        backend="minidump",
                    )
                )

            memory_snippets = []
            rip_memory = build_memory_snippet(minidump, handle, registers["rip"], options.disasm_bytes, "RIP", note="bytes at instruction pointer")
            if rip_memory:
                memory_snippets.append(rip_memory)
            rsp_memory = build_memory_snippet(minidump, handle, registers["rsp"], options.disasm_bytes, "RSP", note="stack bytes at stack pointer")
            if rsp_memory:
                memory_snippets.append(rsp_memory)
            pointer_memory = collect_pointer_memory_snippets(base_frames[0].locals if base_frames else [], minidump, handle)
            memory_snippets.extend(pointer_memory)

    crash_display = base_frames[0].display if base_frames else hex(registers["rip"])
    crash_module = base_frames[0].module if base_frames else None
    crash_function = base_frames[0].function if base_frames else None
    summary = SummaryInfo(
        crash=crash_display,
        backend_requested=capabilities.backend_requested,
        backend_selected=capabilities.backend_selected,
        backend_reason=capabilities.backend_reason,
        dump_path=str(dump_path),
        crash_module=crash_module,
        crash_function=crash_function,
        crash_location=crash_display,
    )
    result = AnalysisResult(
        dump_path=dump_path,
        crash=crash_display,
        rip=registers["rip"],
        rsp=registers["rsp"],
        frames=base_frames,
        locals=[item for item in (base_frames[0].locals if base_frames else []) if item.kind != "argument"],
        warnings=warnings,
        summary=summary,
        exception=crash_exception,
        crash_thread=crash_thread,
        threads=threads,
        modules=modules,
        memory=memory_snippets,
        capabilities=capabilities,
        backend=capabilities.backend_selected,
    )
    if status_emitter:
        result.status = list(status_emitter.events)
    if crash_symbol is None and capabilities.backend_selected in {"dbghelp", "hybrid"}:
        result.warnings.append("Crash address did not resolve to a symbol; using raw address output.")

    if status_emitter:
        with status_emitter.phase("LLDB evaluation", backend="llvm", tool="lldb") as phase:
            enrich_with_lldb(result, dump_path, target_exe, capabilities, options, result.warnings)
            phase.update(degraded=not capabilities.lldb.available)
    else:
        enrich_with_lldb(result, dump_path, target_exe, capabilities, options, result.warnings)

    result.fingerprint = build_fingerprint(result.exception or ExceptionInfo(), result.frames, result.summary.crash_module)
    result.summary.synopsis = default_synopsis(result)
    if result.frames and result.frames[0].source_context.lines:
        result.summary.crash_location = f"{result.frames[0].display}"
    return result


@contextmanager
def nullcontext():
    yield None


def run_capture_and_analysis(options: argparse.Namespace) -> int:
    analysis_options = options_to_analysis_options(options)
    workspace = apply_symbol_cache_override(ensure_workspace(options.work_dir), options.symbol_cache)
    status_emitter = StatusEmitter(
        quiet=options.quiet,
        status_format=options.status_format,
        status_file=options.status_file,
    )

    with status_emitter.phase("workspace setup", message=f"workspace={workspace.root}"):
        prune_workspace(workspace, options.keep_temp)

    capabilities = probe_capabilities(workspace, analysis_options, procdump_path=options.procdump)
    status_emitter.emit(
        "symbol backend selection",
        "end",
        message=capabilities.backend_reason,
        backend=capabilities.backend_selected,
    )

    if options.analyze_dump:
        try:
            result = analyze_dump(
                options.analyze_dump,
                workspace=workspace,
                target_exe=None,
                enable_locals=analysis_options.locals_scope != "none",
                use_symbol_server=analysis_options.use_symbol_server,
                extra_symbol_path=analysis_options.extra_symbol_path,
                verbose=analysis_options.verbose_input,
                analysis_options=analysis_options,
                capabilities=capabilities,
                status_emitter=status_emitter,
            )
        except Exception as exc:
            print(f"[-] Error: {exc}")
            return 1
        with status_emitter.phase("report generation", backend=capabilities.backend_selected):
            text_path, json_path, text_report, json_report = write_report_outputs(result, workspace, analysis_options)
        print_console_report(analysis_options, text_report, json_report, text_path, json_path)
        return 0

    if not options.exe:
        print("[-] Error: executable path is required unless --analyze-dump is used.")
        return 2

    try:
        with status_emitter.phase("ProcDump resolution", tool="procdump") as phase:
            target_exe = resolve_target_executable(options.exe)
            procdump_path = resolve_procdump_path(options.procdump, workspace)
            phase.update(message=f"{procdump_path}")
    except Exception as exc:
        print(f"[-] Error: {exc}")
        return 1

    with status_emitter.phase("dump capture", tool="procdump") as phase:
        dump_path, completed = capture_dump(procdump_path, target_exe, list(options.args), workspace)
        phase.update(message=f"exit={completed.returncode}", degraded=completed.returncode == 0 and dump_path is None)
    if analysis_options.verbose_input and not options.quiet:
        print(f"[*] ProcDump exit code: {completed.returncode}")
        print(f"[*] Dump workspace: {workspace.dumps}")
    if dump_path is None:
        print("[-] Error: ProcDump finished without producing a dump file.")
        return 1

    if options.dump_only:
        print(f"[*] Dump captured at {dump_path}")
        return 0

    try:
        result = analyze_dump(
            dump_path,
            workspace=workspace,
            target_exe=target_exe,
            enable_locals=analysis_options.locals_scope != "none",
            use_symbol_server=analysis_options.use_symbol_server,
            extra_symbol_path=analysis_options.extra_symbol_path,
            verbose=analysis_options.verbose_input,
            analysis_options=analysis_options,
            capabilities=capabilities,
            status_emitter=status_emitter,
        )
    except Exception as exc:
        print(f"[-] Error: {exc}")
        return 1

    with status_emitter.phase("report generation", backend=capabilities.backend_selected):
        text_path, json_path, text_report, json_report = write_report_outputs(result, workspace, analysis_options)
    print_console_report(analysis_options, text_report, json_report, text_path, json_path)
    return 0


def print_console_report(
    options: AnalysisOptions,
    text_report: str,
    json_report: str,
    text_path: Optional[Path],
    json_path: Optional[Path],
) -> None:
    if options.report_format in {"text", "both"}:
        print(text_report)
    if options.report_format == "json":
        print(json_report)
    if options.report_format == "both":
        if text_path:
            print(f"[*] Text report: {text_path}")
        if json_path:
            print(f"[*] JSON report: {json_path}")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_argument_parser()
    options = parser.parse_args(argv)
    return run_capture_and_analysis(options)


if __name__ == "__main__":
    sys.exit(main())
