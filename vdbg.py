import argparse
import ctypes
import os
import platform
import shutil
import struct
import subprocess
import sys
import urllib.request
import zipfile
from dataclasses import dataclass, field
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
class FrameInfo:
    address: int
    display: str


@dataclass
class LocalVariable:
    name: str
    value: str
    readable: bool = True
    location: Optional[str] = None


@dataclass
class AnalysisResult:
    dump_path: Path
    crash: str
    rip: int
    rsp: int
    frames: list[FrameInfo] = field(default_factory=list)
    locals: list[LocalVariable] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def is_windows() -> bool:
    return os.name == "nt"


def repo_root() -> Path:
    return Path(__file__).resolve().parent


def default_workspace_root() -> Path:
    return repo_root() / "vdbg_temp"


def timestamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%d_%H%M%S_%f")


def verbose_print(enabled: bool, message: str) -> None:
    if enabled:
        print(f"[*] {message}")


def dedupe_paths(paths: Iterable[Path | str]) -> list[str]:
    seen = set()
    unique = []
    for value in paths:
        if not value:
            continue
        normalized = str(Path(value).resolve()) if not str(value).startswith("srv*") else str(value)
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
    parts = []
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


def download_procdump_archive(archive_path: Path, verbose: bool = False) -> Path:
    verbose_print(verbose, f"Downloading ProcDump to {archive_path}")
    with urllib.request.urlopen(DEFAULT_PROCDUMP_URL) as response, archive_path.open("wb") as handle:
        handle.write(response.read())
    return archive_path


def extract_procdump_archive(archive_path: Path, tools_dir: Path, verbose: bool = False) -> Path:
    verbose_print(verbose, f"Extracting ProcDump from {archive_path}")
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
    verbose: bool = False,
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
        download_procdump_archive(archive_path, verbose=verbose)
    return extract_procdump_archive(archive_path, workspace.tools, verbose=verbose)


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
    verbose: bool = False,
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
    verbose_print(verbose, f"Executing under ProcDump: {' '.join(cmd)}")
    completed = subprocess.run(
        cmd,
        cwd=str(target_exe.parent),
        capture_output=True,
        text=True,
        check=False,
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
    if symbol_info.get("file") and symbol_info.get("line"):
        return f"{symbol_info['name']} [{Path(symbol_info['file']).name}:{symbol_info['line']}]"
    return symbol_info["name"]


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

    if lowered in {"float"} and length >= 4:
        return f"{struct.unpack('<f', raw[:4])[0]:.6g}"

    if lowered in {"double"} and length >= 8:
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
        return f"{value} (0x{int.from_bytes(raw[:length], byteorder='little', signed=False):x})"

    return format_scalar_value(raw)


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
        return sorted(collected, key=lambda item: item.name.lower())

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
                )
            raw = int(register_value).to_bytes(8, byteorder="little", signed=False)[:size]
            return LocalVariable(
                name=name,
                value=f"{format_typed_value(raw, type_name)}{f' [{type_name}]' if type_name else ''}",
                location=location,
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
            )

        raw = memory_reader(address, min(size, 32))
        if not raw:
            return LocalVariable(
                name=name,
                value=f"<memory unreadable at {hex(address)}{f' [{type_name}]' if type_name else ''}>",
                readable=False,
                location=hex(address),
            )
        return LocalVariable(
            name=name,
            value=f"{format_typed_value(raw, type_name)}{f' [{type_name}]' if type_name else ''}",
            location=hex(address),
        )


def analyze_dump(
    dump_path: Path | str,
    workspace: WorkspacePaths,
    target_exe: Optional[Path] = None,
    enable_locals: bool = False,
    use_symbol_server: bool = True,
    extra_symbol_path: Optional[str] = None,
    verbose: bool = False,
) -> AnalysisResult:
    ensure_minidump_available()
    dump_path = Path(dump_path).resolve()
    local_dirs = build_local_symbol_dirs(target_exe=target_exe)
    symbol_path = build_symbol_path(
        workspace.symbols,
        local_dirs,
        use_symbol_server=use_symbol_server,
        extra_symbol_path=extra_symbol_path,
    )
    verbose_print(verbose, f"Using symbol path: {symbol_path}")
    dbghelp = DbgHelpSession(symbol_path, verbose=verbose)
    if not use_symbol_server:
        dbghelp.warnings.append("Microsoft symbol server disabled for this run.")

    with dump_path.open("rb") as handle:
        minidump = MinidumpFile.parse(str(dump_path))
        for module in getattr(minidump.modules, "modules", []):
            dbghelp.load_module(module.name, module.baseaddress, module.size)

        registers = read_exception_context(minidump, handle)
        crash_symbol = dbghelp.resolve_symbol(registers["rip"])
        frames = reconstruct_stack(minidump, handle, registers["rsp"], dbghelp.resolve_symbol)
        local_values = []
        if enable_locals:
            local_values = dbghelp.enumerate_locals(
                registers["rip"],
                registers,
                lambda address, size: read_memory(minidump, handle, address, size),
            )

    crash_display = format_symbol(crash_symbol, registers["rip"])
    result = AnalysisResult(
        dump_path=dump_path,
        crash=crash_display,
        rip=registers["rip"],
        rsp=registers["rsp"],
        frames=frames,
        locals=local_values,
        warnings=list(dbghelp.warnings),
    )
    if crash_symbol is None:
        result.warnings.append("Crash address did not resolve to a symbol; using raw address output.")
    if enable_locals and not local_values:
        result.warnings.append("No local variables were recovered for the crashing frame.")
    return result


def format_analysis_result(result: AnalysisResult, show_locals: bool = False, verbose: bool = False) -> str:
    lines = [
        f"[*] Deep Analyzing {result.dump_path}...",
        "",
        f"[!] CRASH DETECTED: {result.crash}",
        f"    RIP: {hex(result.rip)}",
        f"    RSP: {hex(result.rsp)}",
        "",
        "--- STACK TRACE (RECONSTRUCTED) ---",
    ]
    if result.frames:
        for frame in result.frames:
            lines.append(f"  {hex(frame.address)}: {frame.display}")
    else:
        lines.append("  <no stack frames reconstructed>")

    if show_locals:
        lines.extend(["", "--- LOCALS ---"])
        if result.locals:
            for local in result.locals:
                suffix = f" @ {local.location}" if local.location else ""
                lines.append(f"  {local.name} = {local.value}{suffix}")
        else:
            lines.append("  <no locals recovered>")

    if verbose and result.warnings:
        lines.extend(["", "--- WARNINGS ---"])
        for warning in result.warnings:
            lines.append(f"  - {warning}")
    return "\n".join(lines)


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
    parser.add_argument("--locals", action="store_true", help="Attempt to print locals for the crashing frame")
    parser.add_argument("--keep-temp", action="store_true", help="Keep all temp artifacts in the workspace")
    parser.add_argument("--verbose", action="store_true", help="Print workspace and symbol diagnostics")
    return parser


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


def run_capture_and_analysis(options: argparse.Namespace) -> int:
    workspace = apply_symbol_cache_override(ensure_workspace(options.work_dir), options.symbol_cache)
    prune_workspace(workspace, options.keep_temp)
    verbose_print(options.verbose, f"Workspace root: {workspace.root}")

    if options.analyze_dump:
        try:
            result = analyze_dump(
                options.analyze_dump,
                workspace=workspace,
                target_exe=None,
                enable_locals=options.locals,
                use_symbol_server=not options.no_symbol_server,
                extra_symbol_path=options.symbol_path,
                verbose=options.verbose,
            )
        except Exception as exc:
            print(f"[-] Error: {exc}")
            return 1
        print(format_analysis_result(result, show_locals=options.locals, verbose=options.verbose))
        return 0

    if not options.exe:
        print("[-] Error: executable path is required unless --analyze-dump is used.")
        return 2

    try:
        target_exe = resolve_target_executable(options.exe)
        procdump_path = resolve_procdump_path(options.procdump, workspace, verbose=options.verbose)
    except Exception as exc:
        print(f"[-] Error: {exc}")
        return 1

    dump_path, completed = capture_dump(procdump_path, target_exe, list(options.args), workspace, verbose=options.verbose)
    if options.verbose:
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
            enable_locals=options.locals,
            use_symbol_server=not options.no_symbol_server,
            extra_symbol_path=options.symbol_path,
            verbose=options.verbose,
        )
    except Exception as exc:
        print(f"[-] Error: {exc}")
        return 1

    print(format_analysis_result(result, show_locals=options.locals, verbose=options.verbose))
    return 0


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_argument_parser()
    options = parser.parse_args(argv)
    return run_capture_and_analysis(options)


if __name__ == "__main__":
    sys.exit(main())
