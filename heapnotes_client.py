r"""
heapnotes_client.py - a complete client for the HeapNotes training lab.

This library handles everything about *talking* to HeapNotes, so you can
spend your time on the exploitation itself:

  * connecting to a HeapNotes target over TCP: every level binary is its
    own server (default 127.0.0.1:3133<level>), and every connection is a
    fresh process with a fresh heap
  * sending commands and parsing the replies into Python values
  * telling you clearly when the target crashes (with the NTSTATUS
    code explained) and when you have reached win()
  * packing/unpacking pointers and Note structs, hexdumps
  * looking up symbol offsets in the PDB (when your instructor ships it)
  * pausing so you can attach WinDbg / x64dbg at exactly the right moment
  * an interactive shell for exploring by hand

It does NOT do any exploitation for you. Deciding what to allocate,
free, leak and overwrite is your job.

Quick start
-----------
    from heapnotes_client import *

    # first, in another window:   bin\heapnotes_level1.exe
    hn = HeapNotes(level=1)          # 127.0.0.1:31331; or HeapNotes("10.0.0.5:31331")
    i = hn.new(32, "hello")          # -> 0
    hn.edit(i, b"Hello, heap!")
    print(hn.show(i))                # NoteView(title='hello', len=12, data=b'Hello, heap!')
    result = hn.trigger(f"show {i}") # use trigger() for the step that should win
    print(result)

Interactive shell:
    python heapnotes_client.py --level 1             # 127.0.0.1:31331
    python heapnotes_client.py 10.0.0.5:31333        # any host:port
"""
from __future__ import annotations

import argparse
import ctypes
import os
import queue
import re
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Sequence

__all__ = [
    "HeapNotes", "NoteView", "NoteEntry", "Outcome", "NoteStruct",
    "CommandError", "ProcessExited", "NotAvailable", "SymbolError",
    "Symbols", "p64", "u64", "p32", "u32", "hexdump", "describe_status",
    "NOTE_SIZE", "default_port", "find_exe",
]

PROMPT = b"heapnotes> "
WIN_MARKER = b"*** win() reached! ***"
SESSION_RE = re.compile(rb"\[heapnotes pid=(\d+) level=(\d+)\]\r?\n")
EXIT_RE = re.compile(rb"\r?\n?\[heapnotes exited code=(0x[0-9a-fA-F]+)\]\r?\n?")
BASE_PORT = 31330          # level N listens on BASE_PORT + N by default
BANNER_RE = re.compile(rb"HeapNotes v(\d+)\.0")

# Which commands exist in which level (used to give friendly errors).
LEVEL_COMMANDS = {
    1: {"new", "edit", "show", "delete", "feedback", "admin", "help", "quit"},
    2: {"new", "edit", "append", "show", "delete", "admin", "help", "quit"},
    3: {"new", "edit", "show", "delete", "link", "list", "admin", "help", "quit"},
}

MAX_TITLE = 15

# ---------------------------------------------------------------------------
# Packing helpers
# ---------------------------------------------------------------------------

def p64(v: int) -> bytes:
    """int -> 8 little-endian bytes (accepts negatives as two's complement)."""
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def u64(b: bytes) -> int:
    """Up to 8 little-endian bytes -> int (short input is zero-padded)."""
    return struct.unpack("<Q", bytes(b[:8]).ljust(8, b"\0"))[0]


def p32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def u32(b: bytes) -> int:
    return struct.unpack("<I", bytes(b[:4]).ljust(4, b"\0"))[0]


def hexdump(data: bytes, base: int = 0, width: int = 16, qwords: bool = True) -> str:
    """Classic hexdump. With qwords=True each row also shows two 64-bit values,
    which makes pointers easy to spot."""
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{c:02x}" for c in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        q = ""
        if qwords:
            q = "  " + " ".join(f"{u64(chunk[i:i+8]):#018x}" for i in range(0, len(chunk) - 7, 8))
        lines.append(f"{base + off:#06x}  {hx}  |{asc.ljust(width)}|{q}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# The Note structure, as laid out in memory by the target (x64, 48 bytes)
# ---------------------------------------------------------------------------
NOTE_SIZE = 48


@dataclass
class NoteStruct:
    """struct Note { print_fn print; char *data; size_t len; size_t cap; char title[16]; }"""
    print: int = 0     # +0x00
    data: int = 0      # +0x08
    len: int = 0       # +0x10
    cap: int = 0       # +0x18
    title: bytes = b""  # +0x20 (16 bytes)

    OFFSETS = {"print": 0x00, "data": 0x08, "len": 0x10, "cap": 0x18, "title": 0x20}

    def pack(self) -> bytes:
        t = self.title.encode() if isinstance(self.title, str) else self.title
        if len(t) > 16:
            raise ValueError("title field is 16 bytes")
        return struct.pack("<QQQQ16s", self.print, self.data, self.len, self.cap, t)

    @classmethod
    def unpack(cls, raw: bytes) -> "NoteStruct":
        if len(raw) < NOTE_SIZE:
            raise ValueError(f"need {NOTE_SIZE} bytes to decode a Note, got {len(raw)}")
        p, d, l, c, t = struct.unpack("<QQQQ16s", bytes(raw[:NOTE_SIZE]))
        return cls(p, d, l, c, t)

    def title_str(self) -> str:
        return self.title.split(b"\0", 1)[0].decode(errors="replace")

    def __str__(self) -> str:
        return (f"Note(print={self.print:#x}, data={self.data:#x}, len={self.len}, "
                f"cap={self.cap}, title={self.title_str()!r})")


# ---------------------------------------------------------------------------
# Results and errors
# ---------------------------------------------------------------------------
NTSTATUS = {
    0x00000000: "exited normally",
    0x80000003: "STATUS_BREAKPOINT (int3 / debugger break)",
    0xC0000005: "STATUS_ACCESS_VIOLATION (bad read/write/execute address)",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION (jumped into the middle of an instruction?)",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC0000374: "STATUS_HEAP_CORRUPTION (the heap manager detected damaged metadata)",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN / fail-fast (GS cookie, CFG, or __fastfail)",
    0xC0000602: "STATUS_FAIL_FAST_EXCEPTION",
}


def describe_status(code: Optional[int]) -> str:
    if code is None:
        return "unknown (process still running or not reported)"
    code &= 0xFFFFFFFF
    return f"{code:#010x} {NTSTATUS.get(code, '')}".rstrip()


@dataclass
class NoteView:
    """What 'show' printed for a note."""
    title: str
    len: int
    data: bytes

    def as_struct(self, offset: int = 0) -> NoteStruct:
        """Interpret data[offset:offset+48] as a Note struct."""
        return NoteStruct.unpack(self.data[offset:offset + NOTE_SIZE])

    def qword(self, offset: int) -> int:
        return u64(self.data[offset:offset + 8])

    def hexdump(self) -> str:
        return hexdump(self.data)


@dataclass
class NoteEntry:
    """One row of 'list' (level 3)."""
    index: int
    title: str
    len: int
    cap: int


@dataclass
class Outcome:
    """Result of trigger(): what happened when a command may end the process."""
    won: bool
    flag: Optional[str]
    exited: bool
    exit_code: Optional[int]
    output: str

    def __str__(self) -> str:
        if self.won:
            return f"[+] win() reached!  flag: {self.flag}"
        if self.exited:
            return f"[-] process died: {describe_status(self.exit_code)}"
        return "[-] process is still alive; win() was not reached.\n" + self.output


class CommandError(Exception):
    """The program answered 'error: ...'."""


class NotAvailable(Exception):
    """The command does not exist in this level."""


class ProcessExited(Exception):
    """The target went away while we were waiting for a reply."""

    def __init__(self, exit_code: Optional[int], output: str, won: bool, flag: Optional[str]):
        self.exit_code, self.output, self.won, self.flag = exit_code, output, won, flag
        if won:
            msg = f"win() reached! flag: {flag}"
        else:
            msg = f"target exited: {describe_status(exit_code)}"
            tail = output.strip().splitlines()[-5:]
            if tail:
                msg += "\n  last output:\n    " + "\n    ".join(tail)
        super().__init__(msg)


class Timeout(Exception):
    pass


# ---------------------------------------------------------------------------
# Transports: a background thread drains output into a buffer, so we never
# deadlock on full pipes and every read can have a timeout.
# ---------------------------------------------------------------------------
class _Tube:
    def __init__(self):
        self._buf = bytearray()
        self._cv = threading.Condition()
        self._eof = False
        self.exit_code: Optional[int] = None
        self.pid: Optional[int] = None

    # subclasses call these from their reader thread
    def _feed(self, data: bytes):
        with self._cv:
            self._buf += data
            self._cv.notify_all()

    def _set_eof(self):
        with self._cv:
            self._eof = True
            self._cv.notify_all()

    def recv_until(self, token: bytes, timeout: Optional[float]) -> bytes:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cv:
            while True:
                i = self._buf.find(token)
                if i >= 0:
                    out = bytes(self._buf[:i + len(token)])
                    del self._buf[:i + len(token)]
                    return out
                if self._eof:
                    out = bytes(self._buf)
                    self._buf.clear()
                    raise EOFError(out)
                left = None if deadline is None else deadline - time.monotonic()
                if left is not None and left <= 0:
                    raise Timeout(bytes(self._buf))
                self._cv.wait(left)

    def recv_all(self, timeout: Optional[float]) -> bytes:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._cv:
            while not self._eof:
                left = None if deadline is None else deadline - time.monotonic()
                if left is not None and left <= 0:
                    break
                self._cv.wait(left)
            out = bytes(self._buf)
            self._buf.clear()
            return out

    def send(self, data: bytes):
        raise NotImplementedError

    def close(self):
        raise NotImplementedError


class _NetTube(_Tube):
    """TCP connection to a HeapNotes target. Strips the target's two
    out-of-band status lines (session pid/level, and exit code)."""

    def __init__(self, host: str, port: int, timeout: float):
        super().__init__()
        self.level: Optional[int] = None
        try:
            self.sock = socket.create_connection((host, port), timeout=timeout)
        except ConnectionRefusedError:
            raise ConnectionRefusedError(
                f"nothing is listening on {host}:{port}. Start the target first, e.g.\n"
                f"    bin\\heapnotes_levelN.exe            (listens on 127.0.0.1:{BASE_PORT}+N)\n"
                f"or check the address your instructor gave you.") from None
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.settimeout(None)
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        while True:
            try:
                chunk = self.sock.recv(65536)
            except OSError:
                chunk = b""
            if not chunk:
                break
            self._feed(chunk)
        self._set_eof()

    def _feed(self, data: bytes):
        with self._cv:
            self._buf += data
            if self.pid is None:
                m = SESSION_RE.search(self._buf)
                if m:
                    self.pid, self.level = int(m.group(1)), int(m.group(2))
                    del self._buf[m.start():m.end()]
            m = EXIT_RE.search(self._buf)
            if m:
                self.exit_code = int(m.group(1), 16)
                del self._buf[m.start():m.end()]
            self._cv.notify_all()

    def send(self, data: bytes):
        try:
            self.sock.sendall(data)
        except OSError:
            pass  # target already gone; the read side will report it

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        # wait briefly for the target to finish so its exit code is reported
        self.recv_all(timeout=2)
        self.sock.close()


# ---------------------------------------------------------------------------
# Symbols from the PDB, via dbghelp.dll (ships with Windows)
# ---------------------------------------------------------------------------
class SymbolError(Exception):
    pass


class Symbols:
    r"""Look up function offsets (RVAs) in a HeapNotes binary using its PDB.

        syms = Symbols(r"bin\heapnotes_level2.exe")
        syms.rva("win")                               # offset of win() from the image base
        syms.rva("print_note") - syms.rva("win")      # distance between two functions

    Needs the .pdb next to the .exe. If your instructor removed PDBs, find
    the offsets with a disassembler instead.
    """

    class _SYMBOL_INFO(ctypes.Structure):
        _fields_ = [("SizeOfStruct", ctypes.c_ulong), ("TypeIndex", ctypes.c_ulong),
                    ("Reserved", ctypes.c_ulonglong * 2), ("Index", ctypes.c_ulong),
                    ("Size", ctypes.c_ulong), ("ModBase", ctypes.c_ulonglong),
                    ("Flags", ctypes.c_ulong), ("Value", ctypes.c_ulonglong),
                    ("Address", ctypes.c_ulonglong), ("Register", ctypes.c_ulong),
                    ("Scope", ctypes.c_ulong), ("Tag", ctypes.c_ulong),
                    ("NameLen", ctypes.c_ulong), ("MaxNameLen", ctypes.c_ulong),
                    ("Name", ctypes.c_char * 256)]

    _next_handle = 0x48E00

    def __init__(self, exe: str):
        if os.name != "nt":
            raise SymbolError("symbol lookup needs Windows (dbghelp.dll)")
        self.exe = os.path.abspath(exe)
        pdb = os.path.splitext(self.exe)[0] + ".pdb"
        if not os.path.isfile(pdb):
            raise SymbolError(f"no PDB found at {pdb}; use a disassembler to find offsets")
        self._dbg = ctypes.WinDLL("dbghelp")
        self._dbg.SymLoadModuleExW.restype = ctypes.c_ulonglong
        self._dbg.SymLoadModuleExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_wchar_p,
                                               ctypes.c_wchar_p, ctypes.c_ulonglong, ctypes.c_ulong,
                                               ctypes.c_void_p, ctypes.c_ulong]
        self._dbg.SymInitializeW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_bool]
        self._dbg.SymFromName.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
        self._dbg.SymCleanup.argtypes = [ctypes.c_void_p]
        Symbols._next_handle += 1
        self._h = ctypes.c_void_p(Symbols._next_handle)   # any unique value works
        self._dbg.SymSetOptions(0x2 | 0x40000)            # UNDNAME | FAIL_CRITICAL_ERRORS
        if not self._dbg.SymInitializeW(self._h, os.path.dirname(self.exe), False):
            raise SymbolError("SymInitialize failed")
        self._load_base = 0x10000000
        self._base = self._dbg.SymLoadModuleExW(self._h, None, self.exe, None,
                                                self._load_base, 0, None, 0)
        if not self._base:
            raise SymbolError("could not load module symbols")
        self._mod = os.path.splitext(os.path.basename(self.exe))[0]
        self._cache = {}

    def rva(self, name: str) -> int:
        """Offset of `name` from the start of the image."""
        if name not in self._cache:
            info = self._SYMBOL_INFO()
            info.SizeOfStruct = 88   # sizeof(SYMBOL_INFO) on x64, including Name[1]
            info.MaxNameLen = 255
            if not self._dbg.SymFromName(self._h, f"{self._mod}!{name}".encode(), ctypes.byref(info)):
                raise SymbolError(f"symbol {name!r} not found")
            self._cache[name] = info.Address - self._base
        return self._cache[name]

    def __getitem__(self, name: str) -> int:
        return self.rva(name)

    def close(self):
        self._dbg.SymCleanup(self._h)


# ---------------------------------------------------------------------------
# The client
# ---------------------------------------------------------------------------
def default_port(level: int) -> int:
    """The port a level listens on unless started with --port."""
    return BASE_PORT + level


def find_exe(level: int) -> str:
    """Path of the local bin\\heapnotes_level<N>.exe (for Symbols, disassemblers)."""
    name = f"heapnotes_level{level}.exe"
    here = os.path.dirname(os.path.abspath(__file__))
    for d in (os.path.join(os.getcwd(), "bin"), os.getcwd(), os.path.join(here, "bin"),
              os.path.join(here, "..", "bin")):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return os.path.abspath(p)
    raise FileNotFoundError(f"could not find {name}")


def _parse_target(target: Optional[str], host: Optional[str], port: Optional[int],
                  level: Optional[int]):
    if target:
        h, sep, p = target.rpartition(":")
        if sep and p.isdigit():
            host, port = h or host, int(p)
        else:
            host = target
    if port is None:
        if level is None:
            raise ValueError("give a level (to use its default port) or an explicit port")
        port = default_port(level)
    return host or "127.0.0.1", port


class HeapNotes:
    """A network session with one HeapNotes target.

    Each level binary is a TCP server, and every connection gets its own
    fresh process. Start the target, then connect:

    HeapNotes(level=2)                      127.0.0.1:31332 (level 2's default port)
    HeapNotes("10.0.0.5:31332")             an instructor-hosted target
    HeapNotes(level=2, host="10.0.0.5")     same, using the level's default port
    HeapNotes(host="127.0.0.1", port=4000)  a target started with --port 4000

    verbose: 0 = quiet, 1 = show each command (default), 2 = also show replies
    timeout: seconds to wait for each reply before raising Timeout
    """

    def __init__(self, target: Optional[str] = None, *, level: Optional[int] = None,
                 host: Optional[str] = None, port: Optional[int] = None,
                 remote: Optional[str] = None, verbose: int = 1, timeout: float = 10.0):
        self.verbose = verbose
        self.timeout = timeout
        self.transcript: List[str] = []
        self.flag: Optional[str] = None

        self.host, self.port = _parse_target(target or remote, host, port, level)
        self._t = _NetTube(self.host, self.port, timeout)
        self.banner = self._read_reply("(connect)")
        m = BANNER_RE.search(self.banner.encode())
        self.level = self._t.level or (int(m.group(1)) if m else level)
        self._log(1, f"[*] connected to {self.host}:{self.port}: level {self.level}, "
                     f"session pid {self.pid}")
        if level and self.level and level != self.level:
            self._t.close()
            raise ValueError(f"asked for level {level} but {self.host}:{self.port} "
                             f"is serving level {self.level}")

    @property
    def is_local(self) -> bool:
        """True when the target runs on this machine (so you can attach a debugger)."""
        return self.host in ("127.0.0.1", "localhost", "::1")

    @property
    def exe(self) -> Optional[str]:
        """Local copy of this level's binary, if one is found (e.g. for Symbols)."""
        try:
            return find_exe(self.level) if self.level else None
        except FileNotFoundError:
            return None

    # ---- context manager -------------------------------------------------
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---- properties ------------------------------------------------------
    @property
    def pid(self) -> Optional[int]:
        """Process id of this session's process (reported by the target)."""
        return self._t.pid

    @property
    def exit_code(self) -> Optional[int]:
        return self._t.exit_code

    # ---- logging ---------------------------------------------------------
    def _log(self, level: int, msg: str):
        if self.verbose >= level:
            print(msg, flush=True)

    # ---- low level -------------------------------------------------------
    def _died(self, partial: bytes) -> ProcessExited:
        rest = partial + self._t.recv_all(timeout=2)
        text = rest.decode(errors="replace")
        won, flag = self._check_win(rest)
        # give the reader thread a moment to collect the exit code
        for _ in range(20):
            if self._t.exit_code is not None:
                break
            time.sleep(0.05)
        return ProcessExited(self._t.exit_code, text, won, flag)

    def _check_win(self, data: bytes):
        if WIN_MARKER in data:
            after = data.split(WIN_MARKER, 1)[1].decode(errors="replace").strip().splitlines()
            self.flag = after[0].strip() if after else ""
            return True, self.flag
        return False, None

    def _read_reply(self, what: str) -> str:
        try:
            raw = self._t.recv_until(PROMPT, self.timeout)
        except EOFError as e:
            raise self._died(e.args[0]) from None
        except Timeout as e:
            raise Timeout(f"no prompt after {what!r} within {self.timeout}s; "
                          f"got so far: {e.args[0][-200:]!r}") from None
        text = raw[:-len(PROMPT)].decode(errors="replace").replace("\r\n", "\n")
        self._check_win(raw)
        return text

    def _require(self, cmd: str):
        if self.level in LEVEL_COMMANDS and cmd not in LEVEL_COMMANDS[self.level]:
            raise NotAvailable(f"'{cmd}' does not exist in level {self.level}")

    def raw(self, line: str, check: bool = True) -> str:
        """Send one raw command line and return the reply text.
        With check=True, a reply starting with 'error:' raises CommandError."""
        if "\n" in line or "\r" in line:
            raise ValueError("one command per call; use many() for several")
        self.transcript.append(line)
        shown = line if len(line) <= 110 else line[:100] + f"... ({len(line)} chars)"
        self._log(1, f"  >>> {shown}")
        self._t.send(line.encode() + b"\n")
        reply = self._read_reply(line)
        self._log(2, "\n".join("  <<< " + l for l in reply.splitlines()))
        if check:
            for l in reply.splitlines():
                if l.startswith("error:"):
                    raise CommandError(f"{line.split()[0]}: {l[6:].strip()}")
                if l.startswith("warning:"):
                    self._log(1, f"  [!] {l}")
        return reply

    def many(self, lines: Iterable[str], check: bool = True) -> List[str]:
        """Send many commands at once (fast, pipelined) and return the replies.
        Ideal for large sprays: hundreds of commands take milliseconds."""
        lines = list(lines)
        for l in lines:
            if "\n" in l:
                raise ValueError("commands must not contain newlines")
        self.transcript.extend(lines)
        self._log(1, f"  >>> [{len(lines)} commands pipelined: {lines[0]!r} ...]" if lines else "")
        self._t.send("".join(l + "\n" for l in lines).encode())
        replies = []
        for l in lines:
            r = self._read_reply(l)
            if check:
                for rl in r.splitlines():
                    if rl.startswith("error:"):
                        raise CommandError(f"{l!r}: {rl[6:].strip()}")
            replies.append(r)
        return replies

    def trigger(self, line: str, timeout: float = 5.0) -> Outcome:
        """Send a command that is expected to end the process (e.g. the call that
        should land in win()). Never raises for crashes; returns an Outcome."""
        self.transcript.append(line)
        self._log(1, f"  >>> {line}   (trigger)")
        self._t.send(line.encode() + b"\n")
        try:
            raw = self._t.recv_until(PROMPT, timeout)
        except EOFError as e:
            pe = self._died(e.args[0])
            out = Outcome(pe.won, pe.flag, True, pe.exit_code, pe.output)
        except Timeout as e:
            out = Outcome(False, None, False, None, e.args[0].decode(errors="replace"))
        else:
            won, flag = self._check_win(raw)
            out = Outcome(won, flag, False, None, raw.decode(errors="replace"))
        self._log(1, "  " + str(out).splitlines()[0])
        return out

    # ---- program commands ------------------------------------------------
    def new(self, size: int, title: str = "note") -> int:
        """Create a note with a <size>-byte content buffer. Returns its index.
        Allocates sizeof(Note)=48 bytes, then <size> bytes, on the target heap."""
        self._require("new")
        if not title or " " in title or len(title) > MAX_TITLE:
            raise ValueError(f"title must be 1..{MAX_TITLE} chars with no spaces")
        reply = self.raw(f"new {int(size)} {title}")
        return int(re.search(r"created note (\d+)", reply).group(1))

    def new_many(self, count: int, size: int, title_fmt: str = "s{}") -> List[int]:
        """Create `count` notes in one pipelined burst. title_fmt gets the
        sequence number (0..count-1), e.g. "spray{}". Returns the indices."""
        self._require("new")
        titles = [title_fmt.format(i) for i in range(count)]
        for t in titles:
            if " " in t or len(t) > MAX_TITLE:
                raise ValueError(f"bad title {t!r}")
        replies = self.many(f"new {int(size)} {t}" for t in titles)
        return [int(re.search(r"created note (\d+)", r).group(1)) for r in replies]

    def edit(self, idx: int, data: bytes) -> bool:
        """Replace a note's content with raw bytes. Returns True if the program
        reported truncation."""
        self._require("edit")
        reply = self.raw(f"edit {int(idx)} {bytes(data).hex()}")
        return "truncating" in reply

    def append(self, idx: int, data: bytes) -> None:
        """Append raw bytes to a note's content (level 2)."""
        self._require("append")
        self.raw(f"append {int(idx)} {bytes(data).hex()}")

    def show(self, idx: int) -> NoteView:
        """Display a note. Note: this calls note->print(note) in the target!"""
        self._require("show")
        reply = self.raw(f"show {int(idx)}")
        t = re.search(r"title: (.*)", reply)
        l = re.search(r"len:\s+(\d+)", reply)
        d = re.search(r"data:\s+([0-9a-f]*)", reply)
        if not (t and l and d):
            raise CommandError(f"unexpected show output:\n{reply}")
        return NoteView(t.group(1).rstrip("\r"), int(l.group(1)), bytes.fromhex(d.group(1)))

    def delete(self, idx: int) -> None:
        """Delete a note: frees its content buffer, then the Note itself."""
        self._require("delete")
        self.raw(f"delete {int(idx)}")

    def feedback(self, data: bytes) -> None:
        """Leave feedback (level 1): HeapAlloc(len(data)), copy data, never free."""
        self._require("feedback")
        if not data:
            raise ValueError("feedback must be at least 1 byte")
        self.raw(f"feedback {bytes(data).hex()}")

    def link(self, idx: int) -> int:
        """Create a note that shares <idx>'s content buffer (level 3). Returns its index."""
        self._require("link")
        reply = self.raw(f"link {int(idx)}")
        return int(re.search(r"created note (\d+)", reply).group(1))

    def list(self) -> List[NoteEntry]:
        """List live notes (level 3)."""
        self._require("list")
        reply = self.raw("list")
        return [NoteEntry(int(m.group(1)), m.group(2), int(m.group(3)), int(m.group(4)))
                for m in re.finditer(r"^\s*(\d+)\s+(\S+)\s+len=(\d+) cap=(\d+)", reply, re.M)]

    def admin(self, password: str) -> bool:
        """Try the admin password. (Guessing it is not the intended solution.)"""
        reply = self.raw(f"admin {password}", check=False)
        return "access denied" not in reply

    def help(self) -> str:
        return self.raw("help")

    # ---- debugging aids --------------------------------------------------
    def debug_pause(self, message: str = "attach your debugger now"):
        """Stop the script so you can attach WinDbg/x64dbg to the target.
        The target sits idle at its prompt until you press Enter."""
        where = "" if self.is_local else f" (on {self.host}: attach there)"
        print(f"\n[debug] {message}\n[debug] session pid = {self.pid}{where}"
              f"\n[debug]   windbg -p {self.pid}      or   x64dbg: File > Attach"
              f"\n[debug] press Enter to continue...", flush=True)
        input()

    def save_transcript(self, path: str):
        """Write every command sent so far to a file. Replay it with
        `hn.many(open(path).read().splitlines())`, or paste it by hand."""
        with open(path, "w") as f:
            f.write("\n".join(self.transcript) + "\n")
        self._log(1, f"[*] transcript ({len(self.transcript)} commands) saved to {path}")

    def close(self):
        try:
            self._t.send(b"quit\n")
        except Exception:
            pass
        self._t.close()

    # ---- interactive shell ----------------------------------------------
    def interactive(self):
        """A REPL. Type program commands directly, or helper commands:
            .dump <idx>         show a note as a hexdump with qwords
            .struct <idx> [off] decode a note's data (at offset) as a Note struct
            .trigger <cmd>      send a command that may end the process
            .pid                print the target's process id (to attach a debugger)
            .save <file>        save the command transcript
            .quit               leave
        """
        print(self.banner.rstrip("\n"))
        print("(interactive; '.help' for helper commands)")
        while True:
            try:
                line = input(PROMPT.decode()).strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break
            if not line:
                continue
            try:
                if line.startswith("."):
                    parts = line.split()
                    c = parts[0]
                    if c == ".quit":
                        break
                    elif c == ".help":
                        print(self.interactive.__doc__)
                    elif c == ".pid":
                        print(self.pid)
                    elif c == ".dump":
                        v = self.show(int(parts[1]))
                        print(f"title={v.title!r} len={v.len}\n{v.hexdump()}")
                    elif c == ".struct":
                        off = int(parts[2], 0) if len(parts) > 2 else 0
                        print(self.show(int(parts[1])).as_struct(off))
                    elif c == ".trigger":
                        print(self.trigger(line.split(None, 1)[1]))
                    elif c == ".save":
                        self.save_transcript(parts[1])
                    else:
                        print("unknown helper; try .help")
                else:
                    v, self.verbose = self.verbose, 0
                    try:
                        print(self.raw(line, check=False).rstrip("\n"))
                    finally:
                        self.verbose = v
            except ProcessExited as e:
                print(f"\n[!] {e}")
                break
            except (CommandError, NotAvailable, ValueError, IndexError, SymbolError) as e:
                print(f"[!] {e}")
        self.close()


# ---------------------------------------------------------------------------
# Command line: interactive shell
# ---------------------------------------------------------------------------
def main(argv: Optional[Sequence[str]] = None):
    ap = argparse.ArgumentParser(
        description="Interactive HeapNotes client (connects over TCP)",
        epilog="examples:  -l 3            -> 127.0.0.1:31333\n"
               "           10.0.0.5:31333  -> an instructor-hosted target\n"
               "           -l 3 --host 10.0.0.5",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", help="host:port of a running target")
    ap.add_argument("-l", "--level", type=int, help="level (sets the default port 3133<level>)")
    ap.add_argument("--host", help="target host (default 127.0.0.1)")
    ap.add_argument("-p", "--port", type=int, help="target port")
    ap.add_argument("-r", "--remote", help=argparse.SUPPRESS)   # old spelling of target
    a = ap.parse_args(argv)
    if not (a.target or a.remote or a.level or a.port):
        ap.error("say which target: a level (-l N) or host:port")
    try:
        hn = HeapNotes(a.target or a.remote, level=a.level, host=a.host, port=a.port, verbose=0)
    except (ConnectionRefusedError, ValueError, OSError) as e:
        sys.exit(f"[!] {e}")
    hn.interactive()


if __name__ == "__main__":
    main()
