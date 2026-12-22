# HeapNotes: A Windows Heap Exploitation Lab

> **Training material.** These programs contain intentional memory-safety
> bugs. Run them only on your own lab machine or VM, or on your
> instructor's isolated lab network. Never expose them anywhere else, and
> never reuse their code in real software.

HeapNotes is a tiny command-line "note manager". It stores notes on a
private Windows heap. It also has bugs. Your job is to find them and use
them to make the program call a function it should never call:

```c
void win(Note *unused);   // prints the contents of flag.txt
```

You capture a level by getting `win()` to print the flag.

## What you will learn

**Getting comfortable in a debugger**

* Attach WinDbg or x64dbg to a running target at the right moment, set
  breakpoints and step through code.
* Navigate with symbols, and without them, using strings, cross-references
  and the disassembler.
* Inspect the heap: find a chunk, read its header, watch an object being
  allocated, freed and reused.
* Read a crash: what the exception code means, and why the crash often
  happens long after the bug.
* Translate between image base, offsets and runtime addresses under ASLR.

**Heap exploitation**

* How the Windows NT heap and the Low Fragmentation Heap place allocations.
* Three bug classes: use-after-free, length confusion with unsigned
  wraparound, and double free.
* Turning a bug into reading and writing memory, and then into control of
  a function pointer.
* Defeating ASLR with an information leak.
* Grooming a randomized allocator and measuring how reliable your exploit is.
* What mitigations (DEP, ASLR, heap header encoding, LFH randomization,
  CFG) do and don't stop, and how to fix the code properly.

## Setup

* Windows 10/11 x64
* Python 3 (for your exploit scripts)
* A debugger: **WinDbg** (Microsoft Store) or **x64dbg**
* A disassembler: **Ghidra**, **IDA Free**, or **Binary Ninja Free**

Your instructor will give you:

| File | What it is |
|---|---|
| `bin\heapnotes_level{1,2,3}.exe` | the targets; each one is a small TCP server (plus `.pdb` symbols, if your class uses them) |
| `bin\flag.txt` | the flag `win()` prints |
| `heapnotes_client.py` | **a complete Python client**; see below |
| `exploit_template.py` | a starting point for your scripts |
| `src\heapnotes.c` | the source (only in source-review classes) |

## Talking to the program

Every level is a **network service**. Start it and it listens for TCP
connections:

```
bin\heapnotes_level1.exe              # listens on 127.0.0.1:31331
bin\heapnotes_level2.exe              # 127.0.0.1:31332
bin\heapnotes_level3.exe              # 127.0.0.1:31333
bin\heapnotes_level2.exe --port 4000  # pick another port
bin\heapnotes_level2.exe --once       # serve one connection in this process (for debugging)
```

Every connection gets its **own fresh process**: a new heap and a new
admin password. Crash it as often as you like and just reconnect. Your
instructor may also host targets for you; then you only need the address.

The protocol is simple. Each command goes on its own line, and all
binary data is written as **hex**:

```
heapnotes> new 32 hello
created note 0
heapnotes> edit 0 48656c6c6f
ok
heapnotes> show 0
title: hello
len:   5
data:  48656c6c6f
```

When a session starts, the target first sends `[heapnotes pid=<pid>
level=<n>]`. When it ends, the target sends `[heapnotes exited
code=0x........]`. That second line is how you learn the crash code.
You won't have to deal with any of this, though. `heapnotes_client.py`
handles all communication, so your scripts can be about the **heap**,
not the plumbing.

### Exploring by hand

```
python heapnotes_client.py --level 1          # 127.0.0.1:31331 (start the target first)
python heapnotes_client.py 10.0.0.5:31333     # instructor-hosted
```

You can type program commands directly. Helper commands start with a dot:
`.dump <idx>` (hexdump with 64-bit values), `.struct <idx> [offset]`
(decode bytes as a `Note`), `.trigger <cmd>`, `.pid`, `.save <file>`
and `.quit`.

### Scripting

```python
from heapnotes_client import *

hn = HeapNotes(level=1)            # 127.0.0.1:31331, or HeapNotes("10.0.0.5:31331")
i = hn.new(32, "hello")            # -> index (int)
hn.edit(i, b"Hello\x00\xff")       # raw bytes in, hex handled for you
v = hn.show(i)                     # NoteView(title, len, data: bytes)
print(v.hexdump())
print(v.qword(0x10))               # 64-bit value at an offset
hn.delete(i)

result = hn.trigger(f"show {i}")   # for the step that should win (or might crash)
print(result)                      # "[+] win() reached! flag: ..." or "[-] process died: 0xc0000005 ..."
```

| API | Notes |
|---|---|
| `new(size, title)` → `int` | title: 1-15 chars, no spaces |
| `new_many(count, size, "fmt{}")` → `[int]` | creates hundreds of notes in milliseconds (pipelined) |
| `edit(idx, data)` → `bool` | returns `True` if the program reported truncation |
| `append(idx, data)` | level 2 |
| `show(idx)` → `NoteView` | `.data`, `.len`, `.title`, `.qword(off)`, `.as_struct(off)`, `.hexdump()` |
| `delete(idx)`, `feedback(data)`, `link(idx)` → `int`, `list()` → `[NoteEntry]` | `feedback` is level 1 only, `link`/`list` level 3 only |
| `trigger(cmd)` → `Outcome` | `.won`, `.flag`, `.exit_code`; never raises |
| `raw(cmd)`, `many([cmds])` | send raw command lines |
| `debug_pause()` | prints this session's PID and waits, so you can attach WinDbg/x64dbg at the right moment |
| `hn.pid`, `hn.level`, `hn.exit_code` | reported by the target over the connection |
| `save_transcript(path)` | every command you sent, ready to replay |
| `p64`, `u64`, `p32`, `u32`, `hexdump` | packing helpers |
| `NoteStruct(print=, data=, len=, cap=, title=)` | `.pack()` → 48 bytes; `NoteStruct.unpack(b)` |
| `Symbols(find_exe(level)).rva("name")` | function offset from the image base, read from the PDB. In harder builds some functions are stripped (they appear as `sub_xxxxxx`), and you'll get `SymbolError`. Then it's disassembler time. |

Errors are reported as Python exceptions: `CommandError` (the program
said `error:`), `NotAvailable` (that command doesn't exist in this
level) and `ProcessExited` (the target died). `ProcessExited` gives the
crash code with an explanation, for example `0xc0000374
STATUS_HEAP_CORRUPTION`. Crash codes are evidence, so read them.

## The data structure

```c
struct Note {              // 48 bytes on x64
    void  (*print)(Note*); // +0x00   called by "show"
    char   *data;          // +0x08   separate heap buffer of <size> bytes
    size_t  len;           // +0x10
    size_t  cap;           // +0x18
    char    title[16];     // +0x20
};
```

`new <size> <title>` makes **two** heap allocations: the 48-byte `Note`,
then the `<size>`-byte `data` buffer. `show` runs `note->print(note)`.
Keep that in mind.

---

## Level 1: "Gone but not forgotten"   (`heapnotes_level1.exe`)

*Mitigations: DEP on. ASLR **off** (the image always loads at its preferred base).*

Commands: `new`, `edit`, `show`, `delete`, `feedback`, `admin`.

Questions to answer in your write-up:

1. What happens to `g_notes[i]` after `delete i`? Use the debugger to
   watch the memory the pointer refers to before and after the delete.
2. `feedback` copies your bytes into a new heap allocation. How big is
   that allocation, and *where* does the heap put it?
3. Where is `win()`? (Hint: ASLR is off, so the address is the same every run.)
4. Build the exploit. Then explain in two sentences why this bug class is
   called **use-after-free**.

## Level 2: "Measure twice, cut once"   (`heapnotes_level2.exe`)

*Mitigations: DEP on. **ASLR on**. Heap chunk headers are encoded. The
use-after-free is fixed.*

Commands: `new`, `edit`, `append`, `show`, `delete`, `admin`.

You can't hard-code `win()`'s address this time. Questions:

1. Read `edit` closely (in the source or the disassembly). What is the
   value of `note->len` after `edit` with more data than `cap`?
2. With that bug, what does `show` print? What sits right after a
   note's data buffer on the heap? Create two notes and look.
3. Which leaked value tells you where the program is loaded in memory?
   How do you get from it to `win()`?
4. Look at the room check in `append`. What does `cap - len` evaluate to
   when `len > cap`? (Hint: `size_t` is unsigned.)
5. Between two heap allocations there is a 16-byte **chunk header**.
   Overwrite it with junk, then `delete` the note after it. What exit
   code do you get? Look it up. Why didn't the crash happen *at the
   moment* you corrupted the header? Make your exploit precise enough
   to leave the header alone.
6. Get the flag. Then restart your machine and run the exploit again.
   Does it still work? Would a hard-coded address have kept working?

## Level 3: "Shared custody"   (`heapnotes_level3.exe`)

*Mitigations: DEP on. ASLR on. Every level-2 bug is fixed: `edit` and
`delete` are now correct. This heap uses the **Low Fragmentation Heap
(LFH)**, and the program has been "running for a while", so its heap is
already busy.*

Commands: `new`, `edit`, `show`, `delete`, `link`, `list`, `admin`.

`link <idx>` creates a new note that shows the *same content* as note
`<idx>`. It's like a shortcut.

1. What does `link` copy from the original note, and what does it
   *share*? What happens to the link's `data` pointer when you `delete`
   the original?
2. You now have a pointer to freed memory that you can read (`show`) and
   write (`edit`). What would you like to find in that memory? Which
   object in this program holds a function pointer, and how big is it?
3. Try the obvious approach first: free the buffer, allocate **one**
   object, and check whether it landed in the freed slot. Run it 20 times
   and record how often it works. Why isn't it 100% like Level 1?
   (Look up "LFH randomization".)
4. Allocators group chunks by **size class** (bucket). Why does the size
   of the original note's content buffer matter? Try a few sizes.
5. Grooming: write a spray that makes reclaiming the slot (almost)
   certain. How do you tell *which* of your sprayed objects landed in
   the slot? Why should your sprayed notes' *content* buffers be a
   different size? Graph success rate against spray size.
6. Turn the read into an ASLR leak and the write into a call to `win()`.
   Your write has to be in bounds, so what should you write back into the
   fields you don't care about?
7. `delete` the link note twice in separate runs: once right after
   deleting the original, and once after your spray. The results are
   different. Explain both. (What is this second bug class called, and
   in the second case, *what* did you actually free?)

## Rules of engagement

* `admin` uses a random 32-character password that changes every run.
  Brute-forcing it is not the intended solution.
* Patching the binary is not allowed. Your exploit must work against the
  original `.exe`.
* Write up each level with the bug, the root cause, the exploitation
  steps, and **how you would fix the code**.

## Bonus challenges

* **Patch it:** fix the bugs in `src\heapnotes.c`, rebuild, and show that
  your exploits fail. For Level 3 there is more than one correct fix
  (reference counting, copy-on-link, or invalidating links on delete).
  Compare them.
* **Mitigations:** rebuild Level 2 with `/guard:cf` (Control Flow Guard)
  and run your exploit again. What exit code do you get? `print_note` is
  an allowed indirect-call target but `win` is not. What is different
  about how the program uses those two functions? Find a one-line source
  change that makes your exploit work under CFG again, and explain what
  that tells you about how precise CFG is.
* **Allocator internals:** in WinDbg, run `!heap -a <heap>` and `dt
  ntdll!_HEAP_ENTRY` on the chunk header you leaked. Why can't you read
  its `Size` field directly?
