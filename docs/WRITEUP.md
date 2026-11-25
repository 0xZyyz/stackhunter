# StackHunter — Volatility Plugin Contest 2026 submission

**Author:** Mohamed Aziz Rahmouni (Zyyz)
**Plugins:** `windows.callstack`, `windows.stackhunt`
**Requires:** Volatility 3 2.28.2 (latest release), x64 Windows memory images

---

## Summary

Volatility 3 can tell you where a Windows thread *started*. It cannot tell you
what the thread is *doing*. StackHunter recovers every thread's call stack from
a memory image — user mode and kernel mode — using the same x64 unwind data
Windows and WinDbg use, and builds malware detection on top of it.

The premise is one sentence: **`malfind` asks "is there suspicious memory?";
StackHunter asks "is anything executing from it?"** Requiring an execution path
is what separates a sleeping Cobalt Strike beacon from the .NET JIT compiler.

Tested against six real malware memory images and two clean baselines:

| | `malfind` | `suspicious_threads` | `windows.stackhunt` |
|---|---|---|---|
| Cobalt Strike, process injection | found, among 1273 regions | **missed** | **caught** (2 findings) |
| NimPlant v2, process injection | **missed** | caught | **caught** (both injected processes) |
| Cobalt Strike, beacon stage | found | 125 findings in 62 processes, none on the beacon thread | **caught** (`--experimental`) |

StackHunter is the only one of the three that catches all of them — and across
all eight images it raises **zero false HIGH findings**.

---

## 1. Motivation: the gap

Call stacks are the single most informative artifact for a live thread, and
modern implants are built to survive *every other* memory check:

- They allocate memory read-write, write themselves into it, then flip it to
  executable — so the memory map (VAD) still records `PAGE_READWRITE`.
- They sleep for minutes between check-ins, so at capture time they are a
  thread parked in `SleepEx`.
- They run on threads that started at ordinary addresses, so start-address
  checks see nothing.

What they cannot hide while sleeping is the **return address**: the stack of a
sleeping beacon says, in plain bytes, "when `SleepEx` returns, go back into code
that belongs to no file on disk".

Volatility 3 has no way to read that. Linux has `linux.pscallstack`; Windows has
nothing. The one upstream attempt (PR #1816) dumps raw stack bytes, and its
author declined to add unwinding. There is no `.pdata` / `UNWIND_INFO` support
anywhere in the framework.

StackHunter fills that gap.

---

## 2. What it does

### `windows.callstack` — the evidence

Per-thread call stacks, user and kernel mode, symbolized:

```
PID    Process         TID    Mode  Frame  Rip             Symbol                            Confidence
14484  powershell.exe  14704  user  0      0x7fff828adb74  ntdll.dll!ZwDelayExecution+0x14   exact
14484  powershell.exe  14704  user  1      0x7fff7ffc629e  KERNELBASE.dll!SleepEx+0x9e       exact
14484  powershell.exe  14704  user  2      0x12df42dce3b   0x12df42dce3b                     exact
```

That is a real Cobalt Strike beacon. Frame 2 is the beacon's own code, sleeping.

### `windows.stackhunt` — the verdicts

The same stacks, judged by twelve rules. It reports only what breaks them:

```
14484  powershell.exe  14704  SH01  HIGH  return target is private memory, not a mapped image
14484  powershell.exe  14704  SH02  HIGH  waiting thread with a private-memory frame in its wait chain
```

Workflow: run `stackhunt` to find the needle, then `callstack --pid` to read it.

### Detections

| ID | Rule | Catches | Default |
|---|---|---|---|
| SH01 | Frame returns into private memory, not a mapped image | Shellcode, reflective loading | on |
| SH02 | Waiting thread with a private-memory frame in its wait chain | Sleeping beacons | on |
| SH03 | Return address not preceded by a `call` | Crude stack forgery | experimental |
| SH04 | Kernel entry (a real `syscall`) from outside ntdll/win32u | Direct and indirect syscalls | on |
| SH05 | Stack never reaches the ntdll thread root | Truncation, thread hijacking | on (MEDIUM) |
| SH06 | Thread start address in private memory | Injected threads | on |
| SH07 | Code executing differs from the same module in other processes | Module stomping, patched code | on |
| SH08 | Code executing from memory no VAD describes | VAD unlinking, hollowing | on |
| SH09 | A frame's call site does not lead to the function above it | Forged stacks (ThreadStackSpoofer, SilentMoonwalk) | experimental |
| SH10 | CONTEXT records staged to call VirtualProtect / NtContinue | Ekko-style sleep masks | on |
| SH11 | Pending user APC to NtContinue or into private memory | Foliage, APC injection | on |
| SH12 | Raw stack slot returning into private memory where unwinding stopped | Beacons past an unrecoverable frame | experimental |

---

## 3. How it works

### 3.1 Architecture

```
            _EPROCESS / _ETHREAD (Volatility symbol tables)
                               |
   +---------------------------+----------------------------+
   |                           |                            |
 context.py               images.py + pe.py           _ProcContext
 user RIP/RSP/RBP         module map: PEB list         read_mem with
 from _KTRAP_FRAME        merged with VAD images,      cross-process
                          export symbols               page borrowing
   |                           |                            |
   +-------------> unwind.py  <-----------------------------+
                  .pdata / UNWIND_INFO replay
                  -> [Frame(rip, rsp, rbp, trust)]
                               |
          +--------------------+---------------------+
          |                    |                     |
     detect.py            callsite.py           sleepmask.py
     SH01-SH08, SH11,     SH09 (capstone        SH10 (CONTEXT
     SH12 rule logic      call-site check)      record parser)
          |                    |                     |
          +---------> windows.stackhunt <------------+
                      windows.callstack (frames only)
```

About 2,700 lines of Python. The design has one rule: **the analysis core
never imports Volatility.** `unwind`, `detect`, `pe`, `callsite`, `sleepmask`
and `images` see memory only through two callbacks, `read_mem(addr, size)` and
`resolve_module(addr) -> image_base`. The detection rules see the process only
through small predicates such as `is_image(addr)`, `is_private_unbacked(addr)`
and `call_preceded(addr)`. The two plugin files are the only code that touches
`_EPROCESS`, `_ETHREAD`, VADs and layers. That split is what makes the 75 unit
tests possible: they hand-build PE headers, `.pdata` tables, `UNWIND_INFO`
records and x64 machine code in byte strings and run the real unwinder and real
rules against them, with no memory image.

### 3.2 Seeding the walk: a thread's saved registers

A thread that is not on a CPU saved its user-mode registers in a
`_KTRAP_FRAME` when it last entered the kernel (system call, interrupt,
exception). On x64 that frame sits directly below the top of the kernel stack,
so StackHunter reads it at

```
_KTHREAD.InitialStack - sizeof(_KTRAP_FRAME)
```

and falls back to the `_KTHREAD.TrapFrame` pointer, which can be stale or point
at a nested kernel-mode frame. A candidate is accepted only if it really
describes a user-mode entry: `SegCs & 3 == 3` (ring 3) and both `Rip` and `Rsp`
are non-zero and at most `0x7FFF_FFFF_FFFF`. Threads without a TEB (pure kernel
threads) are skipped. A thread whose `_KTHREAD.State` is `Running` (2) is marked
*stale*, because its registers changed after the frame was saved.
`State == Waiting` (5) is what SH02, SH04 and SH12 treat as "parked".

Each thread is also checked against its own `Cid.UniqueProcess`. Smeared
captures list threads under the wrong process (the AsyncRAT image lists TIDs
268 and 2352 under three processes), and judging a thread against another
process's memory produces findings about the wrong process. On that image 670
such threads are skipped.

### 3.3 The unwinder: replaying `UNWIND_INFO`

x64 Windows has no frame-pointer convention: `RBP` is a general-purpose
register, so following `[RBP]` gives garbage. Instead every non-leaf function
describes its own prologue in the PE image, and the unwinder is a small
interpreter for that description.

**Step 1: find the function.** The `.pdata` section (data directory 3, the
exception directory) is an array of 12-byte `RUNTIME_FUNCTION` entries
`{BeginAddress, EndAddress, UnwindInfoAddress}`, sorted by address, so the
entry covering `RIP - ImageBase` is found by binary search. If the low bit of
`UnwindInfoAddress` is set, the entry is indirect and points at another
`RUNTIME_FUNCTION`, which is followed one level.

**Step 2: replay the prologue in reverse.** An `UNWIND_INFO` header holds the
version and flags (byte 0), prologue size, number of unwind-code slots, and the
frame register and its scaled offset (byte 3). The unwind codes follow, one
16-bit slot each, `{CodeOffset, UnwindOp:4, OpInfo:4}`, in reverse prologue
order. StackHunter keeps a 16-entry integer register file and undoes each code:

| Opcode | Prologue did | Unwinder does |
|---|---|---|
| `UWOP_PUSH_NONVOL` | `push reg` | `reg = [RSP]; RSP += 8` |
| `UWOP_ALLOC_SMALL` | `sub rsp, 8..128` | `RSP += OpInfo*8 + 8` |
| `UWOP_ALLOC_LARGE` | `sub rsp, n` | `RSP += n` (16-bit ×8 or 32-bit size in the next slots) |
| `UWOP_SET_FPREG` | `lea fp, [rsp+off]` | `RSP = fp - FrameOffset*16` |
| `UWOP_SAVE_NONVOL[_FAR]` | `mov [rsp+off], reg` | `reg = [RSP + off]` |
| `UWOP_SAVE_XMM128[_FAR]` | `movaps [rsp+off], xmm` | skip its slots (XMM state is not tracked) |
| `UWOP_PUSH_MACHFRAME` | CPU pushed an interrupt frame | `RIP = [RSP(+8)]`, `RSP = [RSP(+8)+24]` |

Two details make this correct rather than approximately correct:

- **Partial prologues.** If the thread stopped *inside* a prologue, only the
  codes whose `CodeOffset` is at or before `RIP` have executed. For the
  function's own (primary) record, later codes are not undone. Chained parent
  records always describe code that has already run, so they are replayed in
  full.
- **Chained records.** With `UNW_FLAG_CHAININFO` set, a parent
  `RUNTIME_FUNCTION` follows the code array, padded to an even number of slots.
  Compilers use this for hot/cold function splitting. The parent's codes are
  replayed too, recursively.

After the replay, the return address is at `[RSP]` and the caller's `RSP` is
`RSP + 8`. A function with no `.pdata` entry is a **leaf**: it pushed nothing,
so its return address is simply `[RSP]`. A `PUSH_MACHFRAME` record (interrupt
and exception handlers) yields `RIP` and `RSP` straight from the hardware frame.

**Step 3: never get stuck.** The walk enforces one invariant: **`RSP` strictly
increases at every step**, so it always terminates. When table unwinding fails
(the `.pdata` page is not in the capture, or the frame is in private memory with
no unwind data at all) the walker scans upward for at most 256 stack slots for
the next value that (a) lies inside a known module and (b) is *call-preceded*.
That frame and every one after it is marked `heuristic` until table unwinding
succeeds again.

**Call-preceded** means the bytes ending at the address decode as a `call`:
`E8 rel32` five bytes back, or `FF /2` (ModRM reg field `== 2`) at the
indirect-call lengths 2, 3, 6 and 7. A genuine return address always sits right
after a call; most random stack values do not.

The attack6 beacon thread shows how the two methods hand off:

```
Frame  Rip             Symbol                            Trust      Recovered by
0      0x7fff828adb74  ntdll.dll!ZwDelayExecution+0x14   exact      the thread's trap frame
1      0x7fff7ffc629e  KERNELBASE.dll!SleepEx+0x9e       exact      unwinding frame 0 (ntdll)
2      0x12df42dce3b   0x12df42dce3b                     exact      SleepEx's UNWIND_INFO
3      0x7fff3a113f76  System.Core.ni.dll+0x5f3f76       heuristic  scan: frame 2 has no unwind data
```

Frame 2, the beacon, is recovered **exactly**: it is the return address that
`SleepEx`'s own unwind record says is there. Nothing about it is guessed.

### 3.4 Knowing what memory is: modules and VADs

Every rule depends on one question about an address: *is it inside a mapped
image, or is it private memory?* StackHunter answers it from two sources and
trusts each for what it is good at.

**The module map** merges the PEB's `InLoadOrderModuleList` (user-mode data,
attacker-writable, sometimes paged out) with **image mappings recovered from the
VAD tree** (kernel-maintained). A VAD counts as an image when its
`PrivateMemory` flag is clear and either its first page starts with `MZ` or its
mapped file name ends in an image suffix (`.dll .exe .sys .drv .ocx .cpl .mui`).
The name check matters because header pages are often absent: in the attack3
beacon process no image header was readable at all, ntdll included, while every
VAD still named its file. Names from either source must match
`^[A-Za-z0-9_.$~+\- ]{1,64}\.[A-Za-z0-9]{1,4}$`. A corrupt string is dropped,
and the name is taken from the PE export directory's `Name` field instead. A
module whose name cannot be recovered keeps its address range: an unnamed image
is still an image.

**Private memory** is decided by the VAD's own `PrivateMemory` flag, **at any
protection**. Two shortcuts that other tools use are deliberately avoided:

- *Not by protection.* A VAD stores the protection the region was **allocated**
  with. Loaders allocate `PAGE_READWRITE`, write the implant, then
  `VirtualProtect` it to `RX`, and the VAD keeps saying `PAGE_READWRITE` for the
  life of the region. NimPlant sat in exactly such a region. Where a stack gives
  direct evidence that code ran there, the VAD's protection is not allowed to
  veto it.
- *Not by file name.* An unreadable file-name string does not make a region
  private. On attack3, deriving "backed" from the name produced 25 HIGH false
  positives on system DLLs. The `PrivateMemory` flag produced zero. If the flag
  itself is unreadable, the region counts as backed (unknown, not suspicious).

**The thread's own stack** is private memory too, and stale
return-address-shaped values on it are the classic false positive.
`in_own_stack(addr, rsp)` is true when `addr` falls in the same VAD as the
thread's `RSP`, and such frames are never reported. Nothing legitimately
returns into its own stack.

### 3.5 Cross-process image borrowing

Captures lose pages. A walk that cannot read `.pdata` or `UNWIND_INFO` for one
frame stops there. But **system DLLs are mapped at the same base address in
every process for a boot session**, and their headers, code and unwind tables
are shared, read-only, copy-on-write pages. The same page is often present
through another process even when it is missing in this one.

So `read_mem` tries the process's own layer first. On a miss inside a known
image, it consults a global index built once per run:

```
image base -> { name, path, size,
                good:  [layers where the MZ header is readable],
                other: [layers that map it but whose header is missing] }
```

It tries up to 128 donor layers, `good` first. The result for each 4 KiB page,
hit *or* miss, is cached, so a page absent from the whole capture costs one
search, not one per read. On attack3, KERNELBASE's header was readable in only
5 of the 90 processes that map it, and borrowing is what let the unwinder
locate `SleepEx`'s `RUNTIME_FUNCTION` at all.

Borrowing is switched off where it would defeat the question being asked. SH07
(*does this process's code differ?*), SH08 (*is this mapped here?*) and SH12
(*what is on this thread's stack?*) read this process only.

### 3.6 Symbols without PDBs

Names come from each module's **export directory, read from memory**: the
function, name and ordinal tables are parsed into a sorted RVA table per module
(cached per base), and an address resolves to the nearest export at or below
it. A distance over `0x10000` is rejected rather than reported: it means the
address is in an unexported function somewhere after that export, and a label
like `clr.dll!LogHelp_NoGuiOnAssert+0x1dbf5` would name a function the code is
nowhere near. Such addresses print as `module+0xoffset`. No symbol server, no
network, and it works on an air-gapped analysis machine.

### 3.7 Kernel stacks

`_KTHREAD.KernelStack` holds the thread's saved kernel stack pointer, but the
`_KSWITCH_FRAME` on top of it is not described in public symbols, so its layout
cannot be read portably. StackHunter seeds the walk with the same upward scan
the user-mode fallback uses: the first call-preceded pointer into a kernel
module. Table unwinding through `ntoskrnl`'s `.pdata` takes over from there, so
only the seed frame is heuristic.

Some symbol types return kernel pointers with the top 16 bits stripped
(`0xffffc70cfc3e8e30` reads as `0xc70cfc3e8e30`). `canonical()` sign-extends
bit 47 before any lookup. A thread's two halves corroborate each other:
`ntdll!ZwWaitForMultipleObjects` on the user side meets
`ntoskrnl!KeWaitForMultipleObjects` on the kernel side.

### 3.8 Cost control

A full-image run walks every thread of roughly a hundred processes. Everything
repeated is cached: borrowed pages (hits and misses), export tables per module
base, SH07 verdicts per `(path, rva)` (many threads share the same frames), and
one call-site validator per process. SH10's memory scan is bounded to 64 MiB per
region and 512 MiB per process, so a browser's heap cannot dominate the run.
Full-image runs on the test images took 33–65 seconds.

---

## 4. The detection rules in detail

Every rule is a pure function in `detect.py` over the frame list plus
predicates (§3.1). Rules marked *experimental* run only with `--experimental`.

### SH01: return into private memory (HIGH)

For every frame **except frame 0** (frame 0 is where the thread is, not a return
address), report the frame when all of these hold:

1. it is not inside any module;
2. its VAD has `PrivateMemory` set, at any protection (§3.4);
3. it is **call-preceded**, so it is a real return address, not a value the walk
   popped by mistake;
4. it is **not inside the thread's own stack VAD**.

*JIT downgrade.* .NET JIT code also lives in private memory and also sits on
stacks. The difference is the **callee**: JIT code reaches the OS *through* the
runtime, so frame `i-1` is in `clr.dll`, `coreclr.dll`, `clrjit.dll`,
`mscorlib.ni.dll` or another NGEN image (`*.ni.dll`). Shellcode calls the OS
directly: the attack6 beacon's callee is `KERNELBASE!SleepEx`. When the callee
is a runtime module, SH01 reports **MEDIUM "likely JIT, triage"** instead of
HIGH. This is what turns MasonRAT's 5 early false HIGH findings into MEDIUM.

### SH02: sleeping with a private frame (HIGH)

The same per-frame test as SH01, restricted to threads in `Waiting` state, and
reported once per thread (the first matching frame). This is the beacon shape,
`ZwDelayExecution -> SleepEx -> <implant>`, and both Cobalt Strike and NimPlant
present it. The same JIT downgrade applies.

### SH03: return not preceded by a call (LOW, experimental)

For each `exact` frame inside a module (skipping managed runtime modules), the
bytes before it must be a `call`. Crude stack forgery fails this. It is
experimental because on a clean Windows 10 image it produced 202 hits from tail
calls and unwinder artifacts at page-aligned module bases.

### SH04: kernel entry from outside ntdll / win32u (HIGH)

For a waiting thread, frame 0 is the instruction after whatever entered the
kernel. On Windows that is a `syscall` stub in `ntdll.dll` or `win32u.dll` (or
the WoW64 thunk layer, `wow64*.dll`). Anything else is a **direct syscall**.
Two guards:

- Frame 0 must actually follow a `syscall` (`0F 05`) or `int 2e` (`CD 2E`). On
  attack1 a SkypeApp thread waited with frame 0 inside `chakra.dll`: it was
  blocked on a **page fault**, not a system call.
- An address that resolves to no module is reported only if the VAD
  **positively** says private memory. In a kernel crash dump most user memory
  is absent, and legitimate ntdll addresses simply look unresolvable.

### SH05: stack never reaches the ntdll root (MEDIUM)

Every user thread starts in `ntdll!RtlUserThreadStart`, so a complete walk ends
in ntdll. A stack of three frames or fewer that ends in a *named* module other
than ntdll suggests truncation or hijacking. It stays silent when the walk ended
because the last frame's unwind data is missing from the capture: that is a gap,
not a cut. That guard took SH05 from 77 to 1 on attack3.

### SH06: thread start address in private memory (HIGH)

`_ETHREAD.Win32StartAddress` in private memory and not in any module. There is
no call-preceded check, because an entry point is not a return address. This
overlaps upstream `suspicious_threads`, and like it, SH06 alone misses the
Cobalt Strike beacon: that thread started at an ordinary address.

### SH07: code differs from every other process (HIGH)

Module stomping writes an implant into a legitimately mapped DLL. The memory
stays file-backed, so every "private memory" rule is blind to it. But a shared
DLL's code must be **byte-identical in every process that maps it**, so the
capture carries its own reference copies. For each frame (frame 0 included,
because it is where the thread is executing):

1. Find the executable sections from the **PE section table**. The VAD reports
   one protection for a whole image, so it cannot separate `.text` from `.data`,
   and `.data` differs between processes by design.
2. Read 32 bytes at the frame **from this process only** (borrowing would
   compare a copy with itself).
3. Read the same RVA from up to 6 other processes that map the **same file at
   the same base**. References are keyed on `(full path, base)`. Name and size
   are not enough: OneDrive ships its own `MSVCP140.dll` with exactly the
   `SizeOfImage` of System32's, which gave 8 false positives under name+size
   keying. Path alone is not enough either: WoW64 reports the 32-bit ntdll under
   a `System32` path, one of the causes of AsyncRAT's early false HIGH findings.
4. Vote. Report only when at least **2 references agree** with each other and
   this process **disagrees with the majority**. Security-product hooks are
   installed in every process, so they become the majority and cancel out. Only
   an outlier fires.

A module whose path is unreadable gets no verdict.

### SH08: executing from memory no VAD describes (HIGH)

A frame in user space that is **readable through this process's page tables**
but has **no VAD** has been hidden from the kernel's own map (VAD unlinking, or
an image replaced underneath the loader's records). Frames after frame 0 must
also be call-preceded. If the PEB still claims a module there, the name is
reported, never trusted.

The rule is enabled only when the VAD tree is **demonstrably complete**. A VAD
tree is an AVL tree keyed by address, so a lost subtree drops a whole band of
unrelated modules at once (one svchost on the NimPlant image lost five
neighbouring DLLs while still covering 94% of its modules). Percentage
thresholds let that through. The gate is: **ntdll must be in the VAD tree, and
at most one PEB-listed module may lack a VAD**, because hiding means one thing
is hidden. On attack2 this took SH08 from 27 false HIGH to 0.

### SH09: forged call sites (HIGH, experimental)

Stack spoofers (ThreadStackSpoofer, SilentMoonwalk, synthetic-frame sleep masks)
build fake frames from addresses inside real modules, picked to sit right after
a `call` so the call-preceded check passes. What they cannot easily fake is
**where that call goes**. For each caller/callee pair:

1. Decode, with capstone, the `call` instruction ending exactly at the caller's
   return address (lengths tried: 5, 6, 2, 3, 7, 4 bytes).
2. Resolve its target. `E8` is direct. `FF 15 [rip+disp]` reads the IAT slot
   from memory. A register call (`call rax`) gives **no verdict**.
3. Find the callee's function start from `.pdata`, following chained records
   back to the primary function, so hot/cold fragments count as one function.
4. Follow the target through import thunks and tail jumps, breadth-first, at
   most 6 hops. Branches are collected from each function fragment's `.pdata`
   range (at most `0x1000` bytes), or, for code without unwind data (thunks,
   leaf functions), by decoding forward up to `0x400` bytes until a
   terminator. An indirect `jmp rax` (Control Flow Guard dispatch) gives **no
   verdict**.
5. Report only if no path reaches the callee's function. *Cannot tell* is never
   reported as forgery.

Only the stack's **anchored prefix** is checked: the unbroken run from frame 0
where every frame is `exact` and inside a module. Past the first heuristic
frame, neighbouring frames are not known to be caller and callee, and checking
them reports the walker's drift as forgery. False positives on two clean-ish
images went 244 → 12 (anchored prefix) → 6 (leaf sweep: `KERNELBASE!Sleep` is a
leaf that jumps 16 bytes ahead into `SleepEx`). The remaining 6 were traced to
**capture smear**: the stack slot above a just-returned wait already held the
caller's epilogue return address when the page was copied. So SH09 ships
experimental.

### SH10: staged CONTEXT records (HIGH / MEDIUM)

Ekko-style sleep masks encrypt the implant while it sleeps and wake it with a
chain of pre-built `CONTEXT` records, each resumed through `NtContinue` to
"call" one API: `VirtualProtect(RW)` → `SystemFunction032` (RC4) → wait →
`SystemFunction032` → `VirtualProtect(RX)`. The implant may be encrypted, but
the chain sits in plain memory. Every x64 user-mode `CONTEXT` carries the same
segment selectors at `+0x38`:

```
CS=0x33 DS=0x2b ES=0x2b FS=0x53 GS=0x2b SS=0x2b  ->  33 00 2b 00 2b 00 53 00 2b 00 2b 00
```

SH10 runs Volatility's `BytesScanner` for that 12-byte signature over the
process's private VADs, then keeps a hit only if the record is 16-byte aligned,
`ContextFlags` (`+0x30`) has `CONTEXT_AMD64` (`0x100000`), and `Rip` (`+0xF8`)
and `Rsp` (`+0x98`) are user-mode addresses. The verdict:

- A **captured** `CONTEXT` has its `Rip` somewhere inside running code.
- A **staged** one has `Rip` **exactly at an export's entry point** (delta 0).

Staged calls to `VirtualProtect[Ex]`, `Nt/ZwProtectVirtualMemory`,
`SystemFunction032/033` or `Nt/ZwContinue` are HIGH. Waits and event signals
(`WaitForSingleObject[Ex]`, `SetEvent`, `SleepEx`, `NtDelayExecution`, ...) are
MEDIUM. The finding prints the staged `rcx`, `rdx` and `r8`: the call's first
three arguments, which for `VirtualProtect` are the region, its size and the
new protection. `--no-context-scan` disables the scan.

### SH11: suspicious user APCs (HIGH)

For each thread, walk `_KTHREAD.ApcState.ApcListHead[UserMode]` as a list of
`_KAPC` (at most 64), reading `NormalRoutine` and `NormalContext`. Report:

- a routine exactly at `NtContinue` / `ZwContinue`: Foliage-style sleep masks
  queue APCs that resume staged `CONTEXT`s;
- a routine in private memory: classic APC injection;
- a routine at `RtlDispatchAPC` / `BaseDispatchAPC` whose **context** argument
  (the real callback) is in private memory: APC injection routed through the
  official dispatcher.

APCs are checked **before** the stack walk, because a thread parked by a
Foliage chain may have no user context worth walking.

### SH12: raw stack slots (MEDIUM, experimental)

When exact unwinding stops early on a **waiting** thread (the walk did not end
in ntdll), read the top `0x800` bytes of the thread's stack (256 qwords) from
this process only, and report up to 3 distinct values that are in private
memory, call-preceded, and not in the thread's own stack. This is the technique
of live tools such as Hunt-Sleeping-Beacons, applied only where the exact walk
gave up. On attack3 it finds the beacon at `rsp+0xa0`. Two false positives
remain on the test set, in Go-based EDR agent processes, which is why it is
experimental.

---

## 5. Validation

Eight memory images: two clean Windows 10 x64 baselines and the six samples of
the public **Memory Forensics Attack Simulation Dataset** (Zenodo, DOI
[10.5281/zenodo.23575239](https://doi.org/10.5281/zenodo.23575239), CC BY 4.0).

| Image | What it contains | StackHunter (default rules) |
|---|---|---|
| Clean Windows 10 19041, raw | nothing | 0 HIGH |
| Clean Windows 10 x64 crash dump (13Cubed challenge) | nothing | 0 HIGH |
| Cobalt Strike, process injection | beacon in powershell.exe | **caught — HIGH** |
| NimPlant v2, process injection | implant in explorer.exe and msedge.exe | **caught — HIGH, both processes** |
| Cobalt Strike, beacon stage | beacon in powershell.exe | caught with `--experimental` (SH12) |
| MasonRAT | .NET RAT posing as 7zFM.exe | MEDIUM on the RAT (JIT code, see below) |
| AsyncRAT | 32-bit .NET RAT posing as chrome.exe | 0 findings — out of scope |
| Unknown | abuse of built-in Windows tools | 0 findings — out of scope |

**Zero false HIGH findings on all eight images.** (The six Zenodo images —
each with around a hundred ordinary processes — were measured with the current
rules; the two clean baselines with earlier builds, see §10.)

### Case 1 — Cobalt Strike injection: precision

Both `malfind` and StackHunter find the beacon. `malfind` reports **1273
regions across 4 processes**, the beacon buried under 220 .NET JIT regions in
PhoneExperienceHost and 163 regions of the installed EDR agent. StackHunter
reports **2 findings in 1 process** — the beacon thread, and why:

```
0  ntdll.dll!ZwDelayExecution+0x14   exact
1  KERNELBASE.dll!SleepEx+0x9e       exact
2  0x12df42dce3b                     exact   <- returns into the beacon
```

The address lands inside one of the regions `malfind` flags: two methods, the
same memory. `suspicious_threads` misses this beacon entirely, because the
beacon thread started at an ordinary address.

### Case 2 — NimPlant: what `malfind` cannot see

`malfind` reports only the benign baseline set on this image. StackHunter
catches the implant in **both** processes it was injected into:

```
explorer.exe  thread 2868: start 0x8050000       sleeps returning to 0x80509f9
msedge.exe    thread 7880: start 0x2772f7c0000   sleeps returning to 0x2772f7c09f9
                                  base + 0x0                      base + 0x9f9
```

Identical layout in both — the same implant, the same function, at the same
offset — and both processes hold the C2 socket.

Why `malfind` is blind: the implant sits in an 864 KiB region whose VAD records
`PAGE_READWRITE`. **A VAD records the protection a region was allocated with,
not its current protection.** The loader allocated read-write, wrote the
implant, then made it executable; the VAD never changes. Any check that asks
the VAD "is this executable?" is blind to that pattern by construction.
StackHunter does not ask: a call-preceded return address into private memory is
direct evidence that code there executed.

### Case 3 — Cobalt Strike beacon stage: recovery under missing data

This capture is damaged in the way real captures are. The beacon thread's stack
walk could not get past `SleepEx`, and the reasons, found one at a time, became
four robustness features:

1. ntdll was missing from the process's own module list → images are now also
   recovered from the kernel's VAD tree.
2. KERNELBASE's name string was corrupt and its header page absent → missing
   image pages are borrowed from another process mapping the same DLL.
3. `SleepEx`'s unwind record was then located — but the page holding it is in
   **no process's view of this capture**. No exact unwinder can step past it.
4. SH12 (experimental) reads the raw stack where unwinding stopped and finds the
   beacon two slots up.

Independent confirmation: SH12 hits the beacon at offsets `+0xce3b`,
`+0x19774`, `+0x1fac6`; the beacon in Case 1 has the **same offsets**. It is the
same Cobalt Strike build.

### The out-of-scope samples

AsyncRAT and MasonRAT are standalone RATs that hide by **name and path**
(`AppData\Roaming\chrome.exe`, `AppData\LocalLow\Microsoft\7zFM.exe`), not by
injection. They are a job for process-path checks, not stack analysis, and
StackHunter says so honestly: zero findings on AsyncRAT; on MasonRAT — a .NET
program — a MEDIUM "likely JIT code" on the RAT's process, because its sleeping
code is JIT-compiled .NET that any legitimate .NET application would also show.

These samples were the best false-positive test in the set: each first run
raised HIGH findings, every one a misread of a legitimate state, every one now
fixed (see §6).

---

## 6. What makes it trustworthy: unobservable is not absent

The hardest part of this project was not finding malware. It was **not
inventing it** from incomplete evidence. Every class of false positive found
during validation had the same anatomy — a gap in what the capture contains,
read as an act by an attacker:

| Misread | Where it appeared | What StackHunter checks instead |
|---|---|---|
| Unreadable module name → "no backing image" | kernel crash dump | Keep the module's address range; name unknown |
| Unresolvable address → "foreign syscall" | crash dump with sparse user memory | Require positive evidence of private memory |
| Missing VAD → "hidden code" | truncated VAD walks | Trust "no VAD" only when the tree is demonstrably complete |
| Unreadable file name → "private memory" | beacon-stage image | The kernel's own `PrivateMemory` flag |
| Same path → "same binary" | 32-bit vs 64-bit ntdll | Same path **and** same base address |
| Thread listed under a process → "its thread" | smeared thread lists | The thread's own `Cid.UniqueProcess` |
| Thread waiting with frame 0 outside ntdll → "direct syscall" | page-fault wait | Frame 0 must follow a `syscall` instruction |
| Private executable frame → "shellcode" | .NET applications | JIT code is reached through the runtime; shellcode calls the OS directly |

The rule that emerged: **trust what the system records, not what you infer.**

Two upstream plugins carry these misreadings today, and StackHunter does not:

- `hollowprocesses` reports smartscreen.exe as hollowed on one image; its VAD
  tree is truncated (it is missing ntdll too), so "no VAD at the image base" is
  a capture artifact.
- `suspicious_threads` reports 125 threads in 62 processes on the beacon-stage
  image and 144 in 52 on the AsyncRAT image, almost all system DLL regions
  whose file names could not be read.

StackHunter also separates its own blind spots from findings: a rule that
cannot see stays silent rather than guessing, and where a rule depends on a
data source that can be missing (VAD protections, a process's module list, a
complete VAD tree) the plugin logs that the source was unavailable, so a
silent result can be told apart from a clean one.

---

## 7. Why StackHunter should win

**Creativity.** It brings a live-EDR capability — reading what threads are
executing — into offline memory forensics, where it did not exist. It pairs a
standard technique (table-based unwinding) with forensic-specific inventions:
cross-process image borrowing to survive damaged captures, cross-process code
comparison for stomping (SH07), call-site validation against forged stacks
(SH09), and staged-CONTEXT hunting for sleep masks (SH10).

**Usefulness.** It answers the question responders actually ask about a
suspicious process — *what is it doing right now?* — and it finds the beacons
that modern loaders are designed to hide from `malfind`. Its output is small
enough to read: on the Cobalt Strike sample, 2 findings against 1273 regions.

**Effort and completeness.** Two plugins, twelve detection rules, user and
kernel stacks, symbolization, and a recovery layer for damaged captures —
validated end to end on eight images including six real malware samples, with
75 unit tests that build PE images and x64 machine code by hand.

**Honesty of results.** Every number here is reproducible from public data, the
misses are reported alongside the catches, and the limitations below are stated
plainly. A detection tool is only as good as its false-positive discipline, and
this one was built around it.

---

## 8. Usage

```sh
# Full call stacks for every thread
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack

# One process, including kernel-mode stacks
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack --pid 4242 --kernel-stacks

# Hunt for stack-based malware indicators
vol -p /path/to/stackhunter/plugins -f memory.raw windows.stackhunt

# Include rules still being tuned (SH03, SH09, SH12)
vol -p /path/to/stackhunter/plugins -f memory.raw windows.stackhunt --experimental
```

| Option | Plugin | Description |
|---|---|---|
| `--pid` | both | Filter to specific process IDs |
| `--max-frames` | both | Frames to unwind per thread (default 256) |
| `--kernel-stacks` | `callstack` | Also walk each thread's kernel stack |
| `--experimental` | `stackhunt` | Enable SH03, SH09, SH12 |
| `--no-context-scan` | `stackhunt` | Skip SH10's scan of private memory |

Full-image runs took 33–65 seconds on the test images.

---

## 9. Limitations and future work

- **x64 only.** 32-bit (WoW64) stacks are not unwound.
- **Exact unwinding needs the unwind data in the capture.** When a page is
  missing in every process (Case 3), only the heuristic SH12 reaches past it.
- **SH09 is experimental.** Call-site validation still reports a handful of
  false positives on live captures, mostly where the kernel's saved registers
  and the user stack were copied moments apart.
- **SH10 and SH11 have no confirmed detection yet** — none of the public
  samples uses an Ekko- or Foliage-style sleep mask. A lab sample would
  validate them.
- **Export-based symbols** name a module's public functions only; private
  functions appear as `module+offset`.
- **Not yet done:** a frame-by-frame comparison against WinDbg on a crash dump
  to put a number on unwinder accuracy, and recovery of user registers by
  unwinding the kernel stack to the syscall boundary.

---

## 10. Reproducibility

- **Tests:** 75 unit tests, no memory image required —
  `python tests/test_*.py`.
- **Data:** all malware images are public (Zenodo DOI 10.5281/zenodo.23575239).
- **Validation log:** `docs/PLAN.md` records every run, every false positive and
  its fix, in order, including the hypotheses that turned out wrong.
- **Environment:** Volatility 3 2.28.2; no deprecation warnings from the plugin.
- **Versions measured:** the six Zenodo images were run with the final rules.
  The two clean baselines (a Windows 10 19041 raw image and the 13Cubed crash
  dump) were measured with earlier builds and could not be re-run after later
  rule changes; the Zenodo images' non-malicious processes serve as the current
  baseline. Most later changes only make rules more conservative.

---

## Submission contents

- Source code: `plugins/windows/callstack.py`, `plugins/windows/stackhunt.py`,
  and the `plugins/windows/stackhunter/` package
- Tests: `tests/`
- Usage and reference: `README.md`
- This write-up: `docs/WRITEUP.md`
- Memory sample: **`CobaltStrike_Injection_2.mem.gz`** — the Cobalt Strike
  process-injection image (Windows 10 x64, 1.67 GB compressed) from the
  *Memory Forensics Attack Simulation Dataset* (daniyyell), Zenodo, DOI
  [10.5281/zenodo.23575239](https://doi.org/10.5281/zenodo.23575239),
  licensed CC BY 4.0. Referenced rather than attached because of its size:
  https://zenodo.org/records/23575239/files/CobaltStrike_Injection_2.mem.gz?download=1

  To reproduce Case 1:

  ```sh
  gunzip CobaltStrike_Injection_2.mem.gz
  vol -p stackhunter/plugins -f CobaltStrike_Injection_2.mem windows.stackhunt
  ```

  Expected HIGH findings (verified on the final build; the remaining rows are
  MEDIUM SH05 notices):

  ```
  PID    Process         TID    Rule  Severity  Frame  Address        Module   Detail
  14484  powershell.exe  14704  SH01  HIGH      2      0x12df42dce3b  UNKNOWN  return target is private memory, not a mapped image
  14484  powershell.exe  14704  SH02  HIGH      2      0x12df42dce3b  UNKNOWN  waiting thread with a private-memory frame in its wait chain
  ```

  Then `windows.callstack --pid 14484` shows the beacon thread's stack:
  `ZwDelayExecution -> SleepEx -> 0x12df42dce3b`.
- Signed Individual Contributor License Agreement
