# StackHunter

x64 call stack recovery and stack-based malware detection for Windows memory
images, built on [Volatility 3](https://github.com/volatilityfoundation/volatility3).

Volatility 3 can tell you where a Windows thread *started*, but not what it is
*doing*. StackHunter unwinds every thread's user- and kernel-mode call stack
from a memory image using the x64 exception directory (`.pdata` /
`UNWIND_INFO`) -- the same metadata Windows and WinDbg use -- and builds
detections on top of it.

The premise: `malfind` asks *"is there suspicious memory?"*. StackHunter asks
*"is anything executing from it?"*. Requiring an execution path is what
separates a beacon from a JIT compiler.

> **Status:** active development, targeting the 2026 Volatility Plugin Contest.
> Roadmap and full validation log in [docs/PLAN.md](docs/PLAN.md).

## Plugins

| Plugin | Description |
|---|---|
| `windows.callstack` | Per-thread call stacks, user and kernel mode, with module!function+offset symbols |
| `windows.stackhunt` | Detections (SH01-SH07) built on the recovered stacks |

## Usage

Requires Volatility 3 >= 2.28.2 (tested on 2.28.2, the latest release) and an
**x64** Windows memory image. Volatility 2 is not supported.

```sh
# Full call stacks for every thread
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack

# One process, including its kernel-mode stacks
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack \
    --pid 4242 --kernel-stacks

# Hunt for stack-based malware indicators
vol -p /path/to/stackhunter/plugins -f memory.raw windows.stackhunt
```

### Options

| Option | Plugin | Description |
|---|---|---|
| `--pid` | both | Filter to specific process IDs |
| `--max-frames` | both | Frames to unwind per thread (default 256) |
| `--kernel-stacks` | `callstack` | Also walk each thread's kernel stack |
| `--experimental` | `stackhunt` | Enable rules still being tuned (SH03, SH09, SH12) |
| `--no-context-scan` | `stackhunt` | Skip SH10's scan of private memory |

## Example: a sleeping Cobalt Strike beacon

From a public Windows 10 x64 sample, `windows.callstack --pid 14484`:

```
TID    Mode  Frame  Rip             Module          Symbol                            Confidence
14704  user  0      0x7fff828adb74  ntdll.dll       ntdll.dll!ZwDelayExecution+0x14   exact
14704  user  1      0x7fff7ffc629e  KERNELBASE.dll  KERNELBASE.dll!SleepEx+0x9e       exact
14704  user  2      0x12df42dce3b   UNKNOWN         0x12df42dce3b                     exact
```

The stack *is* the detection: shellcode called `Sleep()`, so the return address
points back into the shellcode itself. `windows.stackhunt` reports it as SH01
and SH02, and that address lands inside a region `malfind` independently flags.

## Detections

| ID | Rule | Catches |
|---|---|---|
| SH01 | Frame returns into private memory, not a mapped image | Shellcode, reflective loading |
| SH02 | Waiting thread with a private-memory frame in its wait chain | Sleeping implants and beacons |
| SH03 | Return address not preceded by a `call` | Stack spoofing (`--experimental`) |
| SH04 | Kernel entry from outside ntdll/win32u | Direct and indirect syscalls |
| SH05 | Stack does not reach the ntdll thread root | Truncation, thread hijacking |
| SH06 | Thread start address in private memory | Injected threads |
| SH07 | Frame executes code differing from the same module in other processes | Module stomping, patched code |
| SH08 | Frame executes from memory no VAD describes | VAD unlinking, process hollowing |
| SH09 | A frame's call site does not lead to the function above it | Forged stacks: ThreadStackSpoofer, SilentMoonwalk (`--experimental`) |
| SH10 | CONTEXT record staged to call VirtualProtect, NtContinue, SystemFunction032... | Ekko-style sleep masks |
| SH11 | Pending user APC to NtContinue, or into private memory | Foliage sleep masks, APC injection |
| SH12 | Raw stack slot returns into private memory where the unwind stopped early | Sleeping beacons past an unrecoverable frame (`--experimental`, heuristic) |

### Why `malfind` misses what StackHunter catches

A VAD records the protection a region was **allocated** with, not its current
protection. Modern loaders allocate memory `PAGE_READWRITE`, write the implant,
then `VirtualProtect` it to executable -- and the VAD keeps reading
`PAGE_READWRITE` forever. Any detection that asks the VAD "is this executable?"
is blind to that pattern by construction. `malfind` asks exactly that question.

StackHunter doesn't ask. A call-preceded return address into private memory is
direct evidence that code there *executed* -- it made a call, and something is
waiting to return into it. On the NimPlant sample, the implant sat in an 864 KiB
region its VAD recorded as `PAGE_READWRITE`; `malfind` reported nothing, while
StackHunter recovered the sleeping thread:

```
0  ntdll.dll!ZwDelayExecution+0x14   exact
1  KERNELBASE.dll!SleepEx+0x9e       exact
3  0x80509f9                         exact   <- NimPlant, VAD says RW
```

Every rule requires **positive** evidence. Memory that cannot be read is never
scored as suspicious -- a distinction that matters enormously on crash dumps,
where most user memory is absent.

## Validation

| Image | Expected | Result |
|---|---|---|
| Windows 10 19041, raw (clean) | no findings | 0 HIGH |
| Windows 10 x64 kernel crash dump (clean) | no findings | 0 HIGH |
| Cobalt Strike process injection | detect | **SH01 + SH02 on the beacon thread** |
| NimPlant v2 process injection | detect | **SH01 + SH02 + SH06 in both injected processes** |
| Cobalt Strike beacon stage | detect | **SH12 with `--experimental`**; default rules miss it (see below) |
| MasonRAT (.NET, masquerading as 7zFM.exe) | out of scope | MEDIUM on the RAT process: JIT code, would look the same in any .NET app |
| AsyncRAT (32-bit .NET, masquerading as chrome.exe) | out of scope | 0 findings |
| Unknown (abuse of built-in tools) | out of scope | 0 findings |

Precision against `malfind` on the Cobalt Strike image:

| | `malfind` | `windows.stackhunt` |
|---|---|---|
| Processes flagged | 4 | **1** |
| Items to triage | 1273 regions | **2 findings** |
| Noise | 220 .NET JIT regions, 163 EDR regions | none |

Both find the beacon. One of them buries it.

Against the existing Volatility plugins, on both malicious samples:

| | `malfind` | `suspicious_threads` | `windows.stackhunt` |
|---|---|---|---|
| Cobalt Strike injection (powershell.exe) | found, among 1273 regions | **missed** | **caught** |
| NimPlant (explorer.exe, msedge.exe) | **missed** | caught | **caught** |
| Cobalt Strike beacon stage (powershell.exe) | found | 125 findings in 62 processes, none on the beacon thread | **caught** (`--experimental`) |

`suspicious_threads` checks where a thread *started*; the Cobalt Strike beacon
thread started at an ordinary address, so only its live call stack gives it
away. `malfind` checks a region's recorded protection, which NimPlant's loader
left reading `PAGE_READWRITE`. StackHunter is the only one of the three that
catches both.

On the NimPlant image, upstream `windows.hollowprocesses` reports smartscreen as
hollowed because its VAD tree has no entry at the image base. That tree is
truncated -- it is also missing ntdll -- so the signal is a capture artifact.
StackHunter checks that the VAD tree is complete before treating a missing VAD
as evidence, and stays silent.

## How it works

Windows x64 has no frame-pointer convention, so every non-leaf function
publishes unwind data in the PE `.pdata`/`.xdata` sections. StackHunter locates
the `RUNTIME_FUNCTION` for each instruction pointer and replays its
`UNWIND_INFO` opcodes in reverse to recover the caller -- the same algorithm as
`RtlVirtualUnwind`, applied to captured memory.

Frames are reported with a confidence level:

- **exact** -- recovered from unwind tables.
- **heuristic** -- recovered by scanning the stack for call-preceded pointers
  into loaded modules, used when `.pdata` is paged out.

Function names come from each module's **export table**, read from the image in
memory: no PDB downloads and no network access. A name is only claimed when the
address is within a plausible distance of an export, so an unexported internal
function reports as `module+0xoffset` rather than being mislabelled.

## Limitations

- **x64 only.** 32-bit and WoW64 stacks are not unwound.
- Export-based symbols cover a module's public surface; private functions are
  reported as `module+offset`.
- On the Cobalt Strike beacon-stage sample the default rules miss the beacon:
  the thread sleeps in SleepEx, and SleepEx's unwind record is not in the
  capture in *any* process, so no exact unwind can step past it. The beacon's
  return address sits two slots up the stack; SH12 reads it there.
- Scope: StackHunter finds *code running from private memory* - injected
  shellcode, reflective loaders, sleeping beacons. Standalone RATs that hide by
  name and path (AsyncRAT as `AppData\Roaming\chrome.exe`, MasonRAT as
  `AppData\LocalLow\Microsoft\7zFM.exe`) run from their own file and are a job
  for path/masquerade checks, not stack analysis.
- .NET JIT code also lives in private memory. When a private frame is reached
  through the .NET runtime (its callee is clr.dll, mscorlib.ni.dll, ...) it is
  reported MEDIUM "likely JIT, triage"; shellcode that calls the OS directly
  stays HIGH.
- 32-bit (WoW64) stacks are not unwound.
- SH03, SH09 and SH12 are off by default. SH09 validates each call site against the
  frame above it; on two Windows 10 captures it still reports 6 false
  positives, most on the frame just above a system call. Live captures are
  smeared - the kernel's saved registers and the user stack can be copied
  moments apart - which can make a normal thread look forged.
- SH10/SH11 have no confirmed detection yet: neither test sample uses an
  Ekko- or Foliage-style sleep mask.
- Stacks through frame-pointer functions (e.g. `WaitForMultipleObjectsEx`) can
  lose accuracy past that frame; recovering the user's registers from the
  kernel stack would fix it.
- SH07 compares against other processes, so a module loaded in only one process
  has no reference.
- Detection rules that rest on "memory with no backing image" cannot see
  techniques that execute from legitimately mapped files.

## Tests

75 unit tests cover the unwinder, PE parsing, call-site validation, sleep-mask
artifacts, VAD-based image discovery and every detection rule. They run against
synthetic structures (hand-built PE headers, unwind tables and x64 machine
code) and need no memory image:

```sh
python tests/test_unwind.py      # x64 .pdata / UNWIND_INFO unwinder
python tests/test_pe.py          # export tables, image names
python tests/test_callsite.py    # SH09 call-site validation (real x64 code)
python tests/test_sleepmask.py   # SH10 staged CONTEXT parsing
python tests/test_images.py      # images recovered from the VAD tree
python tests/test_detect.py      # SH01-SH12 rules
```

## License

[Volatility Software License 1.0](LICENSE), matching Volatility 3 itself.
