# StackHunter plan

Target: 2026 Volatility Plugin Contest (deadline 2026-12-31, aiming for ~2026-12-15).

## Gap

- Linux has `linux.pscallstack`; Windows has no call stack plugin.
- Upstream PR #1816 ("Add Stack Plugin") only dumps raw stack bytes. A
  reviewer asked for real call stacks and the author declined for lack of time.
- Volatility 3 has no `.pdata` / `UNWIND_INFO` support at all.

## Architecture

```
plugins/windows/
├── callstack.py          # windows.callstack
├── stackhunt.py          # windows.stackhunt (detections)
└── stackhunter/
    ├── context.py        # starting register state: trap frames, switch frames
    ├── unwind.py         # x64 unwinder, no Volatility dependency
    └── detectors/        # one module per detection
tests/                    # unit tests + WinDbg golden comparisons
samples/                  # memory sample build scripts
```

## Unwinder

1. **Starting context.** User mode: the `_KTRAP_FRAME` directly below
   `_KTHREAD.InitialStack`, falling back to `_KTHREAD.TrapFrame`. Kernel mode:
   the switch frame at `_KTHREAD.KernelStack` for threads not on a CPU.
2. **Per frame.** Map RIP to its module, binary-search `RUNTIME_FUNCTION`
   entries, apply `UNWIND_INFO` codes (`PUSH_NONVOL`, `ALLOC_*`, `SET_FPREG`,
   `SAVE_NONVOL[_FAR]`, `SAVE_XMM128[_FAR]`, `PUSH_MACHFRAME`), follow chained
   entries. No entry means a leaf function: return address is `[RSP]`.
3. **Kernel to user.** Cross at `KiSystemCall64` through the trap frame.
4. **Fallback.** When `.pdata` is paged out, scan for call-preceded return
   addresses and mark those frames `confidence=heuristic`.
5. **Cache** parsed `.pdata` by (module base, timestamp) so shared DLLs are
   parsed once per image.

## Detections (`windows.stackhunt`)

| ID | Detection | Catches |
|---|---|---|
| SH01 | Frame returns into unbacked (non-image) memory | Shellcode, reflective loading |
| SH02 | Sleeping thread with timer/`NtContinue`/`Wait*` frames leading to non-executable private memory | Ekko, Foliage, sleep masks |
| SH03 | Return address not preceded by a `call`, or unwind data inconsistent with the stack | ThreadStackSpoofer, SilentMoonwalk |
| SH04 | Syscall issued from outside `ntdll`/`win32u` | Direct and indirect syscalls |
| SH05 | Truncated or impossible stack (no `RtlUserThreadStart` root) | Stack truncation, thread hijacking |
| SH06 | Start address and stack contents disagree | Module impersonation |

## Validation

Take a full kernel crash dump of a lab VM (NotMyFault or `.dump /f`).
Volatility reads crash dumps natively, so WinDbg and StackHunter analyse the
same file. Script `!process 0 1f` and diff every thread's frames. Target: at
least 95% frame agreement on x64 user stacks, published in the write-up.
Detections must produce zero high-severity hits on the clean baseline.

## Samples

Windows 11 24H2 primary, Windows 10 22H2 secondary. All built from public
open-source tooling inside isolated lab VMs.

| ID | Sample |
|---|---|
| S0 | Clean baseline |
| S1 | Ekko |
| S2 | Foliage |
| S3 | Havoc demon with sleep obfuscation |
| S4 | ThreadStackSpoofer |
| S5 | SilentMoonwalk |
| S6 | SysWhispers-style direct syscalls |

## Milestones

| Dates | Milestone |
|---|---|
| Oct 30 to Nov 2 | **M0** lab VMs, first crash dump, WinDbg diff pipeline, request CLA |
| Nov 3 to 16 | **M1** unwinder + x64 user stacks, ≥95% WinDbg agreement |
| Nov 17 to 23 | **M2** kernel stacks, kernel→user transition, symbols, renderers |
| Nov 24 to Dec 7 | **M3** SH01-SH06, malicious samples, zero FPs on baseline |
| Dec 8 to 14 | **M4** write-up, docs, demo |
| ~Dec 15 | Submit |
| Stretch | WoW64 stacks, upstream PR building on #1816 |

## Progress log

### 2026-10-31: thread context recovery

`windows.callstack` v0.1 recovers the saved user-mode RIP/RSP/RBP of each
thread. Smoke test on a Windows 10 19041 x64 image (1111 threads, 3.7 s):

- 851 contexts recovered, all from the trap frame below `InitialStack`.
- 828 RIPs sit on a syscall return (`ntdll`/`win32u` stub + 0x14).
- 8 are suspended threads parked at the same initial `ntdll` address.
- 15 are WoW64 threads (OneDrive) stopped in `wow64cpu` below 4 GB.
- Unrecovered: System (124), terminated (100), and kernel-only threads of the
  `MemCompression` and `Registry` minimal processes (+2 others).

### 2026-11-06: x64 unwinder + symbolized stack walk

Added `stackhunter/unwind.py`, a Volatility-independent x64 table unwinder:
`.pdata` exception-directory lookup, full `UNWIND_INFO` opcode replay
(`PUSH_NONVOL`, `ALLOC_SMALL/LARGE`, `SET_FPREG`, `SAVE_NONVOL[_FAR]`,
`SAVE_XMM128[_FAR]`, `PUSH_MACHFRAME`), chained-info recursion, and leaf
handling. Reads through a `read_mem` callback and resolves modules through a
`resolve_module` callback, so it unit-tests with no dump: `tests/test_unwind.py`
builds a synthetic PE + `.pdata` + `UNWIND_INFO` + stack (5/5 passing).

`windows.callstack` v0.2 wires it in: per-process module map (bisect over PEB
loader ranges), process-layer `read_mem`, and module+offset symbolization. Now
emits one row per frame (PID, Process, TID, Frame, Rip, Rsp, Module, Symbol).

Live run on the Win10 19041 image (powershell.exe, pid 3144): top frames
correct (ntdll wait stub -> KERNELBASE -> KERNEL32 thread-start thunk), module
symbolization working across ntdll/KERNELBASE/KERNEL32/win32u/USER32.

Added the call-preceded-return heuristic fallback (`_scan_for_return` +
`_call_preceded` in `unwind.py`): when table unwinding fails (paged-out
`.pdata`), scan the stack for the next in-module, call-preceded pointer. Frames
now carry a `trust` field ("exact"/"heuristic"), surfaced as the `Confidence`
column. Effect on the Win10 image: powershell thread 6648 went from ~2 frames
to 25+, walking clr.dll/mscorlib.ni.dll.

### 2026-11-06: detections (`windows.stackhunt`) + clean-baseline tuning

Added `stackhunter/detect.py` (Volatility-independent rules over unwound
frames, driven by predicate callbacks) and the `windows.stackhunt` plugin,
which supplies those predicates from the process layer, the PEB loader module
list and the VAD tree (file-backed vs private, plus VAD protection for
EXECUTE). Rules SH01-SH06 implemented; 12 unit tests in `tests/test_detect.py`.

Baseline tuning on the clean Win10 19041 image was the real work. Two
correctness bugs surfaced only by running it:

1. SH01/SH02/SH06 originally tested "private" memory. Stack and heap are
   private too, so a clean image produced a flood of HIGH hits on stack/heap
   pointers left in unwound frames. Fixed by requiring the region be
   **executable** and the target **call-preceded**. Regression tests added.
2. SH04 flagged every WoW64 thread: 32-bit processes legitimately enter the
   kernel via wow64cpu/wow64win, not ntdll. Added those to the allow-list.

SH03 (return not preceded by a call) produced 202 hits on the clean image, many
at page-aligned module bases that are unwinder artifacts. Demoted to LOW and
gated behind `--experimental`, off by default, pending WinDbg validation.

Clean-baseline result (whole image, default rules): **224 findings -> 1, and
21 HIGH -> 0**, meeting the "zero high-severity hits on baseline" gate. The one
remainder is SH05 on RuntimeBroker at 0x373221345c73656e - ASCII stack text
misread as a frame, i.e. an unwinder artifact.

Cross-checked against upstream `windows.malfind` on the same clean image, which
is the closest existing plugin and the natural comparison for the write-up:

| | malfind | windows.stackhunt |
|---|---|---|
| Processes flagged | 5 (MsMpEng, powershell, SearchApp, OneDrive, smartscreen) | 0 |
| Regions / findings | 294 regions | 0 HIGH |

Every malfind hit is a legitimate RWX region (Defender's engine, .NET JIT).
Positive control: for MsMpEng.exe, StackHunter's VAD classifier independently
counts **5 executable, non-file-backed regions - exactly matching malfind's 5
RWX regions**. So the rules are live; they decline to alert because *no thread's
call stack returns into those regions*.

That is the plugin's thesis in one measurement: malfind asks "is there
suspicious memory?", StackHunter asks "is anything actually executing from it?"
Requiring an execution path is what removes the false positives.

`_vad_ranges` now logs a warning if the protection lookup fails, because a
silent failure there would make every region look non-executable and quietly
disable SH01/SH02/SH06 - which would look identical to a clean result.

### 2026-11-06: second image (13Cubed Win10 x64 crash dump, captured 2025-03-07)

Tested against an independent system in a different dump format
(`PAGEDU64` kernel crash dump vs the raw image used so far). It exposed three
bugs that a single test image could never have shown, all with one root cause:
**missing information was being scored as evidence of malice.**

1. Module ranges were dropped when `BaseDllName` was paged out. Kernel crash
   dumps carry little user memory, so ntdll's name was unreadable while its
   range was fine - and discarding it made the whole range look unbacked.
   SH04 fired on 316 threads. Keep the range, leave the name unknown.
2. SH04 reported "no backing image" for any address it could not resolve. It
   now requires positive VAD evidence of private executable memory.
3. SH05 called a short stack truncated even when the walk had merely run out of
   readable pages. It now requires the final frame to resolve to a named module.

Processes with no loaded-module list at all are skipped: without it there is no
way to separate image-backed from injected code.

| | Image A (raw, 19041) | Image B (crash dump, 2025) |
|---|---|---|
| Findings | 1 | 595 -> **4** |
| HIGH | 0 | 316 -> **0** |

Image A unchanged, so no regression. Negative control on image B: `malfind`
flags RWX memory in OneDrive and MsMpEng only - the same benign Defender/JIT
pattern as image A - and StackHunter stays silent. Positive control: 149 of 160
processes were analysed (11 skipped), and for MsMpEng StackHunter independently
counts 15 executable non-file-backed regions. The rules are live and see that
memory; they decline to alert because no call stack returns into it.

Lesson worth stating in the write-up: a detection plugin must distinguish
"I looked and found nothing" from "I could not look". Conflating them turns
every incomplete dump into a wall of false positives.

### 2026-11-25: samples 4-6 (AsyncRAT, attack1, MasonRAT) - precision work

All three are out of StackHunter's scope (no code injection), which made them
an excellent false-positive test. Each first run raised HIGH findings; every
one traced to a state StackHunter had misread, and every fix replaced an
inference with something the system actually records:

| Image | First run | Cause | Fix | Now |
|---|---|---|---|---|
| AsyncRAT | 17 HIGH | 32-bit ntdll compared with 64-bit ntdll (WoW64 redirection gives both the SYSTEM32 path) | SH07 references keyed on (path, **base**) | 0 |
| | | corrupt name strings ('㼮噁䅃…') used as module names | names must look like names, from every source incl. the cross-process index | |
| | | smeared thread lists: TIDs 268/2352 under three processes, System's threads under the RAT | skip threads whose `Cid.UniqueProcess` is another process (670 skipped) | |
| attack1 | 1 HIGH | SkypeApp waiting on a page fault inside chakra.dll read as a foreign syscall | SH04 requires frame 0 to follow a `syscall`/`int 2e` instruction | 0 |
| MasonRAT | 5 HIGH | .NET JIT code in private memory (the RAT *is* a .NET app) | private frames reached through the .NET runtime are MEDIUM "likely JIT" | 0 HIGH, 5 MEDIUM on the RAT |

AsyncRAT (`AppData\Roaming\chrome.exe`, `GoogleUpdate.exe`) and MasonRAT
(`AppData\LocalLow\Microsoft\7zFM.exe`) hide by name and path; a path check
finds both in one line. StackHunter's MEDIUM on MasonRAT is honest about what
it is: right process, but evidence any .NET app would show.

The deleted samples (attack6, attack2, attack3) could not be re-run after these
fixes. By construction their HIGH hits survive - each private frame's callee is
KERNELBASE or ntdll, not the .NET runtime - but that is an argument, not a
measurement.

### 2026-11-27: final-build re-verification - all six Zenodo images

The argument above is now a measurement. All three deleted samples were
re-downloaded (size and MD5 checked against the Zenodo record) and run with the
final build, stderr checked on every run: 0 tracebacks, 0 deprecation warnings.

| Image | Default | --experimental | Notes |
|---|---|---|---|
| attack6 CS injection | SH01+SH02 HIGH, powershell 14484 tid 14704 @ 0x12df42dce3b | not re-run | only HIGH rows on the image |
| attack2 NimPlant | SH01+SH02+SH06 HIGH on explorer 5832 tid 2868 @ 0x80509f9 (start 0x8050000) and msedge 2684 tid 7880 @ 0x2772f7c09f9 (start 0x2772f7c0000) | same + 1 SH09 FP (WmiPrvSE 4240) | only HIGH rows on the image; SH06 now also fires |
| attack3 CS beacon stage | 0 HIGH, 1 SH05 MEDIUM | SH12 MEDIUM x3 on powershell 7300 tid 668: rsp+0x20/0xa0/0x190 -> region +0x19774/+0xce3b/+0x1fac6 | same offsets as attack6: same beacon build |
| AsyncRAT | 0 HIGH | 0 HIGH | |
| MasonRAT | 0 HIGH, MEDIUM on 7zFM.exe | not re-run | |
| attack1 | 0 findings | not re-run | |

NimPlant's full user stack now reaches the thread root:
`ZwDelayExecution -> SleepEx -> (ntdll, heuristic) -> 0x80509f9 -> BaseThreadInitThunk -> RtlUserThreadStart`.

Zero false HIGH under default rules on all six images. True-positive rate on
injected implants: 3 of 3 (2 by default, the beacon stage with
`--experimental`).

Observed while re-running attack3: `windows.callstack` does not use the
cross-process image borrowing that `stackhunt` has, so on this damaged capture
it stops after 2 frames and shows frame 0 as `ntdll.dll+0x9db74`, while
`stackhunt` resolves KERNELBASE and reaches SleepEx's RUNTIME_FUNCTION.
Candidate improvement: share `_ProcContext.read_mem` with `callstack`.

### 2026-11-24: third sample (Cobalt Strike beacon stage) - 3 of 3 with --experimental

Zenodo attack3. First default run: 25 HIGH, all false, all on system DLLs, and
the beacon missed. Fixed in order, each measured:

1. **VAD backing came from the file name.** System DLL regions here had
   unreadable names, so ntdll/win32u read as "private". Now taken from the
   kernel's PrivateMemory flag; an unreadable flag is unknown, never private.
   25 HIGH -> 0. Upstream `suspicious_threads` keeps this bug: 125 findings in
   62 processes on this image.
2. **Raw stack scan** found the beacon on powershell 7300 tid 668 at rsp+0xa0,
   inside malfind's region - but the walk stopped at frame 0: ntdll was not in
   the process's PEB list.
3. **Images from the VAD tree** (PE header or image file name), not only the
   PEB. ntdll then resolved; the walk stopped at KERNELBASE, whose name string
   was corrupt and header page absent.
4. **Cross-process image borrowing**: system DLLs share a base per boot, so a
   missing image page is read through another process mapping it. KERNELBASE
   and SleepEx's RUNTIME_FUNCTION resolved via pid 2004 - but SleepEx's
   UNWIND_INFO page is in no process's view of the capture. Exact unwinding
   cannot reach the beacon.
5. **SH12 (experimental)**: raw stack slots returning into private memory, only
   on waiting threads whose walk ended before ntdll's thread root. Catches the
   beacon. Corroboration: SH12 also fires on attack6's beacon at offsets
   +0xce3b/+0x19774/+0x1fac6 - identical offsets in attack3, same beacon build.

Also: SH05 rose to 77 once borrowing named more frames. It now stays silent
when the last frame's unwind data is missing (a capture gap, not a cut stack):
77 -> 1 on attack3.

| Image | Default | --experimental |
|---|---|---|
| attack6 CS injection | caught | caught |
| attack2 NimPlant | caught (2 processes) | caught |
| attack3 CS beacon stage | missed (unwind record absent) | **caught (SH12)** |
| HIGH false positives | **0 / 0 / 0** | SH09: 19 / 1 / 0 |
| SH12 false positives | - | 2 (Elastic's Go agents, attack6) |

### 2026-11-24: SH09 forged-stack detection, SH10/SH11 sleep-mask artifacts

Measured against the existing plugins first, to state originality honestly.
Upstream `windows.malware.suspicious_threads` already checks thread start
addresses (overlaps SH06), `direct/indirect_system_calls` overlap SH04's goal,
`unhooked_system_calls` overlaps SH07's idea. But on the two samples:
`suspicious_threads` misses the Cobalt Strike beacon (its thread started at a
normal address) and `malfind` misses NimPlant. StackHunter catches both.

**SH10** (CONTEXT records staged at VirtualProtect/NtContinue/SystemFunction032
entry points - Ekko) and **SH11** (user APCs to NtContinue or private memory -
Foliage, APC injection): 0 false positives on both images, no true positive
available yet. SH10 finds records by the fixed x64 segment-selector signature
and costs little (full-image runs 33-52 s).

**SH09** (call-site validation with capstone): does the CALL before each return
address lead, via thunks and tail jumps, to the frame above? Only proven
mismatches count; register calls and `jmp rax` dispatchers give no verdict.

| Version | False positives (2 images) | Cause found |
|---|---|---|
| v1 | 244 | validated frames after the unwinder had drifted |
| anchored prefix | 12 | (see below) |
| + leaf-function sweep | 6 | leaf functions have no unwind data and can be any length; KERNELBASE!Sleep jumps 16 bytes ahead to SleepEx |

Two hypotheses were tested and rejected along the way (hot/cold fragment
scanning, stale context of running threads); the measurements did not move. A
diagnostic of the remaining SearchIndexer case showed the stack slot above a
waiting syscall holding `__security_check_cookie`'s return address from the
caller's *epilogue* - the wait had already returned when the user stack page
was copied. Both trap-frame sources agree, so this is capture smear.

Decision (set before the final run): not zero, so SH09 ships behind
`--experimental`. It earned its keep regardless - it is a consistency check on
the unwinder and found two real validator bugs plus a real unwinder weakness
(frames past frame-pointer functions such as WaitForMultipleObjectsEx).

### 2026-11-23: NimPlant DETECTED - true-positive rate 2 of 2

The attack2 miss is solved, and it was never a capture problem.

A raw byte search found the Nim runtime string `fatal.nim` 16 times in attack2
and 0 times in the Cobalt Strike control, so the implant *was* resident.
`windows.vadyarascan` placed it in **explorer.exe** (and msedge.exe), in an
864 KiB private region at 0x8050000 whose VAD reads **PAGE_READWRITE**.

`windows.callstack` had recovered the implant thread all along:

```
TID 2868  0  ntdll!ZwDelayExecution+0x14   exact
          1  KERNELBASE!SleepEx+0x9e       exact
          3  0x80509f9                     exact   <- inside the RW region
```

The same shape as the Cobalt Strike beacon. SH01/SH02/SH06 discarded it because
they required the VAD to say EXECUTE.

**Root cause: a VAD records allocation-time protection, not current
protection.** RW-then-RX loaders leave it reading PAGE_READWRITE forever.
`malfind` asks the VAD the same question and misses the implant the same way.

Fix: for return frames and thread start addresses, require private memory at
*any* protection. A call-preceded return address is direct evidence of
execution and the VAD cannot veto it. The EXECUTE gate had been doing a second
job - blocking stale stack pointers, the first-week flood - so it is replaced
by a targeted guard: nothing returns into its own stack (same VAD as RSP).

Result:

| Image | Findings (HIGH) |
|---|---|
| attack2 NimPlant | explorer.exe 2868 and msedge.exe 7880: SH01+SH02+SH06 each |
| attack6 Cobalt Strike | powershell.exe 14704: SH01+SH02, unchanged |
| False positives | **none on either image** |

The two NimPlant copies corroborate each other: each thread starts at its
region base and sleeps returning to base+0x9f9 - the same implant, the same
function, at the same offset. Both processes also hold the C2 socket to
192.168.135.57:8070 and contain `fatal.nim`.

The earlier stomping, hollowing and capture-smear explanations were all wrong.
Each was inferred from what a VAD-based view could not see. The bytes and the
stack were right the whole time.

A stale test had to go: `test_sh01_ignores_non_executable_private_memory`
passed because its fixture hard-coded "private AND executable", so it tested
the fixture, not the plugin. Replaced by a stack-guard regression and a
NimPlant regression. 35 tests.

### 2026-11-23: SH08, and three more "unobservable is not absent" fixes

**SH08** - a frame executes from memory no VAD describes. Targets VAD unlinking
and hollowing, and trusts the kernel's VAD tree over the PEB module list, which
is user-mode data an attacker controls. First version fired 27 HIGH on attack2.
All 27 were false positives.

Root cause: **truncated VAD walks.** smartscreen 8112 had 86 VADs but only 11
file-backed, and no ntdll at all - while explorer in the same image had ntdll's
VAD where expected. svchost 3292 covered 94% of its modules but had lost five
unrelated DLLs clustered at 0x7fff49...-0x7fff4e.... A VAD tree is an AVL tree
keyed by address, so losing one subtree drops a contiguous band of neighbours.

A coverage threshold (90%) let partial truncation straight through. Replaced
with the rule the technique implies: **hiding means one thing is hidden.** SH08
fires only when ntdll is in the VAD tree and at most one PEB module lacks a VAD.

Worth stating in the write-up: upstream `windows.hollowprocesses` flags
smartscreen 8112 as hollowed on exactly this artifact ("no VAD at the image
base"). Control: it is silent on attack6. StackHunter suppresses it.

**SH07** OneDrive `MSVCP140.dll` hits, assumed benign for two weeks, now proven
false: OneDrive's bundled copy has SizeOfImage 0x8d000, identical to
System32's, so `(name, size)` keying compared different files. References are
now keyed on the full path; a module whose path is unreadable gets no verdict.

**Process bug, caught by the tests.** A patch to `run_all`'s signature failed to
apply while its body change did, so every thread raised NameError. Validation
runs used `2>/dev/null`, which turned the crash into a plausible "0 findings" -
the only tell was attack6 losing a beacon detection it had before. Validation
now checks stderr for tracebacks on every run.

| | attack2 HIGH | attack6 |
|---|---|---|
| SH08 v1 | 27 FP | 0 |
| + 90% coverage gate | 12 FP | 0 |
| + one-missing-module gate | 0 | 0 |
| SH07 path keying | 8 FP -> 0 | beacon unchanged |

Positive control: SH07 still compares code after the change (27 sites on
attack6), so the fix did not quietly disable the rule.

The attack2 miss is still unexplained. Hypothesis, unproven: 13 processes there
have truncated VAD trees against 3 in attack6, so the capture is heavily
smeared, and the injected region may sit in a subtree the capture lost.

### 2026-11-06: FIRST TRUE POSITIVE - sleeping Cobalt Strike beacon

Zenodo attack6 (`cobaltstrike_process_inj_Hard`), Windows 10 x64 raw image.
**SH01 and SH02 both fired on powershell.exe (pid 14484), thread 14704.**

The recovered stack is the detection, in three frames:

```
0  ntdll.dll!ZwDelayExecution+0x14   exact   <- the sleep syscall
1  KERNELBASE.dll!SleepEx+0x9e       exact   <- Sleep()
2  0x12df42dce3b  UNKNOWN            exact   <- returns into RWX shellcode
```

That is the canonical sleeping beacon: shellcode calls Sleep(), so the return
address on the stack points back into the shellcode itself. Frame 2 is `exact`
confidence - recovered from unwind tables, not the heuristic scan.

Independently corroborated: frame 2 lands inside 0x12df42d0000-0x12df4325fff,
one of the two regions `windows.malfind` flags in that process. Two different
methods, same memory.

**Precision against the incumbent, whole image:**

| | malfind | windows.stackhunt |
|---|---|---|
| Processes flagged | 4 | **1** |
| Items to triage | 1273 regions | **2 findings** |
| Noise | 220 regions in PhoneExperienceHost (.NET JIT), 163 in elastic-endpoint (EDR) | none |

malfind answers "where is there suspicious memory?" and buries the beacon among
383 benign JIT and EDR regions. StackHunter answers "what is executing from
it?", and only the beacon has a thread sleeping inside it. Requiring an
execution path is what removes the noise.

Standing true-positive rate: **1 of 2 samples**. See the attack2 entry below for
the miss, which is still unexplained.

### 2026-11-06: first true-positive test - FAILED, and why it matters

Ran the rules against a known-malicious sample for the first time: the Zenodo
"Memory Forensics Attack Simulation Dataset" (DOI 10.5281/zenodo.23575239),
attack2 - *"NimPlantv2 process injection, scheduled-task persistence, and
suspected outbound command-and-control activity"*, Windows 10 x64 raw image.

**Result: 0 HIGH findings. SH01/SH02/SH06 did not fire. This is a genuine
false negative on a known positive.**

Ground truth established independently of the plugin:
- `windows.netscan` shows **explorer.exe (pid 5832)** holding a connection to
  192.168.135.57:8070 - an internal host on a non-standard port. A legitimate
  shell process with outbound C2 is the injected host.
- `windows.vadinfo` shows explorer.exe has **zero executable VADs without a
  backing file**. Every executable region maps a real DLL.

So the implant's code is **file-backed**: this is module stomping, overwriting
a legitimately mapped DLL's code section in memory. That defeats the premise
SH01/SH02/SH06 are built on - "executable memory with no backing image" - by
construction, not by accident.

Two things worth stating plainly in the write-up:

1. **`windows.malfind` misses it too.** On this image malfind flags only
   MsMpEng/OneDrive/SearchApp/smartscreen - the identical benign set it flags
   on both clean images. The entire unbacked-executable-memory family of
   detection, upstream included, is blind to module stomping.
2. **SH03 is not a substitute.** With `--experimental` it produced 3 hits on
   the injected explorer.exe vs 1 on a clean services.exe. Suggestive, not a
   discriminator; it would not survive review as a detection.

Consequence - the next rule to build, and it is now evidence-driven:

> **SH07: in-memory code section differs from the on-disk image.** Compare a
> mapped module's `.text` in memory against the file it claims to come from.
> Module stomping cannot hide from this, because the whole technique depends on
> the memory copy diverging from disk. Pairs naturally with the unwinder: a
> frame returning into a stomped region is far stronger evidence than either
> signal alone.

Standing true-positive rate: still **0 of 1**. Known cause, concrete fix.

Still unproven: no malicious sample has been detected by these rules yet, so
the true-positive rate is unmeasured. Public corpora do not help here - the
Volatility sample list has exactly one x64 Windows image (Win7 SP1, clean) and
no x64 Windows malware images; Cridex/Shylock/R2D2/Zeus/Stuxnet are all XP x86
and predate the techniques SH01-SH06 target. Candidate sources are the
CyberDefenders Win10 x64 labs (Ramnit, Reveal - build 19041, QBot, RedLine) or
the lab samples S1-S6.

Known gaps (next, need WinDbg ground truth to tune):
- Heuristic can admit occasional false frames on the .NET/JIT path (popped
  managed data, returns into non-module JIT code shown as UNKNOWN). Tune
  against WinDbg; detections should weight `exact` frames.
- Function-name symbols (PDBs), kernel stacks + kernel->user transition.
