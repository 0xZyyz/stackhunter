# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Forensic indicators computed over an unwound thread stack.

Each rule takes already-recovered frames plus small predicate callbacks and
yields Finding records. Keeping this free of Volatility imports means the rules
are unit-testable against synthetic frames, and keeps the evidence logic
separate from how the evidence was gathered.

Predicates supplied by the caller:
    is_image(addr)          -> inside a loaded module (image-backed)
    is_unbacked_code(addr)  -> in committed, non-file-backed (private) memory,
                               at ANY protection. VAD protection is fixed at
                               allocation time, so an RW-then-RX implant reads
                               as PAGE_READWRITE forever; it cannot veto direct
                               evidence of execution. (Previously: executable,
                               region. Executability matters: the stack and the
                               heap are private too, but a return address can
                               never legitimately point at them, so requiring
                               EXECUTE is what separates real code from data.
    call_preceded(addr)     -> the bytes before addr end in a CALL instruction
    module_name(addr)       -> base name of the containing module, or None
"""

import collections

Finding = collections.namedtuple("Finding", "rule severity frame address detail")

# Modules that legitimately contain the user-mode side of a system call.
# WoW64 processes reach the kernel through the thunk layer rather than ntdll
# directly, so those modules are expected kernel-entry sites too.
SYSCALL_MODULES = frozenset({
    "ntdll.dll",
    "win32u.dll",
    "wow64.dll",
    "wow64cpu.dll",
    "wow64win.dll",
    "wow64base.dll",
})
THREAD_ROOT_MODULE = "ntdll.dll"

# Managed runtimes execute from private memory by design and routinely reach
# return sites that are not preceded by a CALL (JIT helpers, tail calls), so
# call-site rules would otherwise fire constantly inside them.
MANAGED_MODULES = frozenset({"clr.dll", "coreclr.dll", "mscorwks.dll"})


# Modules of the .NET runtime. JIT-compiled code lives in private memory and is
# reached *through* these; injected shellcode calls the OS directly.
_RUNTIME_MODULES = frozenset({
    "clr.dll", "coreclr.dll", "clrjit.dll", "mscorwks.dll", "mscoreei.dll",
    "mscorlib.ni.dll", "system.private.corelib.dll",
})


def _callee_is_managed_runtime(frames, i, module_name):
    """True when frame i's callee (frame i-1) is .NET runtime or NGEN code.

    MasonRAT (a .NET RAT masquerading as 7zFM.exe) slept in JIT code whose
    callee was mscorlib.ni.dll; the Cobalt Strike beacon's private frame called
    KERNELBASE!SleepEx directly. Same shape in private memory, different
    caller-callee relationship - and any legitimate .NET app shows the first.
    """
    if module_name is None or i == 0:
        return False
    name = (module_name(frames[i - 1].rip) or "").lower()
    return name in _RUNTIME_MODULES or name.endswith(".ni.dll")


def _returns_into_private(frame, is_image, is_unbacked_code, call_preceded,
                          in_own_stack):
    """True when a return frame lands in private memory as genuine code.

    Three conditions, each carrying weight:
      * private, non-file-backed memory (at ANY protection - see module doc);
      * the bytes before the address are a CALL, so it is a real return
        address rather than a value the walk popped by mistake;
      * it is not the thread's own stack, the classic source of
        return-address-shaped garbage in private memory.
    """
    rip = frame.rip
    if is_image(rip) or not is_unbacked_code(rip) or not call_preceded(rip):
        return False
    if in_own_stack is not None and in_own_stack(rip, frame.rsp):
        return False
    return True


def unbacked_frames(frames, is_image, is_unbacked_code, call_preceded,
                    in_own_stack=None, module_name=None):
    """SH01: a frame returns into private memory, not a mapped image.

    Legitimate return addresses live inside a mapped module. A return into a
    private region means code was written into memory at run time and has
    executed - it called out, and something is waiting to return into it.

    The VAD's protection is deliberately not consulted: it is fixed at
    allocation time, and RW-then-RX loaders leave it reading PAGE_READWRITE.

    Managed processes JIT into private memory too, so hits inside a .NET
    process still need triage rather than being treated as a verdict.
    """
    for i, frame in enumerate(frames):
        if i == 0:
            continue
        if _returns_into_private(frame, is_image, is_unbacked_code,
                                 call_preceded, in_own_stack):
            if _callee_is_managed_runtime(frames, i, module_name):
                yield Finding("SH01", "MEDIUM", i, frame.rip,
                              "return target is private memory reached through the "
                              ".NET runtime - likely JIT code, triage")
            else:
                yield Finding("SH01", "HIGH", i, frame.rip,
                              "return target is private memory, not a mapped image")


def sleeping_with_unbacked(frames, waiting, is_image, is_unbacked_code,
                           call_preceded, in_own_stack=None, module_name=None):
    """SH02: a waiting thread whose chain passes through private code.

    A thread parked in a wait while part of its stack returns into private
    memory is the shape left by periodic-sleep implants that stay resident
    between wakeups. Both the Cobalt Strike and NimPlant samples present as
    ZwDelayExecution -> SleepEx -> <implant>.
    """
    if not waiting:
        return
    for i, frame in enumerate(frames):
        if i == 0:
            continue
        if _returns_into_private(frame, is_image, is_unbacked_code,
                                 call_preceded, in_own_stack):
            if _callee_is_managed_runtime(frames, i, module_name):
                yield Finding("SH02", "MEDIUM", i, frame.rip,
                              "waiting thread whose private-memory frame is reached "
                              "through the .NET runtime - likely JIT code, triage")
            else:
                yield Finding("SH02", "HIGH", i, frame.rip,
                              "waiting thread with a private-memory frame in its wait chain")
            return


def non_call_returns(frames, is_image, call_preceded, module_name):
    """SH03: a table-recovered return address is not preceded by a CALL.

    If unwind data says the caller returns to address X, the bytes before X
    should be a CALL. Managed runtime modules are skipped because their JIT
    helpers and tail calls legitimately break that assumption.

    Reported LOW and gated behind run_all's ``include_experimental``: on a clean
    Windows 10 image this rule produced 202 hits, many at page-aligned module
    bases that are unwinder artifacts rather than real return addresses. It
    stays off by default until the unwinder is validated frame-by-frame against
    WinDbg; tail calls in native code are a further source of noise.
    """
    for i, frame in enumerate(frames):
        if i == 0 or frame.trust != "exact":
            continue
        rip = frame.rip
        if not is_image(rip):
            continue
        name = (module_name(rip) or "").lower()
        if name in MANAGED_MODULES or name.endswith(".ni.dll"):
            continue
        if not call_preceded(rip):
            yield Finding(
                "SH03", "LOW", i, rip,
                "return address is not preceded by a call instruction",
            )


def foreign_syscall(frames, waiting, is_image, is_unbacked_code, module_name,
                    syscall_preceded=None):
    """SH04: kernel entry from outside ntdll/win32u.

    For a thread blocked in a wait, the saved user RIP is the instruction after
    the syscall that entered the kernel. On Windows that site lives in ntdll or
    win32u; anywhere else means the syscall was issued directly by other code.
    """
    if not frames or not waiting:
        return
    rip = frames[0].rip
    if syscall_preceded is not None and not syscall_preceded(rip):
        # The thread entered the kernel some other way - typically a page fault
        # it is now waiting on. attack1: SkypeApp waited with frame 0 inside
        # chakra.dll, which read as a "foreign syscall" until checked: a real
        # syscall return site always follows a syscall (0F 05) instruction.
        return
    name = module_name(rip)
    if name is None:
        # The address resolved to no named module. That is not itself
        # suspicious: in a kernel crash dump most user memory is absent, so
        # legitimate ntdll entries look unresolvable. Only report it when the
        # VAD positively says the memory is private and executable - absence of
        # evidence is not evidence of a foreign syscall.
        if not is_image(rip) and is_unbacked_code(rip):
            yield Finding(
                "SH04", "HIGH", 0, rip,
                "kernel entry from executable private memory",
            )
        return
    if name.lower() not in SYSCALL_MODULES:
        yield Finding(
            "SH04", "HIGH", 0, rip,
            f"kernel entry from {name}, not ntdll/win32u",
        )


def truncated_stack(frames, module_name, min_frames=3, walk_gap=False):
    """SH05: the walk never reaches the ntdll thread root.

    A complete user thread stack bottoms out in ntdll. A very short stack that
    ends elsewhere suggests the chain was cut or never started there.
    Conservative on purpose: unwind gaps also shorten stacks, so this is an
    indicator to triage, not a verdict.
    """
    if not frames or len(frames) > min_frames:
        return
    if walk_gap:
        # The walk stopped because the last frame's unwind data is missing from
        # the capture. That is a gap in what we can see, not a cut stack. (With
        # cross-process image borrowing more frames gained names, and SH05 rose
        # from 22 to 77 MEDIUM on attack3 - nearly all of them gaps like this.)
        return
    last = frames[-1]
    name = module_name(last.rip)
    if name is None:
        # The final frame resolved to no named module, so the walk may simply
        # have run out of readable memory. A short stack is only evidence of
        # truncation when we could actually see where it ended.
        return
    if name.lower() != THREAD_ROOT_MODULE:
        yield Finding(
            "SH05", "MEDIUM", len(frames) - 1, last.rip,
            f"stack of {len(frames)} frame(s) does not reach the ntdll root",
        )


def modified_module_code(frames, code_differs):
    """SH07: a frame executes code that differs from the same module elsewhere.

    Module stomping writes an implant into a legitimately mapped DLL, so the
    memory stays file-backed and every "unbacked memory" rule is blind to it.
    But a shared system DLL must be byte-identical in every process that maps
    it, so the dump carries its own reference copy: compare this process's
    bytes against the same module in other processes and the stomped one is the
    outlier.

    ``code_differs(addr)`` returns a detail string when the bytes at ``addr``
    disagree with the consensus from other processes, else None. Frame 0 is
    included here - unlike the return-address rules - because it is where the
    thread was actually executing, which is the strongest evidence of all.
    """
    for i, frame in enumerate(frames):
        detail = code_differs(frame.rip)
        if detail:
            yield Finding("SH07", "HIGH", i, frame.rip, detail)


# Highest user-mode address on x64 Windows (exclusive).
USER_SPACE_LIMIT = 0x0000800000000000


def vadless_execution(frames, has_vad, is_readable, call_preceded, module_name):
    """SH08: a frame executes from memory that no VAD describes.

    Every legitimate user-mode allocation - image, mapped file, heap, stack - is
    recorded in a VAD, the kernel's own map of the address space. Code that is
    readable through the page tables yet absent from the VAD tree has been
    hidden from it: the VAD node was unlinked, or the original image was
    replaced underneath the loader's records (process hollowing).

    The PEB module list is user-mode data an attacker controls, so if it still
    claims an image at that address the name is reported, never trusted. That
    distinction is the whole rule: SH01 asks the PEB "is this an image?" and is
    told yes; the VAD tree knows better.
    """
    for i, frame in enumerate(frames):
        rip = frame.rip
        if not 0 < rip < USER_SPACE_LIMIT:
            continue
        if has_vad(rip) or not is_readable(rip):
            continue
        # A genuine return target follows a CALL. This keeps values a walk can
        # pop by mistake (0x48, stale data) from being reported as code.
        if i > 0 and not call_preceded(rip):
            continue
        claimed = module_name(rip)
        detail = "frame executes from memory no VAD describes"
        if claimed:
            detail += f" (PEB claims it is {claimed})"
        yield Finding("SH08", "HIGH", i, rip, detail)


def unbacked_start_address(start_address, is_image, is_unbacked_code):
    """SH06: the thread's start address is in private executable memory.

    Threads created by the loader start inside a mapped image. A start address
    in a private executable region means the entry point was placed in memory
    at run time. No call-site check here: an entry point is not a return.
    """
    if not start_address:
        return
    if not is_image(start_address) and is_unbacked_code(start_address):
        yield Finding(
            "SH06", "HIGH", -1, start_address,
            "thread start address is executable private memory, not a mapped image",
        )


def spoofed_call_sites(frames, call_site_mismatch, is_image):
    """SH09: a frame's call site does not lead to the function above it.

    Validation covers only the stack's *anchored prefix*: the unbroken run from
    frame 0 in which every frame was recovered by table unwinding and lands in a
    loaded module. Past the first heuristic or out-of-module frame the walk's
    stack pointer is no longer trustworthy, so neighbouring frames are not
    known to be caller and callee, and checking them reports the walker's own
    drift as forgery. (On a clean Windows 10 image that drift produced 240+
    false positives.) A forged frame meant to survive unwinding stays inside
    the prefix, which is where it has to be checked.

    ``call_site_mismatch(caller_ret, callee_rip)`` returns a detail string only
    for a proven mismatch.
    """
    if not frames or not is_image(frames[0].rip):
        return
    for i in range(1, len(frames)):
        caller, callee = frames[i], frames[i - 1]
        if caller.trust != "exact" or not is_image(caller.rip):
            return  # anchored prefix ends here
        detail = call_site_mismatch(caller.rip, callee.rip)
        if detail:
            yield Finding("SH09", "HIGH", i, caller.rip, detail)


def staged_contexts(contexts, symbol_at, classify):
    """SH10: CONTEXT records staged to call sleep-mask APIs.

    ``contexts`` is an iterable of (address, Context). ``symbol_at(addr)``
    returns (module, function, delta) or None. Only an RIP exactly at a
    function's entry (delta 0) counts: a captured CONTEXT points into code that
    was running, a staged one points at the call it will make.
    """
    for address, ctx in contexts:
        sym = symbol_at(ctx.rip)
        if not sym or sym[2] != 0:
            continue
        module, function, _ = sym
        severity = classify(function)
        if severity:
            yield Finding(
                "SH10", severity, -1, address,
                f"CONTEXT staged to call {module}!{function} "
                f"(rcx={ctx.rcx:#x} rdx={ctx.rdx:#x} r8={ctx.r8:#x}) - sleep-mask chain",
            )


def suspicious_apcs(apcs, is_image, is_unbacked_code, symbol_at):
    """SH11: a pending user-mode APC that resumes a CONTEXT or runs private code.

    ``apcs`` is an iterable of (normal_routine, normal_context). Foliage-style
    sleep masks queue APCs whose routine is NtContinue, each resuming a staged
    CONTEXT. APC injection queues a routine that lives in private memory -
    directly, or as the callback RtlDispatchAPC is handed.
    """
    for routine, context in apcs:
        sym = symbol_at(routine) if routine else None
        name = sym[1].lower() if sym and sym[2] == 0 else ""
        if name in ("ntcontinue", "zwcontinue"):
            yield Finding("SH11", "HIGH", -1, routine,
                          f"user APC queued to {sym[0]}!{sym[1]} (context {context:#x})"
                          " - resumes a staged CONTEXT")
        elif routine and not is_image(routine) and is_unbacked_code(routine):
            yield Finding("SH11", "HIGH", -1, routine,
                          "user APC routine is in private memory - APC injection")
        elif name in ("rtldispatchapc", "basedispatchapc") and context \
                and not is_image(context) and is_unbacked_code(context):
            yield Finding("SH11", "HIGH", -1, context,
                          "user APC dispatches to a callback in private memory - APC injection")


def raw_stack_returns(values, waiting, walk_complete, is_image, is_unbacked_code,
                      call_preceded, in_own_stack=None, limit=3):
    """SH12 (experimental): raw stack slots returning into private memory.

    Used only where exact unwinding stopped early on a waiting thread. On
    attack3 a sleeping Cobalt Strike beacon sat at rsp+0xa0 of a thread whose
    walk could not pass SleepEx: SleepEx's unwind record is in no process's
    view of the capture. Reading the stack directly finds it - the technique
    live tools such as Hunt-Sleeping-Beacons use.

    Heuristic and experimental: a raw slot may be stale, and managed (.NET)
    threads legitimately return into JIT code in private memory. Guards: the
    thread must be waiting, the walk incomplete, the value call-preceded and
    not inside the thread's own stack.

    ``values`` is an iterable of (offset, value, rsp_of_slot).
    """
    if not waiting or walk_complete:
        return
    seen = set()
    for offset, value, slot_rsp in values:
        if value in seen or not value:
            continue
        if is_image(value) or not is_unbacked_code(value) or not call_preceded(value):
            continue
        if in_own_stack is not None and in_own_stack(value, slot_rsp):
            continue
        seen.add(value)
        yield Finding(
            "SH12", "MEDIUM", -1, value,
            f"raw stack slot rsp+{offset:#x} holds a call-preceded return into "
            "private memory (heuristic: the unwind stopped before reaching it)",
        )
        if len(seen) >= limit:
            return


def run_all(frames, waiting, start_address, is_image, is_unbacked_code,
            call_preceded, module_name, include_experimental=False,
            code_differs=None, has_vad=None, is_readable=None, syscall_preceded=None,
            in_own_stack=None, call_site_mismatch=None,
            walk_gap=False, walk_complete=True, raw_stack=None):
    """Run every rule for one thread and return the findings, highest first.

    ``include_experimental`` enables rules that are not yet quiet enough on a
    clean image (SH03, SH09). Defaults off so a clean baseline stays clean.
    """
    findings = []
    findings += list(
        unbacked_frames(frames, is_image, is_unbacked_code, call_preceded,
                        in_own_stack, module_name)
    )
    findings += list(
        sleeping_with_unbacked(
            frames, waiting, is_image, is_unbacked_code, call_preceded,
            in_own_stack, module_name,
        )
    )
    if include_experimental:
        findings += list(
            non_call_returns(frames, is_image, call_preceded, module_name)
        )
    findings += list(
        foreign_syscall(frames, waiting, is_image, is_unbacked_code, module_name,
                        syscall_preceded)
    )
    findings += list(truncated_stack(frames, module_name, walk_gap=walk_gap))
    findings += list(unbacked_start_address(start_address, is_image, is_unbacked_code))
    if code_differs is not None:
        findings += list(modified_module_code(frames, code_differs))
    # SH09 is experimental: on two clean-ish Windows 10 captures it still raises
    # 6 false positives after every validator fix, most of them on the frame
    # just above a system call, where capture smear (kernel and user pages
    # copied moments apart) leaves the stack slot overwritten.
    if include_experimental and call_site_mismatch is not None:
        findings += list(spoofed_call_sites(frames, call_site_mismatch, is_image))
    if include_experimental and raw_stack is not None:
        findings += list(raw_stack_returns(
            raw_stack, waiting, walk_complete, is_image, is_unbacked_code,
            call_preceded, in_own_stack))
    if has_vad is not None and is_readable is not None:
        findings += list(
            vadless_execution(frames, has_vad, is_readable, call_preceded, module_name)
        )
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(key=lambda f: (order.get(f.severity, 9), f.rule, f.frame))
    return findings
