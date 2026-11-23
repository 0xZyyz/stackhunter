# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for the detection rules, using synthetic frames and predicates.

Run: python tests/test_detect.py   (or: python -m pytest tests/test_detect.py)
"""

import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import detect  # noqa: E402
import unwind  # noqa: E402

IMAGE = 0x7FF800000000      # inside a "loaded module"
PRIVATE = 0x1F0000000       # private, non-image region (any VAD protection)
STACK_LO, STACK_HI = 0x1F0008000, 0x1F000FFFF   # the thread's own stack region
STACK_ADDR = 0x1F0009000    # a return-address-shaped value on that stack
NTDLL = IMAGE + 0x1000


def frame(rip, trust="exact"):
    return unwind.Frame(rip, 0x1000, 0x2000, trust)


def is_image(addr):
    return addr >= IMAGE


def is_unbacked_code(addr):
    """Private, non-file-backed memory at ANY protection - mirrors the plugin.

    It used to model "private AND executable", which made the old regression
    test pass by testing this fixture rather than the plugin.
    """
    return not is_image(addr)


def in_own_stack(addr, rsp):
    return STACK_LO <= addr <= STACK_HI and STACK_LO <= rsp <= STACK_HI


def module_name(addr):
    return "ntdll.dll" if is_image(addr) else None


def always_call(_addr):
    return True


def never_call(_addr):
    return False


def test_sh01_flags_private_return_target():
    frames = [frame(NTDLL), frame(PRIVATE)]
    hits = list(detect.unbacked_frames(frames, is_image, is_unbacked_code, always_call))
    assert len(hits) == 1
    assert hits[0].rule == "SH01" and hits[0].frame == 1
    assert hits[0].address == PRIVATE


def test_sh01_ignores_frame_zero():
    """Frame 0 is the saved RIP, not a return address, so it is not a SH01."""
    frames = [frame(PRIVATE)]
    assert list(detect.unbacked_frames(frames, is_image, is_unbacked_code, always_call)) == []


def test_sh02_requires_waiting_thread():
    frames = [frame(NTDLL), frame(PRIVATE)]
    assert list(detect.sleeping_with_unbacked(frames, False, is_image, is_unbacked_code, always_call)) == []
    hits = list(detect.sleeping_with_unbacked(frames, True, is_image, is_unbacked_code, always_call))
    assert len(hits) == 1 and hits[0].rule == "SH02"


def test_sh03_flags_return_without_call():
    frames = [frame(NTDLL), frame(IMAGE + 0x2000)]
    assert list(detect.non_call_returns(frames, is_image, always_call, module_name)) == []
    hits = list(detect.non_call_returns(frames, is_image, never_call, module_name))
    assert len(hits) == 1 and hits[0].rule == "SH03"


def test_sh03_skips_heuristic_frames():
    """Heuristic frames are call-preceded by construction; only exact ones count."""
    frames = [frame(NTDLL), frame(IMAGE + 0x2000, trust="heuristic")]
    assert list(detect.non_call_returns(frames, is_image, never_call, module_name)) == []


def test_sh04_flags_entry_outside_ntdll():
    frames = [frame(NTDLL)]
    assert list(detect.foreign_syscall(frames, True, is_image, is_unbacked_code, module_name)) == []

    def other_module(_addr):
        return "other.dll"

    hits = list(detect.foreign_syscall(frames, True, is_image, is_unbacked_code, other_module))
    assert len(hits) == 1 and hits[0].rule == "SH04"


def test_sh04_flags_entry_from_unbacked_memory():
    frames = [frame(PRIVATE)]
    hits = list(detect.foreign_syscall(frames, True, is_image, is_unbacked_code, module_name))
    assert len(hits) == 1 and hits[0].rule == "SH04"


def test_sh05_flags_short_stack_not_rooted_in_ntdll():
    def kernel32(_addr):
        return "KERNEL32.DLL"

    hits = list(detect.truncated_stack([frame(IMAGE)], kernel32))
    assert len(hits) == 1 and hits[0].rule == "SH05"
    # Rooted in ntdll -> no finding.
    assert list(detect.truncated_stack([frame(NTDLL)], module_name)) == []


def test_sh06_flags_private_start_address():
    assert list(detect.unbacked_start_address(NTDLL, is_image, is_unbacked_code)) == []
    hits = list(detect.unbacked_start_address(PRIVATE, is_image, is_unbacked_code))
    assert len(hits) == 1 and hits[0].rule == "SH06"


def test_run_all_sorts_high_severity_first():
    frames = [frame(NTDLL), frame(PRIVATE)]
    findings = detect.run_all(
        frames, True, PRIVATE, is_image, is_unbacked_code, always_call, module_name
    )
    assert findings, "expected findings"
    assert findings[0].severity == "HIGH"
    rules = {f.rule for f in findings}
    assert {"SH01", "SH02", "SH06"} <= rules


def test_sh01_ignores_returns_into_own_stack():
    """Regression: stale return-address-shaped values on the thread's stack.

    The first clean baseline flooded with SH01 hits on stack pointers. The
    guard was "require EXECUTE" - which NimPlant proved wrong (next test) - so
    the guard is now: nothing legitimately returns into its own stack.
    """
    stack_frame = unwind.Frame(STACK_ADDR, STACK_LO + 0x100, 0, "exact")
    frames = [frame(NTDLL), stack_frame]
    assert list(detect.unbacked_frames(
        frames, is_image, is_unbacked_code, always_call, in_own_stack)) == []


def test_sh01_flags_rw_private_memory_nimplant():
    """Regression: NimPlant slept in a region whose VAD reads PAGE_READWRITE.

    The loader allocated it RW and flipped it to RX; the VAD keeps the
    allocation-time value. A call-preceded return frame there is direct
    evidence of execution, so VAD protection must not veto it. The EXECUTE
    gate missed this sample, as does malfind.
    """
    frames = [frame(NTDLL), frame(PRIVATE)]
    hits = list(detect.unbacked_frames(
        frames, is_image, is_unbacked_code, always_call, in_own_stack))
    assert len(hits) == 1 and hits[0].rule == "SH01"


def test_sh02_flags_sleeping_rw_implant():
    """The NimPlant thread: waiting, returning into RW-recorded private code."""
    frames = [frame(NTDLL), frame(PRIVATE)]
    hits = list(detect.sleeping_with_unbacked(
        frames, True, is_image, is_unbacked_code, always_call, in_own_stack))
    assert len(hits) == 1 and hits[0].rule == "SH02"


def test_sh01_requires_call_preceded_target():
    frames = [frame(NTDLL), frame(PRIVATE)]
    assert list(
        detect.unbacked_frames(frames, is_image, is_unbacked_code, never_call)
    ) == []


def test_sh04_ignores_unresolvable_but_not_private_memory():
    """Regression: a kernel crash dump carries little user memory, so ntdll
    entries resolve to no module. That is absence of evidence, not a foreign
    syscall; without positive VAD evidence SH04 must stay silent."""
    def unknown_module(_addr):
        return None

    def never_unbacked(_addr):
        return False

    frames = [frame(NTDLL)]   # in an image, but unnamed
    assert list(
        detect.foreign_syscall(frames, True, is_image, never_unbacked, unknown_module)
    ) == []


def test_sh07_flags_frames_in_divergent_code():
    """SH07 catches module stomping, which every unbacked-memory rule misses."""
    stomped = IMAGE + 0x5000

    def code_differs(addr):
        return "code differs" if addr == stomped else None

    frames = [frame(NTDLL), frame(stomped)]
    hits = list(detect.modified_module_code(frames, code_differs))
    assert len(hits) == 1
    assert hits[0].rule == "SH07" and hits[0].address == stomped


def test_sh07_includes_frame_zero():
    """Frame 0 is where the thread was executing - the strongest evidence."""
    def always(_addr):
        return "code differs"

    hits = list(detect.modified_module_code([frame(NTDLL)], always))
    assert len(hits) == 1 and hits[0].frame == 0


def test_sh07_silent_when_code_matches():
    def never(_addr):
        return None

    assert list(detect.modified_module_code([frame(NTDLL)], never)) == []


HIDDEN = 0x7FF64CEB7D21   # mapped and executing, but absent from the VAD tree


def _no_vad_at_hidden(addr):
    return addr != HIDDEN


def _readable(addr):
    return addr > 0x10000


def _claims_smartscreen(addr):
    return "smartscreen.exe" if addr == HIDDEN else None


def test_sh08_flags_execution_from_vadless_memory():
    """The attack2 hollowing: the PEB claims an image the VAD tree never saw."""
    frames = [frame(NTDLL), frame(HIDDEN)]
    hits = list(detect.vadless_execution(
        frames, _no_vad_at_hidden, _readable, always_call, _claims_smartscreen))
    assert len(hits) == 1
    assert hits[0].rule == "SH08" and hits[0].address == HIDDEN
    assert "smartscreen.exe" in hits[0].detail   # reported, not trusted


def test_sh08_silent_when_vad_exists():
    def every_address_has_vad(_addr):
        return True

    frames = [frame(NTDLL), frame(HIDDEN)]
    assert list(detect.vadless_execution(
        frames, every_address_has_vad, _readable, always_call, module_name)) == []


def test_sh08_ignores_unreadable_garbage_frames():
    """Regression: a walk can pop 0x48. No VAD covers it, but it is not code.

    Only the garbage address lacks a VAD, so this isolates the case it names:
    0x48 must be skipped for being unreadable, not reported as hidden code.
    """
    def vads_except_garbage(addr):
        return addr != 0x48

    frames = [frame(NTDLL), frame(0x48)]
    assert list(detect.vadless_execution(
        frames, vads_except_garbage, _readable, always_call, module_name)) == []


def test_sh08_requires_call_preceded_return_target():
    frames = [frame(NTDLL), frame(HIDDEN)]
    assert list(detect.vadless_execution(
        frames, _no_vad_at_hidden, _readable, never_call, _claims_smartscreen)) == []


def test_sh08_ignores_kernel_addresses():
    """Kernel memory is never in a process VAD tree; that is not an anomaly."""
    def no_vads(_addr):
        return False

    kernel = frame(0xFFFFF8064E805AB6)
    assert list(detect.vadless_execution(
        [kernel], no_vads, _readable, always_call, module_name)) == []


# ---- SH09 / SH10 / SH11 ----------------------------------------------------

def test_sh09_flags_proven_call_site_mismatch():
    def mismatch(caller, callee):
        return "call does not lead to callee" if caller == IMAGE + 0x2000 else None

    frames = [frame(NTDLL), frame(IMAGE + 0x2000)]
    hits = list(detect.spoofed_call_sites(frames, mismatch, is_image))
    assert len(hits) == 1 and hits[0].rule == "SH09" and hits[0].frame == 1


def test_sh09_skips_heuristic_frames():
    """Only table-unwound frames are known to be adjacent to the one above."""
    def always(_c, _e):
        return "mismatch"

    frames = [frame(NTDLL), frame(IMAGE + 0x2000, trust="heuristic")]
    assert list(detect.spoofed_call_sites(frames, always, is_image)) == []


class _Ctx:
    def __init__(self, rip):
        self.rip, self.rcx, self.rdx, self.r8 = rip, 0x8050000, 0xD8000, 4


def _symbols(table):
    return lambda addr: table.get(addr)


def test_sh10_flags_context_staged_at_api_entry():
    sym = _symbols({0x7FF0: ("KERNELBASE.dll", "VirtualProtect", 0)})
    hits = list(detect.staged_contexts([(0x9000, _Ctx(0x7FF0))], sym,
                                       lambda n: "HIGH" if n == "VirtualProtect" else None))
    assert len(hits) == 1 and hits[0].rule == "SH10"
    assert "rcx=0x8050000" in hits[0].detail


def test_sh10_ignores_captured_context_mid_function():
    """A real captured CONTEXT points inside running code, not at an entry."""
    sym = _symbols({0x7FF0: ("KERNELBASE.dll", "VirtualProtect", 0x1A)})
    assert list(detect.staged_contexts([(0x9000, _Ctx(0x7FF0))], sym,
                                       lambda n: "HIGH")) == []


def test_sh11_flags_apc_to_ntcontinue():
    sym = _symbols({0x7FF8: ("ntdll.dll", "NtContinue", 0)})
    hits = list(detect.suspicious_apcs([(0x7FF8, 0x9000)], is_image,
                                       is_unbacked_code, sym))
    assert len(hits) == 1 and hits[0].rule == "SH11"


def test_sh11_flags_apc_routine_in_private_memory():
    hits = list(detect.suspicious_apcs([(PRIVATE, 0)], is_image,
                                       is_unbacked_code, _symbols({})))
    assert len(hits) == 1 and "APC injection" in hits[0].detail


def test_sh11_flags_rtldispatchapc_with_private_callback():
    sym = _symbols({NTDLL: ("ntdll.dll", "RtlDispatchAPC", 0)})
    hits = list(detect.suspicious_apcs([(NTDLL, PRIVATE)], is_image,
                                       is_unbacked_code, sym))
    assert len(hits) == 1 and hits[0].address == PRIVATE


def test_sh11_ignores_ordinary_apc():
    sym = _symbols({NTDLL: ("ntdll.dll", "RtlDispatchAPC", 0)})
    assert list(detect.suspicious_apcs([(NTDLL, IMAGE + 0x4000)], is_image,
                                       is_unbacked_code, sym)) == []


def test_sh09_stops_at_first_out_of_module_frame():
    """Regression: past a garbage frame the walk has drifted, so neighbours are
    no longer caller and callee. On clean Windows 10 checking them anyway
    reported the unwinder's own drift as 240+ forged frames."""
    def always(_c, _e):
        return "mismatch"

    frames = [frame(NTDLL), frame(IMAGE + 0x2000), frame(0xD5969FFB28),
              frame(IMAGE + 0x3000), frame(IMAGE + 0x4000)]
    hits = list(detect.spoofed_call_sites(frames, always, is_image))
    assert [h.frame for h in hits] == [1]   # only the anchored pair


# ---- SH12 / SH05 gap ---------------------------------------------------------

BEACON = PRIVATE + 0x1CE3B


def test_sh12_finds_beacon_return_past_a_stalled_walk():
    """Regression: attack3 powershell 7300 tid 668. The walk stopped at SleepEx
    (its unwind record is not in the capture); the beacon return sat at rsp+0xa0."""
    raw = [(0x0, 0, STACK_LO), (0xA0, BEACON, STACK_LO)]
    hits = list(detect.raw_stack_returns(raw, True, False, is_image,
                                         is_unbacked_code, always_call, in_own_stack))
    assert len(hits) == 1 and hits[0].rule == "SH12" and hits[0].address == BEACON


def test_sh12_silent_when_walk_completed():
    raw = [(0xA0, BEACON, STACK_LO)]
    assert list(detect.raw_stack_returns(raw, True, True, is_image,
                                         is_unbacked_code, always_call, in_own_stack)) == []


def test_sh12_silent_for_running_threads():
    raw = [(0xA0, BEACON, STACK_LO)]
    assert list(detect.raw_stack_returns(raw, False, False, is_image,
                                         is_unbacked_code, always_call, in_own_stack)) == []


def test_sh12_ignores_pointers_into_own_stack_and_non_returns():
    raw = [(0x10, STACK_ADDR, STACK_LO + 0x100), (0x18, BEACON, STACK_LO)]
    assert list(detect.raw_stack_returns(raw, True, False, is_image,
                                         is_unbacked_code, never_call, in_own_stack)) == []
    hits = list(detect.raw_stack_returns(raw[:1], True, False, is_image,
                                         is_unbacked_code, always_call, in_own_stack))
    assert hits == []


def test_sh05_silent_when_walk_ended_on_capture_gap():
    def kernel32(_addr):
        return "KERNEL32.DLL"

    assert list(detect.truncated_stack([frame(IMAGE)], kernel32, walk_gap=True)) == []
    assert len(list(detect.truncated_stack([frame(IMAGE)], kernel32))) == 1


def test_sh04_silent_when_kernel_entry_was_not_a_syscall():
    """Regression: attack1 SkypeApp waited on a page fault taken inside
    chakra.dll. Frame 0 was not a syscall return site, so not a direct syscall."""
    def chakra(_addr):
        return "chakra.dll"

    def no_syscall(_addr):
        return False

    def syscall(_addr):
        return True

    frames = [frame(NTDLL)]
    assert list(detect.foreign_syscall(frames, True, is_image, is_unbacked_code,
                                       chakra, no_syscall)) == []
    hits = list(detect.foreign_syscall(frames, True, is_image, is_unbacked_code,
                                       chakra, syscall))
    assert len(hits) == 1 and hits[0].rule == "SH04"


def test_sh01_jit_frame_reached_through_runtime_is_medium():
    """Regression: MasonRAT's sleeping .NET thread returned into JIT code whose
    callee was mscorlib.ni.dll. Any .NET app looks like that, so not HIGH."""
    def names(addr):
        return "mscorlib.ni.dll" if addr == IMAGE + 0x3000 else module_name(addr)

    frames = [frame(NTDLL), frame(IMAGE + 0x3000), frame(PRIVATE)]
    hits = list(detect.unbacked_frames(frames, is_image, is_unbacked_code,
                                       always_call, in_own_stack, names))
    assert len(hits) == 1 and hits[0].severity == "MEDIUM"


def test_sh01_shellcode_calling_os_directly_stays_high():
    """The Cobalt Strike beacon's private frame called KERNELBASE!SleepEx."""
    def names(addr):
        return "KERNELBASE.dll" if addr == IMAGE + 0x3000 else module_name(addr)

    frames = [frame(NTDLL), frame(IMAGE + 0x3000), frame(PRIVATE)]
    hits = list(detect.unbacked_frames(frames, is_image, is_unbacked_code,
                                       always_call, in_own_stack, names))
    assert len(hits) == 1 and hits[0].severity == "HIGH"


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
