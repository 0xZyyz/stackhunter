# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for call-site validation (SH09) against a synthetic module.

The module holds real x64 machine code for each case: direct calls, import
thunks, tail calls, register calls, a CFG-style dispatcher, and an unrelated
callee - the shape a fabricated stack frame takes.

Run: python tests/test_callsite.py
"""

import os
import struct
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import callsite  # noqa: E402

IB = 0x180000000


class FakeMem:
    def __init__(self):
        self._segs = []

    def write(self, addr, data):
        self._segs.append((addr, bytes(data)))

    def read(self, addr, size):
        for base, data in self._segs:
            if base <= addr and addr + size <= base + len(data):
                return data[addr - base:addr - base + size]
        return None


def rel32(src_next, dst):
    return struct.pack("<i", dst - src_next)


# Functions with unwind data, as (begin, end) RVAs. 0x1300 is a thunk with none.
FUNCS = {
    "A": (0x1000, 0x1020),  # the callee everything should lead to
    "B": (0x1100, 0x1140),  # call A                       (direct)
    "C": (0x1200, 0x1220),  # call [rip] -> thunk -> A      (import thunk)
    "D": (0x1400, 0x1420),  # call E                       (unrelated: SPOOF)
    "E": (0x1500, 0x1520),  # ret
    "F": (0x1600, 0x1620),  # call rax                     (unknowable)
    "G": (0x1700, 0x1720),  # call H
    "H": (0x1800, 0x1820),  # jmp rax                      (dispatcher)
    "I": (0x1900, 0x1920),  # call J
    "J": (0x1A00, 0x1A10),  # xor edx,edx ; jmp A          (tail call)
    "K": (0x1B00, 0x1B10),  # test ; jne COLD ; ret         (hot fragment)
    "L": (0x1B80, 0x1BA0),  # call K
    "COLD": (0x1C00, 0x1C10),  # jmp A  - K's cold fragment, chained to K
    "M": (0x1D00, 0x1D04),  # add rcx,8 - adjustor thunk, falls into N
    "N": (0x1D04, 0x1D10),  # ret
    "O": (0x1E00, 0x1E20),  # call M
    "SLEEPEX": (0x1F10, 0x1F20),  # ret  - callee; SLEEP at 0x1F00 has no unwind data
    "P": (0x1F80, 0x1FA0),  # call SLEEP
}
# Unwind info per function; COLD's is chained back to K's primary entry.
CHAINED = {"COLD": 0x2010}


def build():
    mem = FakeMem()
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", hdr, 0x98, 0x20B)
    struct.pack_into("<I", hdr, 0x120, 0x3000)           # exception dir RVA
    struct.pack_into("<I", hdr, 0x124, 12 * len(FUNCS))  # and size
    mem.write(IB, hdr)

    unwind = bytearray(0x20)
    unwind[0:4] = bytes([0x01, 0x00, 0x00, 0x00])            # trivial UNWIND_INFO
    unwind[0x10:0x14] = bytes([0x01 | (0x4 << 3), 0, 0, 0])  # UNW_FLAG_CHAININFO
    unwind[0x14:0x20] = struct.pack("<III", *FUNCS["K"], 0x2000)
    mem.write(IB + 0x2000, unwind)
    pdata = b"".join(struct.pack("<III", b, e, CHAINED.get(name, 0x2000))
                     for name, (b, e) in sorted(FUNCS.items(), key=lambda kv: kv[1]))
    mem.write(IB + 0x3000, pdata)

    code = bytearray(b"\xCC" * 0x1000)  # int3 padding, RVA 0x1000..0x2000

    def put(rva, data):
        code[rva - 0x1000:rva - 0x1000 + len(data)] = data

    put(0x1000, b"\xC3")                                    # A: ret
    put(0x1100, b"\xE8" + rel32(0x1105, 0x1000))            # B: call A
    put(0x1200, b"\xFF\x15" + struct.pack("<i", 0x12F0 - 0x1206))  # C: call [rip]
    put(0x12F0, struct.pack("<Q", IB + 0x1300))             #    slot -> thunk
    put(0x1300, b"\xE9" + rel32(0x1305, 0x1000))            # thunk: jmp A
    put(0x1400, b"\xE8" + rel32(0x1405, 0x1500))            # D: call E
    put(0x1500, b"\xC3")                                    # E: ret
    put(0x1600, b"\xFF\xD0")                                # F: call rax
    put(0x1700, b"\xE8" + rel32(0x1705, 0x1800))            # G: call H
    put(0x1800, b"\xFF\xE0")                                # H: jmp rax
    put(0x1900, b"\xE8" + rel32(0x1905, 0x1A00))            # I: call J
    put(0x1A00, b"\x31\xD2" + b"\xE9" + rel32(0x1A07, 0x1000))  # J: tail jmp A
    put(0x1B00, b"\x85\xC0" + b"\x0F\x85" + rel32(0x1B08, 0x1C00) + b"\xC3")  # K
    put(0x1B80, b"\xE8" + rel32(0x1B85, 0x1B00))           # L: call K
    put(0x1C00, b"\xE9" + rel32(0x1C05, 0x1000))           # COLD: jmp A
    put(0x1D00, b"\x48\x83\xC1\x08")                     # M: add rcx, 8
    put(0x1D04, b"\xC3")                                  # N: ret
    put(0x1E00, b"\xE8" + rel32(0x1E05, 0x1D00))           # O: call M
    put(0x1F00, b"\x31\xD2" + b"\xE9" + rel32(0x1F07, 0x1F10))  # SLEEP: xor; jmp SLEEPEX
    put(0x1F10, b"\xC3")                                  # SLEEPEX: ret
    put(0x1F80, b"\xE8" + rel32(0x1F85, 0x1F00))           # P: call SLEEP
    mem.write(IB + 0x1000, code)

    def resolve(addr):
        return IB if IB <= addr < IB + 0x4000 else None

    return mem, callsite.CallSiteValidator(mem.read, resolve)


CALLEE = IB + 0x1005  # inside A


def test_decode_direct_and_rip_relative_calls():
    mem, _ = build()
    direct = callsite.decode_call_before(mem.read, IB + 0x1105)
    assert direct is not None and direct.size == 5
    assert callsite.call_target(mem.read, direct) == IB + 0x1000
    via_iat = callsite.decode_call_before(mem.read, IB + 0x1206)
    assert via_iat is not None and via_iat.size == 6
    assert callsite.call_target(mem.read, via_iat) == IB + 0x1300


def test_direct_call_to_callee_is_consistent():
    _, v = build()
    assert v.mismatch(IB + 0x1105, CALLEE) is None


def test_call_through_import_thunk_is_consistent():
    _, v = build()
    assert v.mismatch(IB + 0x1206, CALLEE) is None


def test_tail_call_is_consistent():
    """Sleep -> SleepEx: the call lands in Sleep, the frame is in SleepEx."""
    _, v = build()
    assert v.mismatch(IB + 0x1905, CALLEE) is None


def test_call_to_unrelated_function_is_flagged():
    """The spoof: a real call site, but it leads nowhere near the callee."""
    _, v = build()
    detail = v.mismatch(IB + 0x1405, CALLEE)
    assert detail and "does not lead" in detail


def test_register_call_gives_no_verdict():
    _, v = build()
    assert v.mismatch(IB + 0x1602, CALLEE) is None


def test_cfg_style_dispatcher_gives_no_verdict():
    """`jmp rax` can reach any function, so absence of a match proves nothing."""
    _, v = build()
    assert v.mismatch(IB + 0x1705, CALLEE) is None


def test_callee_without_unwind_data_gives_no_verdict():
    _, v = build()
    assert v.mismatch(IB + 0x1405, IB + 0x1302) is None  # callee in the thunk


def test_return_address_not_after_a_call_gives_no_verdict():
    _, v = build()
    assert v.mismatch(IB + 0x1010, CALLEE) is None  # preceded by int3 padding


def test_cold_fragment_resolves_to_its_primary_function():
    _, v = build()
    assert v.function_bounds(IB + 0x1C02) == (IB + 0x1B00, IB + 0x1B10)
    assert v.fragment_bounds(IB + 0x1C02) == (IB + 0x1C00, IB + 0x1C10)


def test_tail_jump_in_cold_fragment_is_consistent():
    """Regression: KERNELBASE -> ntdll stubs flagged on clean Windows 10.

    The tail jump lived in the function's cold fragment; scanning only the hot
    (primary) range never saw it and reported a forged frame.
    """
    _, v = build()
    assert v.mismatch(IB + 0x1B85, CALLEE) is None


def test_adjustor_thunk_falling_through_is_consistent():
    """Regression: Taskmgr's msvcp_win call landed 16 bytes before the callee.

    An adjustor thunk adjusts a register and runs on into the next function
    with no jump at all.
    """
    _, v = build()
    assert v.mismatch(IB + 0x1E05, IB + 0x1D04) is None


def test_jump_into_nearby_function_without_unwind_data():
    """Regression: Taskmgr. KERNELBASE!Sleep is `xor edx,edx; jmp SleepEx`, has
    no unwind data, and SleepEx starts 16 bytes later - inside the old 32-byte
    scan window, whose targets were wrongly discarded."""
    _, v = build()
    assert v.mismatch(IB + 0x1F85, IB + 0x1F11) is None


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
