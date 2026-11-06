# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for the x64 unwinder, driven by a synthetic in-memory image.

No memory dump or Volatility install is needed: we hand-build a minimal PE
header, a one-entry .pdata table, an UNWIND_INFO block, and a stack, then assert
that virtual_unwind replays the prologue correctly.

Run: python tests/test_unwind.py   (or: python -m pytest tests/test_unwind.py)
"""

import os
import struct
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import unwind  # noqa: E402

IMAGE_BASE = 0x140000000


class FakeMem:
    """Sparse memory: each read must fall entirely within one written segment."""

    def __init__(self):
        self._segs = []  # (base, bytes)

    def write(self, addr, data):
        self._segs.append((addr, bytes(data)))

    def read(self, addr, size):
        for base, data in self._segs:
            if base <= addr and addr + size <= base + len(data):
                return data[addr - base : addr - base + size]
        return None


def _pe_header_with_pdata(exc_rva, entry_count):
    """A 0x200-byte PE32+ header whose DataDirectory[3] points at the .pdata."""
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)  # e_lfanew
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", hdr, 0x98, 0x20B)  # optional header magic = PE32+
    # DataDirectory[3] (exception): optional header starts at 0x80+24 = 0x98,
    # data directories at +112 => 0x108; entry 3 at +24 => 0x120.
    struct.pack_into("<I", hdr, 0x120, exc_rva)
    struct.pack_into("<I", hdr, 0x124, entry_count * 12)
    return hdr


def _build_standard_frame():
    """A function whose prologue is `push rbp; sub rsp, 0x20`.

    Returns (mem, rip, rsp0, saved_rbp, ret_addr).
    """
    mem = FakeMem()
    mem.write(IMAGE_BASE, _pe_header_with_pdata(0x3000, 1))

    # .pdata: one RUNTIME_FUNCTION covering [0x1000, 0x1100) -> UNWIND_INFO@0x2000
    mem.write(IMAGE_BASE + 0x3000, struct.pack("<III", 0x1000, 0x1100, 0x2000))

    # UNWIND_INFO: version 1, no flags; prolog size 5; 2 codes; no frame reg.
    # Codes are stored last-prologue-op first:
    #   slot0: ALLOC_SMALL size 0x20  -> code_off=5, op=2, opinfo=3  (3*8+8)
    #   slot1: PUSH_NONVOL rbp        -> code_off=1, op=0, opinfo=5 (RBP)
    info = bytes([0x01, 0x05, 0x02, 0x00, 0x05, 0x32, 0x01, 0x50])
    mem.write(IMAGE_BASE + 0x2000, info)

    rsp0 = 0x50000
    saved_rbp = 0xCAFEF00DCAFEF00D
    ret_addr = 0x140001500
    stack = bytearray(0x40)
    struct.pack_into("<Q", stack, 0x20, saved_rbp)  # where `push rbp` landed
    struct.pack_into("<Q", stack, 0x28, ret_addr)   # return address
    mem.write(rsp0, stack)

    rip = IMAGE_BASE + 0x1050  # well past the prologue
    return mem, rip, rsp0, saved_rbp, ret_addr


def test_find_exception_dir():
    mem = FakeMem()
    mem.write(IMAGE_BASE, _pe_header_with_pdata(0x3000, 4))
    assert unwind.find_exception_dir(mem.read, IMAGE_BASE) == (0x3000, 48)


def test_lookup_runtime_function():
    mem, rip, *_ = _build_standard_frame()
    fn = unwind.lookup_runtime_function(mem.read, IMAGE_BASE, rip - IMAGE_BASE)
    assert fn is not None
    assert fn.begin == 0x1000 and fn.end == 0x1100 and fn.unwind_rva == 0x2000
    # An address outside every range resolves to no record (leaf).
    assert unwind.lookup_runtime_function(mem.read, IMAGE_BASE, 0x9000) is None


def test_virtual_unwind_standard_frame():
    mem, rip, rsp0, saved_rbp, ret_addr = _build_standard_frame()
    nxt = unwind.virtual_unwind(mem.read, IMAGE_BASE, rip, rsp0, 0)
    assert nxt is not None
    assert nxt.rip == ret_addr
    assert nxt.rsp == rsp0 + 0x30  # +0x20 alloc, +8 pushed rbp, +8 popped ret
    assert nxt.rbp == saved_rbp     # restored from the pushed slot


def test_virtual_unwind_leaf():
    """A function with no .pdata record: return address sits directly at [RSP]."""
    mem = FakeMem()
    mem.write(IMAGE_BASE, _pe_header_with_pdata(0x3000, 1))
    mem.write(IMAGE_BASE + 0x3000, struct.pack("<III", 0x1000, 0x1100, 0x2000))
    rsp0 = 0x60000
    ret_addr = 0x140002222
    stack = bytearray(0x10)
    struct.pack_into("<Q", stack, 0x0, ret_addr)
    mem.write(rsp0, stack)

    leaf_rip = IMAGE_BASE + 0x8000  # outside the single .pdata range -> leaf
    nxt = unwind.virtual_unwind(mem.read, IMAGE_BASE, leaf_rip, rsp0, 0x1234)
    assert nxt is not None
    assert nxt.rip == ret_addr
    assert nxt.rsp == rsp0 + 8
    assert nxt.rbp == 0x1234  # unchanged for a leaf


def test_unwind_stack_walk():
    """Standard frame returns into a leaf whose return is 0 (walk terminates)."""
    mem, rip, rsp0, saved_rbp, ret_addr = _build_standard_frame()
    # ret_addr (0x140001500) is inside the module but outside the .pdata range,
    # so it unwinds as a leaf; place a terminating 0 return above its frame.
    top = bytearray(0x10)  # at rsp0+0x30, the leaf's [RSP]
    struct.pack_into("<Q", top, 0x0, 0)  # 0 return -> walk stops
    mem.write(rsp0 + 0x30, top)

    def resolve_module(addr):
        return IMAGE_BASE if 0x140000000 <= addr < 0x141000000 else None

    frames = list(unwind.unwind_stack(resolve_module, mem.read, rip, rsp0, 0))
    assert frames[0].rip == rip
    assert frames[1].rip == ret_addr
    assert frames[1].rsp == rsp0 + 0x30
    assert len(frames) == 2  # leaf's 0 return terminates the walk


def test_call_preceded():
    target = 0x140006000
    # E8 rel32 call ending exactly at target.
    mem = FakeMem()
    pre = bytearray(16)
    pre[11] = 0xE8  # byte at target-5
    mem.write(target - 16, pre)
    assert unwind._call_preceded(mem.read, target) is True

    # FF D0 (call rax) ending at target.
    mem2 = FakeMem()
    pre2 = bytearray(16)
    pre2[14] = 0xFF  # target-2
    pre2[15] = 0xD0  # ModRM reg field == 2
    mem2.write(target - 16, pre2)
    assert unwind._call_preceded(mem2.read, target) is True

    # Plain NOPs are not a call.
    mem3 = FakeMem()
    mem3.write(target - 16, bytes([0x90] * 16))
    assert unwind._call_preceded(mem3.read, target) is False


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
