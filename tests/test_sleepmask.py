# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for staged-CONTEXT parsing (SH10).

Run: python tests/test_sleepmask.py
"""

import os
import struct
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import sleepmask  # noqa: E402

VIRTUALPROTECT = 0x7FFF5D1A0000
IMPLANT = 0x8050000


def make_context(rip=VIRTUALPROTECT, rsp=0x50000, flags=0x10000B,
                 segments=sleepmask.SEGMENT_SIGNATURE):
    """A CONTEXT as RtlCaptureContext leaves it, then retargeted like Ekko."""
    buf = bytearray(sleepmask.CONTEXT_PROBE_SIZE)
    struct.pack_into("<I", buf, 0x30, flags)
    buf[0x38:0x38 + len(segments)] = segments
    struct.pack_into("<Q", buf, 0x80, IMPLANT)   # rcx: VirtualProtect's lpAddress
    struct.pack_into("<Q", buf, 0x88, 0xD8000)   # rdx: size
    struct.pack_into("<Q", buf, 0xB8, 0x04)      # r8: PAGE_READWRITE
    struct.pack_into("<Q", buf, 0x98, rsp)
    struct.pack_into("<Q", buf, 0xF8, rip)
    return bytes(buf)


def test_parses_staged_virtualprotect_context():
    ctx = sleepmask.parse_context(make_context())
    assert ctx is not None
    assert ctx.rip == VIRTUALPROTECT
    assert ctx.rcx == IMPLANT       # points straight at the masked implant
    assert ctx.r8 == 0x04


def test_rejects_wrong_segment_selectors():
    assert sleepmask.parse_context(make_context(segments=b"\x00" * 12)) is None


def test_rejects_context_without_amd64_flag():
    assert sleepmask.parse_context(make_context(flags=0x0B)) is None


def test_rejects_kernel_or_null_rip():
    assert sleepmask.parse_context(make_context(rip=0xFFFFF80000001000)) is None
    assert sleepmask.parse_context(make_context(rip=0)) is None


def test_rejects_short_buffer():
    assert sleepmask.parse_context(make_context()[:0x80]) is None


def test_classifies_sleep_mask_targets():
    assert sleepmask.classify_target("VirtualProtect") == "HIGH"
    assert sleepmask.classify_target("NtContinue") == "HIGH"
    assert sleepmask.classify_target("SystemFunction032") == "HIGH"
    assert sleepmask.classify_target("WaitForSingleObjectEx") == "MEDIUM"
    assert sleepmask.classify_target("CreateFileW") is None
    assert sleepmask.classify_target(None) is None


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
