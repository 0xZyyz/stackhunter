# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for merging PEB module ranges with VAD-derived images.

Run: python tests/test_images.py
"""

import os
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import images  # noqa: E402

KB = 0x7FFF5D000000
NTDLL = 0x7FFF5F6F0000


def test_vad_image_fills_gap_left_by_peb():
    """Regression: attack3 powershell 7300 had no ntdll in its PEB list, so the
    unwinder stopped at frame 0 above a sleeping Cobalt Strike beacon."""
    peb = [(KB, KB + 0x3C6FFF, (KB, "KERNELBASE.dll", 0x3C7000, "C:\\kb"))]
    vad = [(NTDLL, NTDLL + 0x1F7FFF, "ntdll.dll", None)]
    merged = images.merge(peb, vad)
    assert len(merged) == 2
    start, end, (base, name, size, path) = merged[1]
    assert (start, base, name, size, path) == (NTDLL, NTDLL, "ntdll.dll", 0x1F8000, None)


def test_peb_entry_wins_where_both_exist():
    peb = [(KB, KB + 0x3C6FFF, (KB, "KERNELBASE.dll", 0x3C7000, "C:\\kb"))]
    vad = [(KB, KB + 0x3C6FFF, None, None)]
    assert images.merge(peb, vad) == peb


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
