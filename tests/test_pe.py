# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for export-table parsing and nearest-export naming.

Run: python tests/test_pe.py   (or: python -m pytest tests/test_pe.py)
"""

import os
import struct
import sys

sys.path.insert(
    0,
    os.path.join(os.path.dirname(__file__), "..", "plugins", "windows", "stackhunter"),
)

import pe  # noqa: E402

IMAGE_BASE = 0x180000000
EXPORT_RVA = 0x4000


class FakeMem:
    def __init__(self):
        self._segs = []

    def write(self, addr, data):
        self._segs.append((addr, bytes(data)))

    def read(self, addr, size):
        for base, data in self._segs:
            if base <= addr and addr + size <= base + len(data):
                return data[addr - base : addr - base + size]
        return None


def _build_module(symbols):
    """Lay out a PE32+ header plus an export directory for ``symbols``.

    ``symbols`` is a list of (function_rva, name).
    """
    mem = FakeMem()
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x80)
    hdr[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", hdr, 0x98, 0x20B)          # PE32+
    struct.pack_into("<I", hdr, 0x108, EXPORT_RVA)    # DataDirectory[0].rva
    struct.pack_into("<I", hdr, 0x10C, 0x200)         # DataDirectory[0].size
    mem.write(IMAGE_BASE, hdr)

    count = len(symbols)
    funcs_rva = EXPORT_RVA + 0x100
    names_rva = EXPORT_RVA + 0x200
    ords_rva = EXPORT_RVA + 0x300
    strs_rva = EXPORT_RVA + 0x400

    directory = bytearray(0x28)
    struct.pack_into("<I", directory, 0x14, count)      # NumberOfFunctions
    struct.pack_into("<I", directory, 0x18, count)      # NumberOfNames
    struct.pack_into("<I", directory, 0x1C, funcs_rva)  # AddressOfFunctions
    struct.pack_into("<I", directory, 0x20, names_rva)  # AddressOfNames
    struct.pack_into("<I", directory, 0x24, ords_rva)   # AddressOfNameOrdinals
    mem.write(IMAGE_BASE + EXPORT_RVA, directory)

    funcs = bytearray(count * 4)
    names = bytearray(count * 4)
    ordinals = bytearray(count * 2)
    blob = bytearray()
    for i, (func_rva, name) in enumerate(symbols):
        struct.pack_into("<I", funcs, i * 4, func_rva)
        struct.pack_into("<I", names, i * 4, strs_rva + len(blob))
        struct.pack_into("<H", ordinals, i * 2, i)
        blob += name.encode("ascii") + b"\x00"
    blob += b"\x00" * 64  # padding so short string reads stay in range

    mem.write(IMAGE_BASE + funcs_rva, funcs)
    mem.write(IMAGE_BASE + names_rva, names)
    mem.write(IMAGE_BASE + ords_rva, ordinals)
    mem.write(IMAGE_BASE + strs_rva, blob)
    return mem


def test_data_directory_locates_export_table():
    mem = _build_module([(0x1000, "Alpha")])
    assert pe.data_directory(mem.read, IMAGE_BASE, 0) == (EXPORT_RVA, 0x200)


def test_export_symbols_parses_and_sorts():
    mem = _build_module([(0x2000, "Beta"), (0x1000, "Alpha")])
    symbols = pe.export_symbols(mem.read, IMAGE_BASE)
    assert symbols == [(0x1000, "Alpha"), (0x2000, "Beta")]


def test_export_symbols_skips_forwarded_exports():
    """An RVA inside the export directory names another module, not code here."""
    mem = _build_module([(0x1000, "Real"), (EXPORT_RVA + 0x10, "Forwarded")])
    symbols = pe.export_symbols(mem.read, IMAGE_BASE)
    assert symbols == [(0x1000, "Real")]


def test_nearest_returns_preceding_export_and_delta():
    emap = pe.ExportMap([(0x1000, "Alpha"), (0x2000, "Beta")])
    assert emap.nearest(0x1000) == ("Alpha", 0)
    assert emap.nearest(0x1040) == ("Alpha", 0x40)
    assert emap.nearest(0x2008) == ("Beta", 8)
    # Before the first export there is nothing to name it after.
    assert emap.nearest(0x500) is None


def test_nearest_rejects_implausibly_large_delta():
    """Regression: naming an address 100KB past an export asserts something false.

    clr.dll exports few symbols, so without this the walker produced labels
    like LogHelp_NoGuiOnAssert+0x1dbf5 for unrelated private functions.
    """
    emap = pe.ExportMap([(0x1000, "Alpha")])
    assert emap.nearest(0x1000 + pe.MAX_EXPORT_DELTA) is not None
    assert emap.nearest(0x1000 + pe.MAX_EXPORT_DELTA + 1) is None


def test_empty_export_map_is_falsy():
    assert not pe.ExportMap([])
    assert pe.ExportMap([(0x10, "X")])


def test_image_name_reads_dll_name_from_export_directory():
    """Regression: on attack3 the PEB list and the VAD file name were both
    unreadable for ntdll; a DLL's export table still carries its own name."""
    mem = _build_module([(0x1000, "NtDelayExecution")])
    name_rva = EXPORT_RVA + 0x600
    hdr = bytearray(mem.read(IMAGE_BASE + EXPORT_RVA, 0x28))
    struct.pack_into("<I", hdr, 0x0C, name_rva)
    mem.write(IMAGE_BASE + EXPORT_RVA, hdr)           # later writes shadow earlier
    mem._segs.insert(0, mem._segs.pop())
    mem.write(IMAGE_BASE + name_rva, b"ntdll.dll\x00" + b"\x00" * 128)
    assert pe.image_name(mem.read, IMAGE_BASE) == "ntdll.dll"


def test_image_name_is_none_without_exports():
    mem = FakeMem()
    assert pe.image_name(mem.read, IMAGE_BASE) is None


def _run_all():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print(f"  ok  {t.__name__}")
    print(f"\n{len(tests)} tests passed")


if __name__ == "__main__":
    _run_all()
