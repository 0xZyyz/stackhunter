# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""In-memory PE export parsing, used to put function names on stack frames.

A frame reported as ``ntdll.dll+0x9db34`` is correct but unreadable. The export
directory of a loaded module is already present in the dump, so the nearest
preceding exported symbol turns that into ``ntdll.dll!NtWaitForSingleObject+0x14``
with no PDB download and no network access.

Exports only cover a module's public surface, so an address inside a private
helper resolves to the exported function before it. That is a known limitation
of export-based naming, not a bug: private symbols need PDBs.

Reads go through a ``read_mem(addr, size) -> bytes | None`` callback, so this has
no Volatility dependency and unit-tests against a synthetic image.
"""

import bisect

# Largest offset past an exported symbol that is still plausibly inside it.
# Beyond this the address belongs to some unexported function further on, so no
# name is claimed at all rather than an incorrect one.
MAX_EXPORT_DELTA = 0x10000


def data_directory(read_mem, image_base, index):
    """Return (rva, size) of optional-header DataDirectory[index], or None."""
    dos = read_mem(image_base, 0x40)
    if not dos or dos[:2] != b"MZ":
        return None
    e_lfanew = int.from_bytes(dos[0x3C:0x40], "little")
    nt = read_mem(image_base + e_lfanew, 0x120)
    if not nt or len(nt) < 0x18 or nt[:4] != b"PE\x00\x00":
        return None
    # Optional header starts at signature(4) + IMAGE_FILE_HEADER(20) = 24.
    magic = int.from_bytes(nt[24:26], "little")
    if magic == 0x20B:  # PE32+
        dd0 = 24 + 112
    elif magic == 0x10B:  # PE32
        dd0 = 24 + 96
    else:
        return None
    off = dd0 + index * 8
    if off + 8 > len(nt):
        return None
    rva = int.from_bytes(nt[off:off + 4], "little")
    size = int.from_bytes(nt[off + 4:off + 8], "little")
    return (rva, size) if rva and size else None


IMAGE_SCN_MEM_EXECUTE = 0x20000000


def executable_sections(read_mem, image_base):
    """Return [(start_rva, end_rva)] for sections marked executable.

    A mapped image's VAD reports a single protection for the whole module, so
    the VAD cannot tell .text from .data. Only the PE section table can, and
    the distinction matters: .data holds pointers and per-process state that
    differ by design, while .text must be identical wherever it is mapped.
    """
    dos = read_mem(image_base, 0x40)
    if not dos or dos[:2] != b"MZ":
        return []
    e_lfanew = int.from_bytes(dos[0x3C:0x40], "little")
    head = read_mem(image_base + e_lfanew, 0x18)
    if not head or len(head) < 0x18 or head[:4] != b"PE\x00\x00":
        return []
    num_sections = int.from_bytes(head[6:8], "little")
    size_optional = int.from_bytes(head[20:22], "little")
    if not num_sections or num_sections > 96:
        return []
    table_rva = e_lfanew + 24 + size_optional
    table = read_mem(image_base + table_rva, num_sections * 40)
    if not table or len(table) < num_sections * 40:
        return []
    out = []
    for i in range(num_sections):
        entry = table[i * 40:(i + 1) * 40]
        virtual_size = int.from_bytes(entry[8:12], "little")
        virtual_addr = int.from_bytes(entry[12:16], "little")
        characteristics = int.from_bytes(entry[36:40], "little")
        if characteristics & IMAGE_SCN_MEM_EXECUTE and virtual_size:
            out.append((virtual_addr, virtual_addr + virtual_size))
    return out


def _read_cstr(read_mem, addr, maxlen=128):
    """Read a NUL-terminated ASCII string, shrinking the read near page edges."""
    for n in (maxlen, 64, 32, 16):
        buf = read_mem(addr, n)
        if not buf:
            continue
        end = buf.find(b"\x00")
        raw = buf if end < 0 else buf[:end]
        if end < 0 and n != 16:
            continue  # no terminator in range; try a shorter read
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            return None
    return None


def image_name(read_mem, image_base):
    """The module's own name from its export directory (e.g. "ntdll.dll").

    Used when the loader's records and the VAD's file name are both unreadable:
    a DLL carries its name inside its own export table. EXEs usually have no
    exports, so None is common and harmless.
    """
    directory = data_directory(read_mem, image_base, 0)
    if not directory:
        return None
    header = read_mem(image_base + directory[0], 0x10)
    if not header or len(header) < 0x10:
        return None
    name_rva = int.from_bytes(header[0x0C:0x10], "little")
    return _read_cstr(read_mem, image_base + name_rva) if name_rva else None


def export_symbols(read_mem, image_base, max_names=65536):
    """Return a sorted list of (function_rva, name) for a module's named exports.

    Forwarded exports, whose RVA lands inside the export directory itself, are
    skipped: they name a function in another module rather than code here.
    """
    directory = data_directory(read_mem, image_base, 0)  # EXPORT
    if not directory:
        return []
    exp_rva, exp_size = directory
    header = read_mem(image_base + exp_rva, 0x28)
    if not header or len(header) < 0x28:
        return []

    num_funcs = int.from_bytes(header[0x14:0x18], "little")
    num_names = int.from_bytes(header[0x18:0x1C], "little")
    addr_funcs = int.from_bytes(header[0x1C:0x20], "little")
    addr_names = int.from_bytes(header[0x20:0x24], "little")
    addr_ords = int.from_bytes(header[0x24:0x28], "little")
    if not num_names or num_names > max_names or not num_funcs:
        return []

    funcs = read_mem(image_base + addr_funcs, num_funcs * 4)
    names = read_mem(image_base + addr_names, num_names * 4)
    ordinals = read_mem(image_base + addr_ords, num_names * 2)
    if not funcs or not names or not ordinals:
        return []

    out = []
    for i in range(num_names):
        ordinal = int.from_bytes(ordinals[i * 2:i * 2 + 2], "little")
        if ordinal >= num_funcs:
            continue
        func_rva = int.from_bytes(funcs[ordinal * 4:ordinal * 4 + 4], "little")
        if not func_rva or exp_rva <= func_rva < exp_rva + exp_size:
            continue  # empty slot, or a forwarded export
        name = _read_cstr(read_mem, image_base + int.from_bytes(
            names[i * 4:i * 4 + 4], "little"))
        if name:
            out.append((func_rva, name))
    out.sort()
    return out


class ExportMap:
    """Nearest-preceding-export lookup for one module."""

    def __init__(self, symbols):
        self._symbols = symbols
        self._rvas = [rva for rva, _name in symbols]

    def __bool__(self):
        return bool(self._symbols)

    def nearest(self, rva, max_delta=MAX_EXPORT_DELTA):
        """Return (name, delta) for the export at or before ``rva``, else None.

        A delta larger than ``max_delta`` is rejected rather than reported: it
        means the address belongs to an unexported function somewhere after
        that export, and naming it would assert something false. Modules with
        few exports (clr.dll, for instance) otherwise produce labels like
        ``LogHelp_NoGuiOnAssert+0x1dbf5``, which name a function the code is
        nowhere near.
        """
        i = bisect.bisect_right(self._rvas, rva) - 1
        if i < 0:
            return None
        func_rva, name = self._symbols[i]
        delta = rva - func_rva
        if delta > max_delta:
            return None
        return name, delta
