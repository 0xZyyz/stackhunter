# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Loaded images recovered from the VAD tree rather than the PEB.

The PEB's loader lists are user-mode data: an attacker can unlink entries, and a
capture can simply lose their pages. When ntdll falls out of that list the
unwinder cannot take a single step past a syscall stub - on the attack3 image a
sleeping Cobalt Strike beacon was missed for exactly that reason, with its
return addresses sitting two slots up the stack.

The VAD tree is kernel-maintained. A mapped (PrivateMemory=0) region that starts
with a PE header is a loaded image, whatever the PEB says.
"""

from volatility3.framework import exceptions

try:  # package import inside Volatility; flat import in the unit tests
    from . import pe
except ImportError:  # pragma: no cover
    import pe

import re

IMAGE_SUFFIXES = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl", ".mui")

_PLAUSIBLE = re.compile(r"^[A-Za-z0-9_.$~+\- ]{1,64}\.[A-Za-z0-9]{1,4}$")


def plausible_name(name):
    """A module base name that looks like one, or None.

    Smeared captures return corrupt strings (the AsyncRAT image named win32u
    '㼮噁䅃獭䵩摯汵䁥@'); used as a module name that made SH04 report "kernel entry
    from <garbage>, not ntdll/win32u". A name that does not look like a module
    name is treated as unknown.
    """
    if not name:
        return None
    base = name.rsplit("\\", 1)[-1]
    return base if _PLAUSIBLE.match(base) else None


def mapped_images(proc, read_mem):
    """(base, end, name, path) for every image-like VAD mapping in ``proc``."""
    out = []
    try:
        vads = list(proc.get_vad_root().traverse())
    except (exceptions.InvalidAddressException, AttributeError):
        return out
    for vad in vads:
        try:
            if vad.get_private_memory():
                continue
            start, end = int(vad.get_start()), int(vad.get_end())
        except (exceptions.InvalidAddressException, AttributeError, ValueError):
            continue
        path = None
        try:
            fname = vad.get_file_name()
            if isinstance(fname, str) and fname:
                path = fname
        except Exception:
            pass
        # An image is recognised by its PE header OR by its file name. The
        # header page is often simply not in the capture: in attack3's
        # powershell 7300 no image header was readable at all, ntdll included,
        # while every VAD still named its file.
        if path and not plausible_name(path):
            path = None  # corrupt string, not a path
        has_header = read_mem(start, 2) == b"MZ"
        named_image = bool(path) and path.lower().endswith(IMAGE_SUFFIXES)
        if not (has_header or named_image):
            continue
        name = plausible_name(path) if path else plausible_name(pe.image_name(read_mem, start))
        out.append((start, end, name, path))
    return out


def merge(peb_entries, vad_images):
    """PEB module ranges plus any VAD image the PEB does not cover.

    ``peb_entries`` are (start, end, payload) with payload (base, name, size, path).
    PEB entries win where both exist - they carry the loader's names.
    """
    covered = [(s, e) for s, e, _p in peb_entries]
    extra = []
    for start, end, name, path in vad_images:
        if any(s <= start <= e for s, e in covered):
            continue
        extra.append((start, end, (start, name, end - start + 1, path)))
    return peb_entries + extra
