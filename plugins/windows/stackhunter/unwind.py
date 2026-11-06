# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""x64 table-based stack unwinder.

Windows x64 has no frame-pointer convention. Every non-leaf function instead
publishes unwind data in the PE ``.pdata`` / ``.xdata`` sections: an array of
``RUNTIME_FUNCTION`` records (one per code range) each pointing at an
``UNWIND_INFO`` block whose opcodes describe exactly how the prologue moved the
stack pointer and saved non-volatile registers. Walking a call stack means, for
each frame, locating that record for the current RIP and replaying the opcodes
in reverse to recover the caller's RSP and return address. This is what
``RtlVirtualUnwind`` does at run time; here we do it against captured memory.

The module is deliberately free of any Volatility dependency: it reads memory
through a ``read_mem(addr, size) -> bytes | None`` callback and resolves the
module containing an address through a ``resolve_module(addr) -> image_base |
None`` callback. The plugin layer supplies both, backed by the dump's layer and
PE list; unit tests supply dict-backed fakes.

Reference: AMD64 exception handling, "Unwind data for exception handling"
(MS x64 software conventions).
"""

import collections

# --------------------------------------------------------------------------- #
# Register file indices (match the OpInfo encoding in UNWIND_CODE)
# --------------------------------------------------------------------------- #
RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI = range(8)
R8, R9, R10, R11, R12, R13, R14, R15 = range(8, 16)

# UNWIND_CODE operations
UWOP_PUSH_NONVOL = 0
UWOP_ALLOC_LARGE = 1
UWOP_ALLOC_SMALL = 2
UWOP_SET_FPREG = 3
UWOP_SAVE_NONVOL = 4
UWOP_SAVE_NONVOL_FAR = 5
UWOP_SAVE_XMM128 = 8
UWOP_SAVE_XMM128_FAR = 9
UWOP_PUSH_MACHFRAME = 10

# UNWIND_INFO flags
UNW_FLAG_CHAININFO = 0x4

RuntimeFunction = collections.namedtuple("RuntimeFunction", "begin end unwind_rva")
RegState = collections.namedtuple("RegState", "rip rsp rbp")
Frame = collections.namedtuple("Frame", "rip rsp rbp trust")
Frame.__new__.__defaults__ = ("exact",)  # "exact" (tables) or "heuristic" (scan)


# --------------------------------------------------------------------------- #
# Little-endian memory reads through the callback
# --------------------------------------------------------------------------- #
def _ru32(read_mem, addr):
    b = read_mem(addr, 4)
    return int.from_bytes(b, "little") if b and len(b) >= 4 else None


def _ru64(read_mem, addr):
    b = read_mem(addr, 8)
    return int.from_bytes(b, "little") if b and len(b) >= 8 else None


def _slot_u16(codes, slot):
    """A 2-byte UNWIND_CODE slot read as a little-endian u16."""
    off = slot * 2
    return codes[off] | (codes[off + 1] << 8)


def _slot_u32(codes, slot):
    """Two consecutive slots read as a little-endian u32."""
    return _slot_u16(codes, slot) | (_slot_u16(codes, slot + 1) << 16)


# --------------------------------------------------------------------------- #
# PE: locate the exception directory (.pdata) for a loaded image
# --------------------------------------------------------------------------- #
def find_exception_dir(read_mem, image_base):
    """Return (rva, size) of the PE exception directory, or None.

    DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION=3] in the optional header.
    """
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
    entry = dd0 + 3 * 8  # DataDirectory[3]
    if entry + 8 > len(nt):
        return None
    rva = int.from_bytes(nt[entry:entry + 4], "little")
    size = int.from_bytes(nt[entry + 4:entry + 8], "little")
    if not rva or not size:
        return None
    return rva, size


def lookup_runtime_function(read_mem, image_base, rva):
    """Binary-search the sorted .pdata table for the record covering ``rva``."""
    ed = find_exception_dir(read_mem, image_base)
    if not ed:
        return None
    dir_rva, size = ed
    table = image_base + dir_rva
    lo, hi = 0, size // 12 - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        raw = read_mem(table + mid * 12, 12)
        if not raw or len(raw) < 12:
            return None
        begin = int.from_bytes(raw[0:4], "little")
        end = int.from_bytes(raw[4:8], "little")
        unwind = int.from_bytes(raw[8:12], "little")
        if rva < begin:
            hi = mid - 1
        elif rva >= end:
            lo = mid + 1
        else:
            # A low bit on UnwindInfoAddress means it points at another
            # RUNTIME_FUNCTION; follow one level to the real UNWIND_INFO.
            if unwind & 1:
                raw2 = read_mem(image_base + (unwind & ~1), 12)
                if not raw2 or len(raw2) < 12:
                    return None
                begin = int.from_bytes(raw2[0:4], "little")
                end = int.from_bytes(raw2[4:8], "little")
                unwind = int.from_bytes(raw2[8:12], "little")
            return RuntimeFunction(begin, end, unwind & ~1)
    return None


# --------------------------------------------------------------------------- #
# Replay one UNWIND_INFO block (and any chained parents) against the reg file
# --------------------------------------------------------------------------- #
def _apply_unwind_info(read_mem, image_base, func, rip_rva, reg, primary):
    """Mutate ``reg`` by replaying one node's opcodes.

    Returns "ok" (stack pointer advanced, caller still pops the return
    address), "machframe:<rip>:<rsp>" (a trap/interrupt frame already carries
    the caller's RIP and RSP), or "fail" (unwind data unreadable).
    """
    info = image_base + func.unwind_rva
    hdr = read_mem(info, 4)
    if not hdr or len(hdr) < 4:
        return "fail"
    flags = hdr[0] >> 3
    count = hdr[2]
    frame_reg = hdr[3] & 0xF
    frame_off = (hdr[3] >> 4) * 16

    codes = read_mem(info + 4, count * 2) if count else b""
    if codes is None or len(codes) < count * 2:
        return "fail"

    offset_in_func = rip_rva - func.begin
    i = 0
    while i < count:
        code_off = codes[i * 2]
        op = codes[i * 2 + 1] & 0xF
        opinfo = codes[i * 2 + 1] >> 4
        # For the primary node, opcodes whose prologue offset is still ahead of
        # RIP have not executed yet, so they must not be undone. Chained nodes
        # always describe already-executed body code.
        applies = (not primary) or code_off <= offset_in_func

        if op == UWOP_PUSH_NONVOL:
            if applies:
                val = _ru64(read_mem, reg[RSP])
                if val is None:
                    return "fail"
                reg[opinfo] = val
                reg[RSP] += 8
            i += 1
        elif op == UWOP_ALLOC_LARGE:
            if opinfo == 0:
                size = _slot_u16(codes, i + 1) * 8
                i += 2
            else:
                size = _slot_u32(codes, i + 1)
                i += 3
            if applies:
                reg[RSP] += size
        elif op == UWOP_ALLOC_SMALL:
            if applies:
                reg[RSP] += opinfo * 8 + 8
            i += 1
        elif op == UWOP_SET_FPREG:
            if applies:
                fp = reg[frame_reg]
                if fp is None:  # frame register value not tracked -> give up
                    return "fail"
                reg[RSP] = fp - frame_off
            i += 1
        elif op == UWOP_SAVE_NONVOL:
            off = _slot_u16(codes, i + 1) * 8
            if applies:
                val = _ru64(read_mem, reg[RSP] + off)
                if val is not None:
                    reg[opinfo] = val
            i += 2
        elif op == UWOP_SAVE_NONVOL_FAR:
            off = _slot_u32(codes, i + 1)
            if applies:
                val = _ru64(read_mem, reg[RSP] + off)
                if val is not None:
                    reg[opinfo] = val
            i += 3
        elif op == UWOP_SAVE_XMM128:  # XMM not tracked; just skip its slots
            i += 2
        elif op == UWOP_SAVE_XMM128_FAR:
            i += 3
        elif op == UWOP_PUSH_MACHFRAME:
            if applies:
                base = reg[RSP] + (8 if opinfo else 0)  # opinfo=1 -> error code
                new_rip = _ru64(read_mem, base)
                new_rsp = _ru64(read_mem, base + 24)
                if new_rip is None or new_rsp is None:
                    return "fail"
                return f"machframe:{new_rip}:{new_rsp}"
            i += 1
        else:
            return "fail"

    if flags & UNW_FLAG_CHAININFO:
        # A chained RUNTIME_FUNCTION follows the code array, padded to an even
        # number of slots. Replay the parent's opcodes too.
        slots = count + (count & 1)
        raw = read_mem(info + 4 + slots * 2, 12)
        if raw and len(raw) >= 12:
            parent = RuntimeFunction(
                int.from_bytes(raw[0:4], "little"),
                int.from_bytes(raw[4:8], "little"),
                int.from_bytes(raw[8:12], "little") & ~1,
            )
            return _apply_unwind_info(
                read_mem, image_base, parent, rip_rva, reg, primary=False
            )
    return "ok"


def virtual_unwind(read_mem, image_base, rip, rsp, rbp):
    """Unwind a single frame. Returns the caller's RegState, or None at bottom.

    A leaf function (no .pdata record) has pushed nothing: the return address
    is simply at [RSP].
    """
    func = lookup_runtime_function(read_mem, image_base, rip - image_base)
    if func is None:
        ret = _ru64(read_mem, rsp)
        if not ret:
            return None
        return RegState(ret, rsp + 8, rbp)

    reg = [None] * 16
    reg[RSP] = rsp
    reg[RBP] = rbp
    status = _apply_unwind_info(
        read_mem, image_base, func, rip - image_base, reg, primary=True
    )
    if status == "fail":
        return None
    if status.startswith("machframe:"):
        _, new_rip, new_rsp = status.split(":")
        new_rip, new_rsp = int(new_rip), int(new_rsp)
        if not new_rip:
            return None
        return RegState(new_rip, new_rsp, reg[RBP])

    ret = _ru64(read_mem, reg[RSP])
    if not ret:
        return None
    return RegState(ret, reg[RSP] + 8, reg[RBP])


# --------------------------------------------------------------------------- #
# Full-stack walk
# --------------------------------------------------------------------------- #
def _call_preceded(read_mem, target):
    """True if the bytes just before ``target`` end in a CALL instruction.

    A genuine return address always sits immediately after a call. Covers the
    E8 rel32 form and the common FF /2 (indirect call) encodings. Heuristic by
    nature, so a caller should mark frames recovered this way accordingly.
    """
    buf = read_mem(target - 16, 16)
    if not buf or len(buf) < 16:
        return False
    if buf[11] == 0xE8:  # E8 rel32 -> 5-byte call ending at target
        return True
    # FF /2: the ModRM reg field == 2 selects CALL. Check the lengths an
    # indirect call commonly takes (2, 3, 6, 7 bytes including prefixes).
    for length in (2, 3, 6, 7):
        op = 16 - length
        if buf[op] == 0xFF and (buf[op + 1] & 0x38) == 0x10:
            return True
    return False


def _scan_for_return(read_mem, resolve_module, start_rsp, max_slots=256):
    """Scan the stack upward for the next call-preceded, in-module pointer.

    Returns (return_address, rsp_above_it) or None. Used only when table-based
    unwinding fails, e.g. the function's .pdata page is not resident.
    """
    addr = start_rsp
    for _ in range(max_slots):
        val = _ru64(read_mem, addr)
        if val is None:
            return None
        if val and resolve_module(val) is not None and _call_preceded(read_mem, val):
            return val, addr + 8
        addr += 8
    return None


def unwind_stack(resolve_module, read_mem, rip, rsp, rbp, max_frames=256):
    """Yield Frame(rip, rsp, rbp, trust) from the innermost frame outward.

    ``resolve_module(addr)`` returns the image base of the module containing
    ``addr`` (for its .pdata), or None. A frame is ``trust="exact"`` when
    recovered from unwind tables and ``trust="heuristic"`` when recovered by
    the stack scan. RSP strictly increases every step, so the walk always makes
    progress; it stops when neither method yields a higher frame, or at
    ``max_frames``.
    """
    trust = "exact"
    for _ in range(max_frames):
        yield Frame(rip, rsp, rbp, trust)
        base = resolve_module(rip)
        nxt = (
            virtual_unwind(read_mem, base, rip, rsp, rbp)
            if base is not None
            else None
        )
        if nxt is not None and nxt.rip and nxt.rsp > rsp:
            rip, rsp, rbp = nxt.rip, nxt.rsp, nxt.rbp
            trust = "exact"
            continue
        scan_from = nxt.rsp if (nxt is not None and nxt.rsp > rsp) else rsp
        found = _scan_for_return(read_mem, resolve_module, scan_from)
        if found is None:
            return
        rip, rsp = found
        trust = "heuristic"
