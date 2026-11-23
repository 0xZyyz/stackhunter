# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Call-site validation: does the CALL before a return address lead to its callee?

A real stack is a chain of calls. Frame N+1's return address sits just after a
CALL instruction, and that CALL - directly, or through an import thunk or a tail
jump - reaches the function frame N is executing in.

Stack spoofers (ThreadStackSpoofer, SilentMoonwalk, synthetic-frame sleep
masks) fabricate frames from addresses inside legitimate modules, usually picked
to sit after a CALL so a naive "is this call-preceded?" check passes. What they
cannot easily fake is that the call leads to the next frame's function.

The rule only reports a *proven* mismatch. Anything that cannot be resolved - a
register call (``call rax``), a Control Flow Guard dispatcher that ends in
``jmp rax``, a function with no unwind data - yields no verdict.

Reads go through ``read_mem(addr, size)`` and modules resolve through
``resolve_module(addr) -> image_base``, as in ``unwind``.
"""

import capstone
from capstone import x86

try:  # package import inside Volatility; flat import in the unit tests
    from . import unwind
except ImportError:  # pragma: no cover
    import unwind

MAX_HOPS = 6          # thunk -> hot -> cold -> tail jump chains are short in practice
SCAN_LIMIT = 0x1000   # bytes of a function scanned for tail jumps
LEAF_SCAN_LIMIT = 0x400  # bytes swept from code that has no unwind data

_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_MD.detail = True

# Instructions after which control never falls through to the next byte.
_TERMINATORS = frozenset({"ret", "retf", "jmp", "int3", "ud2", "hlt"})

# Lengths a CALL ending at a return address can have, most common first:
# E8 rel32 (5), FF 15 [rip+d32] (6), FF D0 (2), 41 FF D0 / FF 50 d8 (3),
# FF 90 d32 (6), REX + FF 15 / FF 94 SIB d32 (7), FF 54 SIB d8 (4).
_CALL_LENGTHS = (5, 6, 2, 3, 7, 4)


def _rip_slot(insn, op):
    """Address of a [rip+disp] memory operand, or None for other addressing."""
    if op.type != x86.X86_OP_MEM:
        return None
    if op.mem.base != x86.X86_REG_RIP or op.mem.index != 0:
        return None
    return insn.address + insn.size + op.mem.disp


def decode_call_before(read_mem, ret_addr):
    """Return the capstone CALL instruction ending exactly at ``ret_addr``."""
    buf = read_mem(ret_addr - 7, 7)
    if not buf or len(buf) < 7:
        return None
    for length in _CALL_LENGTHS:
        for insn in _MD.disasm(buf[7 - length:], ret_addr - length, 1):
            if insn.size == length and insn.mnemonic == "call":
                return insn
    return None


def call_target(read_mem, insn):
    """Resolve a CALL's destination, or None when it depends on registers."""
    if not insn.operands:
        return None
    op = insn.operands[0]
    if op.type == x86.X86_OP_IMM:
        return op.imm & 0xFFFFFFFFFFFFFFFF
    slot = _rip_slot(insn, op)
    if slot is not None:
        return unwind._ru64(read_mem, slot)
    return None


class CallSiteValidator:
    """Per-process validator; caches function bounds and branch scans."""

    def __init__(self, read_mem, resolve_module):
        self._read = read_mem
        self._resolve = resolve_module
        self._fn_cache = {}
        self._branch_cache = {}

    def function_bounds(self, addr):
        """(start, end) of the primary function containing ``addr``, or None.

        Chained unwind entries describe cold fragments split away from a
        function; the chain is followed back to the primary entry so that a
        fragment and its parent compare equal.
        """
        if addr in self._fn_cache:
            return self._fn_cache[addr]
        result = None
        base = self._resolve(addr)
        if base is not None:
            func = unwind.lookup_runtime_function(self._read, base, addr - base)
            for _ in range(8):
                if func is None:
                    break
                hdr = self._read(base + func.unwind_rva, 4)
                if not hdr or len(hdr) < 4 or not (hdr[0] >> 3) & unwind.UNW_FLAG_CHAININFO:
                    break
                slots = hdr[2] + (hdr[2] & 1)
                raw = self._read(base + func.unwind_rva + 4 + slots * 2, 12)
                if not raw or len(raw) < 12:
                    break
                func = unwind.RuntimeFunction(
                    int.from_bytes(raw[0:4], "little"),
                    int.from_bytes(raw[4:8], "little"),
                    int.from_bytes(raw[8:12], "little") & ~1,
                )
            if func is not None:
                result = (base + func.begin, base + func.end)
        self._fn_cache[addr] = result
        return result

    def fragment_bounds(self, addr):
        """(start, end) of the exact unwind entry covering ``addr``, or None.

        Optimised Windows binaries split functions into hot and cold fragments,
        each with its own RUNTIME_FUNCTION. Identity uses the primary function
        (``function_bounds``); scanning must use the fragment, or a tail jump
        that lives in the cold half is never seen.
        """
        base = self._resolve(addr)
        if base is None:
            return None
        func = unwind.lookup_runtime_function(self._read, base, addr - base)
        if func is None:
            return None
        return base + func.begin, base + func.end

    def _leaf_branches(self, start):
        """Branch targets of code with no unwind data, decoded up to its exit.

        No RUNTIME_FUNCTION does not mean "small thunk": leaf functions (which
        never touch the stack) legitimately have no unwind data and can be any
        length. So decode forward until the first ret/jmp/int3 rather than
        guessing a window. Every jump target is kept - with no known bounds
        there is no "inside the function" to exclude. (Both rules were learned
        from false positives: KERNELBASE!Sleep is `xor edx,edx; jmp SleepEx`
        with SleepEx 16 bytes on; a CoreMessaging leaf tail-jumps at +0x27.)
        """
        key = ("leaf", start)
        if key in self._branch_cache:
            return self._branch_cache[key]
        code = self._read(start, LEAF_SCAN_LIMIT)
        targets, dynamic, ended = [], False, False
        if not code:
            dynamic = True
        else:
            for insn in _MD.disasm(code, start):
                if insn.group(capstone.CS_GRP_JUMP) and insn.operands:
                    op = insn.operands[0]
                    if op.type == x86.X86_OP_IMM:
                        targets.append(op.imm)
                    else:
                        slot = _rip_slot(insn, op)
                        if slot is None:
                            dynamic = True  # jmp rax / jmp [reg]: unknowable
                        else:
                            dest = unwind._ru64(self._read, slot)
                            if dest:
                                targets.append(dest)
                if insn.mnemonic in _TERMINATORS:
                    ended = True
                    break
            if not ended:
                dynamic = True  # never reached an exit: cannot bound it
        result = (targets, dynamic)
        self._branch_cache[key] = result
        return result

    def _branches(self, start, end, exact_range=True):
        """Branch targets leaving [start, end), and whether any is register-driven.

        Returns (targets, dynamic). ``dynamic`` is True when the code contains an
        indirect jump through a register, or when it could not be read or was
        too large to scan fully: in all of those the set of reachable functions
        is unknown, so no verdict can be given.
        """
        key = (start, end, exact_range)
        if key in self._branch_cache:
            return self._branch_cache[key]
        size = end - start
        if size <= 0 or size > SCAN_LIMIT:
            result = ([], True)
        else:
            code = self._read(start, size)
            if not code:
                result = ([], True)
            else:
                targets, dynamic, last = [], False, None
                for insn in _MD.disasm(code, start):
                    last = insn
                    if not insn.group(capstone.CS_GRP_JUMP) or not insn.operands:
                        continue
                    op = insn.operands[0]
                    if op.type == x86.X86_OP_IMM:
                        if not start <= op.imm < end:
                            targets.append(op.imm)
                        continue
                    slot = _rip_slot(insn, op)
                    if slot is not None:
                        dest = unwind._ru64(self._read, slot)
                        if dest:
                            targets.append(dest)
                    else:
                        dynamic = True  # jmp rax / jmp [reg+...]: dispatcher
                if exact_range:
                    if last is None or last.address + last.size < end:
                        dynamic = True  # could not decode the whole fragment
                    elif last.mnemonic not in _TERMINATORS:
                        # No ret or jmp at the end: control runs on into the
                        # next function. MSVC adjustor thunks do exactly this.
                        targets.append(end)
                result = (targets, dynamic)
        self._branch_cache[key] = result
        return result

    def mismatch(self, caller_ret, callee_rip):
        """Describe a proven call-site mismatch, or return None.

        None covers both "consistent" and "cannot tell"; the rule never reports
        an unresolvable chain as a spoof.
        """
        insn = decode_call_before(self._read, caller_ret)
        if insn is None:
            return None
        target = call_target(self._read, insn)
        if not target:
            return None
        callee_fn = self.function_bounds(callee_rip)
        if callee_fn is None:
            return None
        want = callee_fn[0]

        frontier, seen = [target], set()
        for _ in range(MAX_HOPS):
            following = []
            for node in frontier:
                if node in seen:
                    continue
                seen.add(node)
                if node == want:
                    return None
                if self._resolve(node) is None:
                    return None  # leads outside every module: SH01's territory
                bounds = self.function_bounds(node)
                if bounds is not None and bounds[0] == want:
                    return None
                fragment = self.fragment_bounds(node)
                if fragment is not None:
                    targets, dynamic = self._branches(*fragment)
                else:
                    # No unwind data: a thunk or a leaf function.
                    targets, dynamic = self._leaf_branches(node)
                if dynamic:
                    return None
                following.extend(targets)
            if not following:
                break
            frontier = following
        else:
            return None  # chain longer than MAX_HOPS: undecided, not a spoof

        return (
            f"call at {insn.address:#x} targets {target:#x}, which does not "
            f"lead to the callee's function at {want:#x}"
        )
