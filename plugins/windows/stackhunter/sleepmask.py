# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Artifacts left by sleep-mask implants: staged CONTEXT records.

Ekko, Foliage and the sleep masks built on them hide an implant while it sleeps
by encrypting it and flipping it non-executable, then waking it with a chain of
pre-built CONTEXT records, each set to "call" one API when resumed through
NtContinue: VirtualProtect (RW) -> SystemFunction032 (encrypt) -> wait ->
SystemFunction032 (decrypt) -> VirtualProtect (RX). The encrypted implant may be
unreadable, but those CONTEXT records sit in plain memory.

A legitimate captured CONTEXT has its RIP somewhere inside the code that was
running. A CONTEXT whose RIP is *exactly the entry point* of VirtualProtect or
NtContinue is a staged call, not a captured state.

Every x64 user-mode CONTEXT carries the same segment selectors, which makes the
records cheap to find with a byte search:
CS=0x33 DS=0x2b ES=0x2b FS=0x53 GS=0x2b SS=0x2b.
"""

import collections

# SegCs..SegSs, at CONTEXT+0x38.
SEGMENT_SIGNATURE = bytes.fromhex("33002b002b0053002b002b00")
SEGMENT_OFFSET = 0x38
CONTEXT_PROBE_SIZE = 0x100   # enough to reach Rip at +0xF8
CONTEXT_AMD64 = 0x100000
USER_SPACE_LIMIT = 0x0000800000000000

Context = collections.namedtuple("Context", "flags rip rsp rcx rdx r8 r9")

# Staged calls that only make sense as part of a sleep-mask chain.
STRONG_TARGETS = frozenset({
    "virtualprotect", "virtualprotectex",
    "ntprotectvirtualmemory", "zwprotectvirtualmemory",
    "systemfunction032", "systemfunction033",  # RC4 in advapi32/cryptsp
    "ntcontinue", "zwcontinue",
})
# Waits and signals appear in the same chains but are weaker on their own.
WEAK_TARGETS = frozenset({
    "waitforsingleobject", "waitforsingleobjectex",
    "ntwaitforsingleobject", "zwwaitforsingleobject",
    "ntsignalandwaitforsingleobject", "zwsignalandwaitforsingleobject",
    "setevent", "ntsetevent", "zwsetevent",
    "sleep", "sleepex", "ntdelayexecution", "zwdelayexecution",
})


def _u32(buf, off):
    return int.from_bytes(buf[off:off + 4], "little")


def _u64(buf, off):
    return int.from_bytes(buf[off:off + 8], "little")


def parse_context(buf):
    """Parse a CONTEXT starting at ``buf[0]``, or return None if implausible."""
    if not buf or len(buf) < CONTEXT_PROBE_SIZE:
        return None
    if buf[SEGMENT_OFFSET:SEGMENT_OFFSET + len(SEGMENT_SIGNATURE)] != SEGMENT_SIGNATURE:
        return None
    flags = _u32(buf, 0x30)
    if not flags & CONTEXT_AMD64:
        return None
    rip, rsp = _u64(buf, 0xF8), _u64(buf, 0x98)
    if not 0 < rip < USER_SPACE_LIMIT or not 0 < rsp < USER_SPACE_LIMIT:
        return None
    return Context(flags, rip, rsp,
                   rcx=_u64(buf, 0x80), rdx=_u64(buf, 0x88),
                   r8=_u64(buf, 0xB8), r9=_u64(buf, 0xC0))


def classify_target(function_name):
    """'HIGH' / 'MEDIUM' for a staged call to a sleep-mask API, else None."""
    if not function_name:
        return None
    name = function_name.lower()
    if name in STRONG_TARGETS:
        return "HIGH"
    if name in WEAK_TARGETS:
        return "MEDIUM"
    return None
