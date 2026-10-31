# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Recovers the register state that a thread's stack walk starts from.

A thread that is not executing on a CPU had its user-mode registers saved in
a _KTRAP_FRAME when it last entered the kernel (system call, interrupt or
exception). On x64 that frame sits directly below _KTHREAD.InitialStack, so we
read it from there first and fall back to the _KTHREAD.TrapFrame pointer,
which can be stale or point at a nested kernel-mode frame.
"""

import dataclasses
import enum
import logging
from typing import Optional

from volatility3.framework import exceptions, interfaces

vollog = logging.getLogger(__name__)

# Highest canonical user-mode address on x64 Windows
USER_ADDRESS_MAX = 0x7FFF_FFFF_FFFF

# _KTHREAD_STATE value for a thread that was on a CPU when memory was captured
THREAD_STATE_RUNNING = 2


class ContextSource(enum.Enum):
    INITIAL_STACK = "InitialStack"
    TRAP_FRAME = "TrapFrame"


@dataclasses.dataclass(frozen=True)
class ThreadContext:
    rip: int
    rsp: int
    rbp: int
    source: ContextSource
    # The thread was running in user mode, so the saved frame predates the capture
    stale: bool


def _is_user_trap_frame(trap_frame: interfaces.objects.ObjectInterface) -> bool:
    """A trap frame taken from user mode has a ring 3 CS and user-mode RIP/RSP."""
    return (
        (trap_frame.SegCs & 3) == 3
        and 0 < trap_frame.Rip <= USER_ADDRESS_MAX
        and 0 < trap_frame.Rsp <= USER_ADDRESS_MAX
    )


def get_user_context(
    context: interfaces.context.ContextInterface,
    kernel_module_name: str,
    thread: interfaces.objects.ObjectInterface,
) -> Optional[ThreadContext]:
    """Returns the saved user-mode registers of an _ETHREAD.

    Returns None for system threads (no TEB) and for threads whose trap
    frame is paged out or does not describe a user-mode entry.
    """
    kernel = context.modules[kernel_module_name]
    tcb = thread.Tcb

    if not tcb.Teb:
        return None

    trap_frame_size = kernel.get_type("_KTRAP_FRAME").size
    candidates = [
        (ContextSource.INITIAL_STACK, int(tcb.InitialStack) - trap_frame_size),
        (ContextSource.TRAP_FRAME, int(tcb.TrapFrame)),
    ]

    for source, offset in candidates:
        if not offset:
            continue
        try:
            trap_frame = kernel.object(
                object_type="_KTRAP_FRAME", offset=offset, absolute=True
            )
            if not _is_user_trap_frame(trap_frame):
                continue
            return ThreadContext(
                rip=int(trap_frame.Rip),
                rsp=int(trap_frame.Rsp),
                rbp=int(trap_frame.Rbp),
                source=source,
                stale=tcb.State == THREAD_STATE_RUNNING,
            )
        except exceptions.InvalidAddressException:
            vollog.debug(
                f"Trap frame at {offset:#x} for thread {thread.vol.offset:#x} is not readable"
            )

    return None
