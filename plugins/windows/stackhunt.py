# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#

import bisect
import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads, vadinfo
from volatility3.plugins.windows.stackhunter import context as thread_context
from volatility3.plugins.windows.stackhunter import detect, unwind

vollog = logging.getLogger(__name__)

# _KTHREAD_STATE value for a thread blocked in a wait.
THREAD_STATE_WAITING = 5


class _Ranges:
    """Sorted inclusive [start, end] ranges with an attached payload."""

    def __init__(self, entries):
        self._ranges = sorted(entries)
        self._starts = [start for start, _end, _payload in self._ranges]

    def find(self, addr):
        i = bisect.bisect_right(self._starts, addr) - 1
        if 0 <= i < len(self._ranges):
            start, end, payload = self._ranges[i]
            if start <= addr <= end:
                return payload
        return None


class _ProcContext:
    """Per-process memory reader, module ranges and VAD backing information."""

    def __init__(self, context, kernel_name, proc):
        self.ok = False
        self.layer = None
        self.module_count = 0
        self.modules = _Ranges([])
        self.vads = _Ranges([])
        try:
            layer_name = proc.add_process_layer()
        except exceptions.InvalidAddressException:
            return
        self.layer = context.layers[layer_name]
        module_entries = self._module_ranges(proc)
        self.module_count = len(module_entries)
        self.modules = _Ranges(module_entries)
        self.vads = _Ranges(self._vad_ranges(context, kernel_name, proc))
        self.ok = True

    @staticmethod
    def _module_ranges(proc):
        out = []
        try:
            mods = proc.load_order_modules()
        except exceptions.InvalidAddressException:
            return out
        for mod in mods:
            try:
                base = int(mod.DllBase)
                size = int(mod.SizeOfImage)
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                continue
            if not (base and size):
                continue
            # The name string can be paged out while the range stays valid -
            # common in kernel crash dumps, which carry little user memory.
            # Dropping the module would make its whole address range look
            # unbacked and fire SH01/SH04 on every thread that touches it, so
            # keep the range and leave the name unknown.
            try:
                name = mod.BaseDllName.get_string() or None
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                name = None
            out.append((base, base + size - 1, (base, name)))
        return out

    @staticmethod
    def _vad_ranges(context, kernel_name, proc):
        """(start, end, (backed, executable)) for every VAD in the process.

        ``backed`` means the region maps a file; ``executable`` means its
        protection grants EXECUTE. Both matter: the stack and heap are private
        but not executable, so only the executable ones can hold real code.
        """
        out = []
        protect_values = None
        try:
            kernel = context.modules[kernel_name]
            protect_values = vadinfo.VadInfo.protect_values(
                context, kernel.layer_name, kernel.symbol_table_name
            )
        except Exception as exc:
            # Fail loudly: if this lookup breaks, every region looks
            # non-executable and the unbacked-code rules silently stop firing.
            vollog.warning(f"VAD protection lookup failed, SH01/SH02/SH06 disabled: {exc}")
            protect_values = None
        try:
            root = proc.get_vad_root()
            for vad in root.traverse():
                try:
                    start = int(vad.get_start())
                    end = int(vad.get_end())
                except (exceptions.InvalidAddressException, AttributeError):
                    continue
                try:
                    name = vad.get_file_name()
                    backed = isinstance(name, str) and bool(name)
                except Exception:
                    backed = False
                executable = False
                if protect_values is not None:
                    try:
                        protection = vad.get_protection(
                            protect_values, vadinfo.winnt_protections
                        )
                        executable = "EXECUTE" in str(protection).upper()
                    except Exception:
                        executable = False
                out.append((start, end, (backed, executable)))
        except (exceptions.InvalidAddressException, AttributeError):
            pass
        unbacked = sum(1 for _s, _e, (b, x) in out if x and not b)
        vollog.debug(
            f"VADs: {len(out)} total, {unbacked} executable and not file-backed"
        )
        return out

    # --- predicates handed to the detection rules ------------------------- #
    def read_mem(self, addr, size):
        try:
            return self.layer.read(addr, size)
        except exceptions.InvalidAddressException:
            return None

    def resolve_module(self, addr):
        hit = self.modules.find(addr)
        return hit[0] if hit else None

    def module_name(self, addr):
        hit = self.modules.find(addr)
        return hit[1] if hit else None

    def is_image(self, addr):
        return self.modules.find(addr) is not None

    def is_unbacked_code(self, addr):
        """Committed, executable and not backed by a mapped file."""
        hit = self.vads.find(addr)
        if hit is None:
            return False
        backed, executable = hit
        return executable and not backed

    def call_preceded(self, addr):
        return unwind._call_preceded(self.read_mem, addr)


class StackHunt(interfaces.plugins.PluginInterface):
    """Flags threads whose call stacks show signs of injected or hidden code."""

    _required_framework_version = (2, 4, 0)
    _version = (0, 1, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel64"],
            ),
            requirements.ListRequirement(
                name="pid",
                description="Filter on specific process IDs",
                element_type=int,
                optional=True,
            ),
            requirements.IntRequirement(
                name="max-frames",
                description="Maximum number of frames to unwind per thread",
                default=256,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="experimental",
                description=(
                    "Enable rules still being tuned (SH03); noisy until the "
                    "unwinder is validated against WinDbg"
                ),
                default=False,
                optional=True,
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="threads", component=threads.Threads, version=(3, 0, 0)
            ),
        ]

    def _generator(self):
        kernel_name = self.config["kernel"]
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        max_frames = self.config.get("max-frames", 256)

        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=kernel_name,
            filter_func=filter_func,
        ):
            try:
                pid = int(proc.UniqueProcessId)
                proc_name = utility.array_to_string(proc.ImageFileName)
            except exceptions.InvalidAddressException:
                continue

            pc = _ProcContext(self.context, kernel_name, proc)
            if not pc.ok:
                continue
            if not pc.module_count:
                # No loaded-module list means no way to tell image-backed code
                # from injected code, so every address would look unbacked.
                # Report nothing rather than flag the whole process.
                vollog.debug(
                    f"pid {pid}: no module list available, skipping user-mode rules"
                )
                continue

            for thread in threads.Threads.list_threads(
                self.context, kernel_name, proc
            ):
                try:
                    tid = int(thread.Cid.UniqueThread)
                    state = int(thread.Tcb.State)
                    ctx = thread_context.get_user_context(
                        self.context, kernel_name, thread
                    )
                except exceptions.InvalidAddressException:
                    continue
                if ctx is None:
                    continue

                frames = list(
                    unwind.unwind_stack(
                        pc.resolve_module,
                        pc.read_mem,
                        ctx.rip,
                        ctx.rsp,
                        ctx.rbp,
                        max_frames=max_frames,
                    )
                )
                try:
                    start_address = int(thread.Win32StartAddress)
                except (exceptions.InvalidAddressException, AttributeError, ValueError):
                    start_address = 0

                findings = detect.run_all(
                    frames,
                    state == THREAD_STATE_WAITING,
                    start_address,
                    pc.is_image,
                    pc.is_unbacked_code,
                    pc.call_preceded,
                    pc.module_name,
                    include_experimental=self.config.get("experimental", False),
                )
                for finding in findings:
                    yield (
                        0,
                        (
                            pid,
                            proc_name,
                            tid,
                            finding.rule,
                            finding.severity,
                            finding.frame
                            if finding.frame >= 0
                            else renderers.NotAvailableValue(),
                            format_hints.Hex(finding.address),
                            pc.module_name(finding.address) or "UNKNOWN",
                            finding.detail,
                        ),
                    )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("TID", int),
                ("Rule", str),
                ("Severity", str),
                ("Frame", int),
                ("Address", format_hints.Hex),
                ("Module", str),
                ("Detail", str),
            ],
            self._generator(),
        )
