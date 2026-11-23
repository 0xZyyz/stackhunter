# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#

import bisect
import logging
from typing import List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import modules, pslist, threads
from volatility3.plugins.windows.stackhunter import context as thread_context
from volatility3.plugins.windows.stackhunter import images, pe, unwind

vollog = logging.getLogger(__name__)


def canonical(addr: int) -> int:
    """Sign-extend a 48-bit x64 virtual address into canonical form.

    Kernel pointers come back from some symbol types with the top 16 bits
    stripped, so 0xffffc70cfc3e8e30 reads as 0xc70cfc3e8e30 and matches nothing.
    User-mode addresses have bit 47 clear and are returned unchanged.
    """
    if addr & (1 << 47):
        return addr | 0xFFFF000000000000
    return addr


class _ModuleMap:
    """Sorted [base, end) ranges of a process's modules for O(log n) lookup."""

    def __init__(self, entries: List[Tuple[int, int, str]]):
        self._ranges = sorted(entries)
        self._starts = [base for base, _end, _name in self._ranges]

    def find(self, addr: int) -> Optional[Tuple[int, int, str]]:
        i = bisect.bisect_right(self._starts, addr) - 1
        if 0 <= i < len(self._ranges):
            base, end, name = self._ranges[i]
            if base <= addr < end:
                return base, end, name
        return None


class CallStack(interfaces.plugins.PluginInterface):
    """Unwinds and symbolizes the x64 call stack of each process thread."""

    _required_framework_version = (2, 4, 0)
    _version = (0, 2, 0)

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
                name="kernel-stacks",
                description=(
                    "Also walk each thread's kernel stack (heuristic seed: "
                    "_KSWITCH_FRAME is not in public symbols)"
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

    @staticmethod
    def _build_module_map(proc) -> _ModuleMap:
        entries: List[Tuple[int, int, str]] = []
        try:
            mods = proc.load_order_modules()
        except exceptions.InvalidAddressException:
            return _ModuleMap(entries)
        for mod in mods:
            try:
                base = canonical(int(mod.DllBase))
                size = int(mod.SizeOfImage)
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                continue
            if not (base and size):
                continue
            # Keep the range even when the name string is paged out, otherwise
            # the module's whole address space looks unbacked. Common in kernel
            # crash dumps, which carry little user-mode memory.
            try:
                name = mod.BaseDllName.get_string() or "<unnamed>"
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                name = "<unnamed>"
            entries.append((base, base + size, name))
        return _ModuleMap(entries)

    @staticmethod
    def _with_vad_images(modmap: "_ModuleMap", proc, read_mem) -> "_ModuleMap":
        """Add images the VAD tree maps but the PEB list does not show."""
        entries = list(modmap._ranges)
        for start, end, name, _path in images.mapped_images(proc, read_mem):
            if modmap.find(start) is None:
                entries.append((start, end + 1, name or "<unnamed>"))
        return _ModuleMap(entries)

    @staticmethod
    def _make_symbolizer(modmap: _ModuleMap, read_mem):
        """Build a cached address -> (module, symbol) resolver for one process.

        Export tables are parsed lazily and cached per module base, so a DLL
        shared by many threads is parsed once.
        """
        export_cache = {}

        def symbolize(rip: int) -> Tuple[str, str]:
            hit = modmap.find(rip)
            if hit is None:
                return "UNKNOWN", f"{rip:#x}"
            base, _end, name = hit
            emap = export_cache.get(base)
            if emap is None:
                emap = pe.ExportMap(pe.export_symbols(read_mem, base))
                export_cache[base] = emap
            rva = rip - base
            if emap:
                nearest = emap.nearest(rva)
                if nearest is not None:
                    func, delta = nearest
                    if delta:
                        return name, f"{name}!{func}+{delta:#x}"
                    return name, f"{name}!{func}"
            return name, f"{name}+{rva:#x}"

        return symbolize

    def _kernel_space(self):
        """Return (read_mem, resolve_module, symbolize) for kernel addresses.

        Kernel frames live in the kernel layer and in driver images, neither of
        which the per-process view covers, so they need their own reader and
        module map. Built once and reused for every thread.
        """
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]

        entries: List[Tuple[int, int, str]] = []
        try:
            for mod in modules.Modules.list_modules(self.context, self.config["kernel"]):
                try:
                    base = canonical(int(mod.DllBase))
                    size = int(mod.SizeOfImage)
                    name = mod.BaseDllName.get_string()
                except (exceptions.InvalidAddressException, ValueError, AttributeError):
                    continue
                if base and size:
                    entries.append((base, base + size, name))
        except exceptions.InvalidAddressException:
            pass
        kmap = _ModuleMap(entries)
        vollog.debug(f"kernel module map: {len(entries)} modules")

        def read_mem(addr, size):
            try:
                return layer.read(addr, size)
            except exceptions.InvalidAddressException:
                return None

        def resolve_module(addr):
            hit = kmap.find(addr)
            return hit[0] if hit else None

        return read_mem, resolve_module, self._make_symbolizer(kmap, read_mem)

    @staticmethod
    def _kernel_frames(kernel_space, thread, pid, proc_name, tid, max_frames):
        """Walk one thread's kernel stack.

        ``_KTHREAD.KernelStack`` points at the saved kernel stack pointer, but
        the switch frame on top of it (`_KSWITCH_FRAME`) is not described in
        public symbols, so its layout cannot be read portably. Instead the
        stack is scanned for the first call-preceded pointer into a kernel
        module; table unwinding takes over from there. The seed frame is
        therefore always heuristic.
        """
        read_mem, resolve_module, symbolize = kernel_space
        try:
            stack_pointer = canonical(int(thread.Tcb.KernelStack))
        except (exceptions.InvalidAddressException, AttributeError, ValueError):
            return
        if not stack_pointer:
            vollog.debug(f"tid {tid}: KernelStack is 0")
            return
        seed = unwind._scan_for_return(read_mem, resolve_module, stack_pointer)
        if seed is None:
            vollog.debug(f"tid {tid}: no kernel frame found at {stack_pointer:#x}")
            return
        rip, rsp = seed
        for i, frame in enumerate(
            unwind.unwind_stack(
                resolve_module, read_mem, rip, rsp, 0, max_frames=max_frames
            )
        ):
            module, symbol = symbolize(frame.rip)
            yield (
                0,
                (
                    pid,
                    proc_name,
                    tid,
                    "kernel",
                    i,
                    format_hints.Hex(frame.rip),
                    format_hints.Hex(frame.rsp),
                    module,
                    symbol,
                    "heuristic" if i == 0 else frame.trust,
                ),
            )

    def _generator(self):
        kernel_name = self.config["kernel"]
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        max_frames = self.config.get("max-frames", 256)
        want_kernel = self.config.get("kernel-stacks", False)
        kernel_space = self._kernel_space() if want_kernel else None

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

            try:
                proc_layer_name = proc.add_process_layer()
            except exceptions.InvalidAddressException:
                continue
            proc_layer = self.context.layers[proc_layer_name]
            modmap = self._build_module_map(proc)

            def read_mem(addr, size, _layer=proc_layer):
                try:
                    return _layer.read(addr, size)
                except exceptions.InvalidAddressException:
                    return None

            def resolve_module(addr, _m=modmap):
                hit = _m.find(addr)
                return hit[0] if hit else None

            modmap = self._with_vad_images(modmap, proc, read_mem)

            def resolve_module(addr, _m=modmap):
                hit = _m.find(addr)
                return hit[0] if hit else None

            symbolize = self._make_symbolizer(modmap, read_mem)

            for thread in threads.Threads.list_threads(
                self.context, kernel_name, proc
            ):
                try:
                    tid = int(thread.Cid.UniqueThread)
                    ctx = thread_context.get_user_context(
                        self.context, kernel_name, thread
                    )
                except exceptions.InvalidAddressException:
                    continue

                if ctx is None:
                    yield (
                        0,
                        (
                            pid,
                            proc_name,
                            tid,
                            "user",
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            "<no user context>",
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                        ),
                    )
                else:
                    for i, frame in enumerate(
                        unwind.unwind_stack(
                            resolve_module,
                            read_mem,
                            ctx.rip,
                            ctx.rsp,
                            ctx.rbp,
                            max_frames=max_frames,
                        )
                    ):
                        module, symbol = symbolize(frame.rip)
                        yield (
                            0,
                            (
                                pid,
                                proc_name,
                                tid,
                                "user",
                                i,
                                format_hints.Hex(frame.rip),
                                format_hints.Hex(frame.rsp),
                                module,
                                symbol,
                                frame.trust,
                            ),
                        )

                if kernel_space is not None:
                    yield from self._kernel_frames(
                        kernel_space, thread, pid, proc_name, tid, max_frames
                    )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("TID", int),
                ("Mode", str),
                ("Frame", int),
                ("Rip", format_hints.Hex),
                ("Rsp", format_hints.Hex),
                ("Module", str),
                ("Symbol", str),
                ("Confidence", str),
            ],
            self._generator(),
        )
