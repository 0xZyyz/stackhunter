# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#

import bisect
import logging
from typing import List

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.layers import scanners
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads, vadinfo
from volatility3.plugins.windows.stackhunter import context as thread_context
from volatility3.plugins.windows.stackhunter import callsite, detect, images, pe, sleepmask, unwind

vollog = logging.getLogger(__name__)

# _KTHREAD_STATE value for a thread blocked in a wait.
THREAD_STATE_WAITING = 5

# Cross-process code comparison (SH07).
CODE_SAMPLE_BYTES = 32   # enough to catch a stomped body, cheap to read
REF_PROCESS_LIMIT = 6    # reference copies kept per module name
MIN_AGREEING_REFS = 2

# SH08 only trusts the VAD tree when it covers ntdll and at most this many
# PEB-listed modules lack a VAD. More than that is a truncated walk, and a
# missing VAD is a gap in what we could see, not evidence of hidden code.
MAX_MODULES_WITHOUT_VAD = 1

# SH10 scans private memory for staged CONTEXT records. Bounded so one huge heap
# (a browser's, say) cannot dominate the run.
MAX_CONTEXT_SCAN_REGION = 64 * 1024 * 1024
MAX_CONTEXT_SCAN_PER_PROCESS = 512 * 1024 * 1024
MAX_APCS_PER_THREAD = 64

# Image pages missing from one process are borrowed from another process that
# maps the same image at the same base (system DLLs share a base per boot).
RAW_STACK_SCAN = 0x800       # bytes of stack read by SH12
IMAGE_BORROW_LAYERS = 128  # each page is tried once; results (hit or miss) are cached    # a lone reference could itself be the stomped one


class _Ranges:
    """Sorted inclusive [start, end] ranges with an attached payload."""

    def __init__(self, entries):
        self._ranges = sorted(entries)
        self._starts = [start for start, _end, _payload in self._ranges]

    def find_range(self, addr):
        """Return the (start, end) of the range containing addr, or None."""
        i = bisect.bisect_right(self._starts, addr) - 1
        if 0 <= i < len(self._ranges):
            start, end, _payload = self._ranges[i]
            if start <= addr <= end:
                return start, end
        return None

    def find(self, addr):
        i = bisect.bisect_right(self._starts, addr) - 1
        if 0 <= i < len(self._ranges):
            start, end, payload = self._ranges[i]
            if start <= addr <= end:
                return payload
        return None


class _ProcContext:
    """Per-process memory reader, module ranges and VAD backing information."""

    def __init__(self, context, kernel_name, proc, image_index=None):
        self.ok = False
        self._context = context
        self._image_index = image_index or {}
        self._borrow_cache = {}
        self.layer = None
        self.module_count = 0
        self.modules = _Ranges([])
        self.vads = _Ranges([])
        self.vad_coverage = 0.0
        self.ntdll_in_vads = False
        self.modules_without_vad = 0
        self._exports = {}
        self._validator = None
        try:
            layer_name = proc.add_process_layer()
        except exceptions.InvalidAddressException:
            return
        self.layer = context.layers[layer_name]
        self._layer_name = layer_name
        peb_entries = self._module_ranges(proc)
        self.vads = _Ranges(self._vad_ranges(context, kernel_name, proc))
        # SH08's completeness check compares the PEB list against the VAD tree,
        # so it must see the PEB list alone; VAD-derived images would match the
        # tree trivially and hide the very gaps it measures.
        (self.vad_coverage, self.ntdll_in_vads,
         self.modules_without_vad) = self._vad_coverage(peb_entries)
        # Everything else resolves modules from the PEB *and* the VAD tree, so
        # an unreadable or tampered PEB list cannot hide ntdll from the unwinder.
        module_entries = images.merge(peb_entries, images.mapped_images(proc, self.read_mem_local))
        # A mapped region starting at a base where other processes have a known
        # image *is* that image, even when this process cannot read its name or
        # header (attack3: KERNELBASE's name string was corrupt, header absent).
        known = [
            (start, end, None, None)
            for start, end, (backed, _x, _p) in self.vads._ranges
            if backed and start in self._image_index
        ]
        module_entries = images.merge(module_entries, known)
        module_entries = [
            (s, e, (b, n or self._image_index.get(b, {}).get("name"), sz,
                    pth or self._image_index.get(b, {}).get("path")))
            for s, e, (b, n, sz, pth) in module_entries
        ]
        self.module_count = len(module_entries)
        self.modules = _Ranges(module_entries)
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
                name = images.plausible_name(mod.BaseDllName.get_string())
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                name = None
            try:
                path = mod.FullDllName.get_string() or None
            except (exceptions.InvalidAddressException, ValueError, AttributeError):
                path = None
            out.append((base, base + size - 1, (base, name, size, path)))
        return out

    @staticmethod
    def _vad_ranges(context, kernel_name, proc):
        """(start, end, (backed, executable, protection)) for every VAD.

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
                # "Backed" must come from the kernel's own PrivateMemory flag,
                # not from whether a file name happens to be readable. On the
                # attack3 image system DLL regions (PAGE_EXECUTE_WRITECOPY,
                # PrivateMemory=0) had unreadable names, so name-based backing
                # called ntdll and win32u "private" and raised 25 HIGH false
                # positives. If even the flag cannot be read, the region is
                # unknown, and unknown is never reported as private.
                try:
                    backed = not bool(vad.get_private_memory())
                except Exception:
                    backed = True
                executable = False
                protection_name = "unknown"
                if protect_values is not None:
                    try:
                        protection = vad.get_protection(
                            protect_values, vadinfo.winnt_protections
                        )
                        protection_name = protection
                        executable = "EXECUTE" in str(protection).upper()
                    except Exception:
                        executable = False
                out.append((start, end, (backed, executable, str(protection_name))))
        except (exceptions.InvalidAddressException, AttributeError):
            pass
        unbacked = sum(1 for _s, _e, (b, x, _p) in out if x and not b)
        vollog.debug(
            f"VADs: {len(out)} total, {unbacked} executable and not file-backed"
        )
        return out

    # --- predicates handed to the detection rules ------------------------- #
    def read_mem_local(self, addr, size):
        """Read from this process only. Used where borrowing would defeat the
        rule: SH07 compares this process's code against others, and SH08 asks
        whether memory is mapped *here*."""
        try:
            return self.layer.read(addr, size)
        except exceptions.InvalidAddressException:
            return None

    def read_mem(self, addr, size):
        """Read, falling back to another process for missing image pages.

        System DLLs map at the same base in every process for a boot session and
        their code, headers and unwind tables are shared, read-only pages. When
        a capture lacks one of those pages in this process, the identical page
        is often present through another (attack3: KERNELBASE's header was
        readable in 5 of the 90 processes mapping it, and that is what lets the
        unwinder step past SleepEx to a sleeping beacon).
        """
        data = self.read_mem_local(addr, size)
        if data is not None or not self._image_index:
            return data
        hit = self.modules.find(addr)
        if not hit:
            return None
        entry = self._image_index.get(hit[0])
        if not entry:
            return None
        page = addr >> 12
        if page in self._borrow_cache:
            donor = self._borrow_cache[page]
            if donor is None:
                return None  # already known to be absent from the capture
            candidates = [donor]
        else:
            candidates = entry["good"] + entry["other"]
        for layer_name in candidates[:IMAGE_BORROW_LAYERS]:
            if layer_name == self._layer_name:
                continue
            try:
                data = self._context.layers[layer_name].read(addr, size)
            except exceptions.InvalidAddressException:
                continue
            self._borrow_cache[page] = layer_name
            return data
        self._borrow_cache[page] = None
        return None

    def resolve_module(self, addr):
        hit = self.modules.find(addr)
        return hit[0] if hit else None

    def module_name(self, addr):
        hit = self.modules.find(addr)
        return hit[1] if hit else None

    def is_image(self, addr):
        return self.modules.find(addr) is not None

    def module_path(self, addr):
        hit = self.modules.find(addr)
        return hit[3] if hit else None

    def module_size(self, addr):
        hit = self.modules.find(addr)
        return hit[2] if hit else None

    def is_executable(self, addr):
        hit = self.vads.find(addr)
        return bool(hit) and hit[1]

    def _vad_coverage(self, module_entries):
        """Fraction of PEB-listed modules whose base a VAD actually covers.

        VAD walks can come back truncated - a subtree lost to an unreadable
        pool page or capture smear - and a truncated tree reports "no VAD" for
        memory that is perfectly ordinary. ntdll is mapped into every user
        process, so its absence is the clearest sign the tree is incomplete.
        """
        if not module_entries:
            return 0.0, False, 0
        covered, ntdll, missing = 0, False, 0
        for _start, _end, (base, name, _size, _path) in module_entries:
            if self.vads.find(base) is not None:
                covered += 1
                if name and name.lower() == "ntdll.dll":
                    ntdll = True
            else:
                missing += 1
        return covered / len(module_entries), ntdll, missing

    @property
    def vad_tree_trustworthy(self):
        """True when "no VAD here" can be read as evidence, not a gap.

        Hiding means one thing is hidden. A VAD tree is an AVL tree keyed by
        address, so losing a subtree drops a whole band of unrelated modules at
        once - svchost 3292 in the NimPlant image lost five neighbouring DLLs
        that way while still covering 94% of its modules. Any percentage
        threshold lets that through. So: ntdll must be present, and at most one
        PEB module may lack a VAD.
        """
        return self.ntdll_in_vads and self.modules_without_vad <= MAX_MODULES_WITHOUT_VAD

    @property
    def validator(self):
        if self._validator is None:
            self._validator = callsite.CallSiteValidator(self.read_mem, self.resolve_module)
        return self._validator

    def symbol_at(self, addr):
        """(module, export, delta) for an address, or None."""
        hit = self.modules.find(addr)
        if not hit:
            return None
        base, name, _size, _path = hit
        emap = self._exports.get(base)
        if emap is None:
            emap = pe.ExportMap(pe.export_symbols(self.read_mem, base))
            self._exports[base] = emap
        nearest = emap.nearest(addr - base)
        if not nearest:
            return None
        return (name or "?", nearest[0], nearest[1])

    def private_regions(self):
        """(start, size) of every VAD not backed by a file."""
        return [(start, end - start + 1)
                for start, end, (backed, _x, _p) in self.vads._ranges if not backed]

    def walk_ended_on_gap(self, frames):
        """True when the last frame's unwind data is missing from the capture."""
        last = frames[-1]
        base = self.resolve_module(last.rip)
        if base is None:
            return True
        if unwind.find_exception_dir(self.read_mem, base) is None:
            return True
        func = unwind.lookup_runtime_function(self.read_mem, base, last.rip - base)
        return func is not None and self.read_mem(base + func.unwind_rva, 4) is None

    def raw_stack(self, rsp, size=RAW_STACK_SCAN):
        """(offset, value, rsp) for each qword in the top ``size`` bytes."""
        data = self.read_mem_local(rsp, size)
        if not data:
            return []
        return [(off, int.from_bytes(data[off:off + 8], "little"), rsp)
                for off in range(0, len(data) - 7, 8)]

    def has_vad(self, addr):
        """True when the kernel's VAD tree records this address at all."""
        return self.vads.find(addr) is not None

    def is_readable(self, addr):
        # Local only: SH08 asks whether the memory is mapped in *this* process.
        return self.read_mem_local(addr, 1) is not None

    def is_private_unbacked(self, addr):
        """Committed memory not backed by a mapped file, at ANY protection.

        A VAD records the protection the region was *allocated* with, not what
        it is now. Loaders allocate RW, write the implant, then VirtualProtect
        it to RX - the VAD keeps saying PAGE_READWRITE forever. NimPlant in the
        attack2 image sat in exactly such a region, sleeping inside it, and
        every EXECUTE-gated rule (and malfind) missed it. Where there is direct
        evidence of execution - a return address, a thread start address - the
        VAD's protection must not be allowed to veto it.
        """
        hit = self.vads.find(addr)
        return hit is not None and not hit[0]

    def vad_protection(self, addr):
        hit = self.vads.find(addr)
        return hit[2] if hit else None

    def in_own_stack(self, addr, rsp):
        """True when addr lies in the same VAD as the thread's stack pointer.

        Stacks are private memory too, and stale return-address-shaped values
        on the stack are the classic false positive for a private-memory rule.
        Nothing legitimately returns into its own stack.
        """
        if not rsp:
            return False
        region = self.vads.find_range(addr)
        return region is not None and region == self.vads.find_range(rsp)

    def is_unbacked_code(self, addr):
        """Committed, executable and not backed by a mapped file."""
        hit = self.vads.find(addr)
        if hit is None:
            return False
        backed, executable, _protection = hit
        return executable and not backed

    def syscall_preceded(self, addr):
        """True if ``addr`` follows a syscall (0F 05) or int 2e (CD 2E)."""
        return self.read_mem(addr - 2, 2) in (b"\x0f\x05", b"\xcd\x2e")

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
                    "Enable rules still being tuned: SH03 (return not after a call), "
                    "SH09 (call site does not lead to callee), SH12 (raw stack scan)"
                ),
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no-context-scan",
                description="Skip SH10 (scanning private memory for staged CONTEXT records)",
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

    def _build_module_index(self, kernel_name):
        """Map module name -> a few (pid, base, layer) copies from other processes.

        A shared DLL must be byte-identical everywhere it is mapped, so other
        processes are the reference copy for detecting a stomped one. Built
        across every process, not just the filtered set, because a --pid run
        still needs somewhere to compare against.
        """
        index = {}
        image_index = {}  # base -> {"name", "path", "size", "good": [...], "other": [...]}
        for proc in pslist.PsList.list_processes(
            context=self.context, kernel_module_name=kernel_name
        ):
            try:
                pid = int(proc.UniqueProcessId)
                layer_name = proc.add_process_layer()
            except exceptions.InvalidAddressException:
                continue
            try:
                mods = proc.load_order_modules()
            except exceptions.InvalidAddressException:
                continue
            layer = self.context.layers[layer_name]
            for mod in mods:
                try:
                    base = int(mod.DllBase)
                    path = mod.FullDllName.get_string()
                    size = int(mod.SizeOfImage)
                except (exceptions.InvalidAddressException, ValueError, AttributeError):
                    continue
                if not base or not path:
                    continue
                # Validate here too: this index lends names to other processes,
                # so one corrupt string would be copied into every process.
                good_name = images.plausible_name(path)
                entry = image_index.setdefault(base, {
                    "name": good_name, "path": path if good_name else None,
                    "size": size, "good": [], "other": []})
                if entry["name"] is None and good_name:
                    entry["name"], entry["path"] = good_name, path
                try:
                    readable = layer.read(base, 2) == b"MZ"
                except exceptions.InvalidAddressException:
                    readable = False
                entry["good" if readable else "other"].append(layer_name)
                # Two mappings are the same binary only if they come from the
                # same file. Name and size are not enough: OneDrive ships its own
                # MSVCP140.dll with exactly the SizeOfImage of System32's copy,
                # and comparing them produced 8 false positives.
                copies = index.setdefault((path.lower(), base), [])
                if len(copies) < REF_PROCESS_LIMIT:
                    copies.append((pid, base, layer_name))
        vollog.debug(f"module reference index: {len(index)} distinct modules")
        self._image_index = image_index
        return index

    def _make_code_differs(self, index, pid, pc):
        """Return a callable reporting when code at an address differs from peers.

        Results are cached per (module, rva): many threads share the same
        frames, so each distinct code site is compared only once.
        """
        cache = {}
        exec_sections = {}
        stats = {"calls": 0, "no_refs": 0, "compared": 0, "differ": 0}
        self._last_stats = stats

        def code_differs(addr):
            stats["calls"] += 1
            base = pc.resolve_module(addr)
            name = pc.module_name(addr)
            if base is None or not name:
                return None
            path = pc.module_path(addr)
            if not path:
                # Cannot prove the references are the same binary, so make no
                # claim rather than compare against something else.
                return None
            rva = addr - base
            key = (path.lower(), rva)
            if key in cache:
                return cache[key]

            # Only compare executable SECTIONS. The VAD reports one
            # protection for a whole mapped image, so it cannot separate .text
            # from .data, and .data differs between processes by design.
            if base not in exec_sections:
                exec_sections[base] = pe.executable_sections(pc.read_mem, base)
            ranges = exec_sections[base]
            if not ranges or not any(lo <= rva < hi for lo, hi in ranges):
                cache[key] = None
                return None
            # Local only: borrowing another process's copy would compare that
            # copy with itself and hide exactly the divergence SH07 looks for.
            mine = pc.read_mem_local(addr, CODE_SAMPLE_BYTES)
            if not mine or len(mine) < CODE_SAMPLE_BYTES:
                cache[key] = None
                return None

            votes = {}
            for ref_pid, ref_base, ref_layer in index.get((path.lower(), base), []):
                if ref_pid == pid:
                    continue
                try:
                    data = self.context.layers[ref_layer].read(
                        ref_base + rva, CODE_SAMPLE_BYTES
                    )
                except (exceptions.InvalidAddressException, KeyError):
                    continue
                if data and len(data) == CODE_SAMPLE_BYTES:
                    votes[data] = votes.get(data, 0) + 1

            if not votes:
                stats["no_refs"] += 1
                cache[key] = None
                return None
            stats["compared"] += 1
            majority, agreeing = max(votes.items(), key=lambda kv: kv[1])
            # Hooks installed by security products appear in every process, so
            # they become the majority and cancel out. Only an outlier differs.
            if agreeing < MIN_AGREEING_REFS or mine == majority:
                cache[key] = None
                return None

            stats["differ"] += 1
            detail = (
                f"code at {name}+{rva:#x} differs from {agreeing} other "
                f"process(es): {mine[:8].hex()} vs {majority[:8].hex()}"
            )
            cache[key] = detail
            return detail

        return code_differs

    @staticmethod
    def _row(pid, proc_name, tid, finding, pc):
        return (
            0,
            (
                pid,
                proc_name,
                tid if tid is not None else renderers.NotAvailableValue(),
                finding.rule,
                finding.severity,
                finding.frame if finding.frame >= 0 else renderers.NotAvailableValue(),
                format_hints.Hex(finding.address),
                pc.module_name(finding.address) or "UNKNOWN",
                finding.detail,
            ),
        )

    def _user_apcs(self, thread):
        """(NormalRoutine, NormalContext) for each pending user-mode APC."""
        kernel = self.context.modules[self.config["kernel"]]
        out = []
        try:
            head = thread.Tcb.ApcState.ApcListHead[1]  # [1] = UserMode
            for apc in head.to_list(
                kernel.symbol_table_name + constants.BANG + "_KAPC", "ApcListEntry"
            ):
                try:
                    out.append((int(apc.NormalRoutine), int(apc.NormalContext)))
                except (exceptions.InvalidAddressException, AttributeError, ValueError):
                    continue
                if len(out) >= MAX_APCS_PER_THREAD:
                    break
        except (exceptions.InvalidAddressException, AttributeError, IndexError):
            pass
        return out

    def _scan_contexts(self, pc):
        """(address, Context) for every plausible CONTEXT in private memory."""
        sections, total = [], 0
        for start, size in pc.private_regions():
            if size > MAX_CONTEXT_SCAN_REGION:
                continue
            if total + size > MAX_CONTEXT_SCAN_PER_PROCESS:
                break
            sections.append((start, size))
            total += size
        found = []
        if not sections:
            return found
        scanner = scanners.BytesScanner(sleepmask.SEGMENT_SIGNATURE)
        try:
            hits = list(pc.layer.scan(context=self.context, scanner=scanner, sections=sections))
        except exceptions.InvalidAddressException:
            return found
        for hit in hits:
            base = hit - sleepmask.SEGMENT_OFFSET
            if base % 16:  # CONTEXT is 16-byte aligned
                continue
            parsed = sleepmask.parse_context(pc.read_mem(base, sleepmask.CONTEXT_PROBE_SIZE))
            if parsed:
                found.append((base, parsed))
        return found

    def _generator(self):
        kernel_name = self.config["kernel"]
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        max_frames = self.config.get("max-frames", 256)
        module_index = self._build_module_index(kernel_name)
        self._last_stats = None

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

            pc = _ProcContext(self.context, kernel_name, proc, self._image_index)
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
            code_differs = self._make_code_differs(module_index, pid, pc)

            def call_site_mismatch(caller_ret, callee_rip, _pc=pc):
                # A call site in private memory is SH01's job, not this rule's.
                if not _pc.is_image(caller_ret):
                    return None
                return _pc.validator.mismatch(caller_ret, callee_rip)
            if not pc.vad_tree_trustworthy:
                vollog.debug(
                    f"pid {pid}: VAD tree incomplete ({pc.modules_without_vad} "
                    f"modules without a VAD, ntdll={pc.ntdll_in_vads}); SH08 disabled"
                )

            for thread in threads.Threads.list_threads(
                self.context, kernel_name, proc
            ):
                try:
                    tid = int(thread.Cid.UniqueThread)
                    state = int(thread.Tcb.State)
                    owner = int(thread.Cid.UniqueProcess)
                except exceptions.InvalidAddressException:
                    continue
                if owner != pid:
                    # A smeared thread list handed us another process's thread
                    # (the AsyncRAT image lists TIDs 268 and 2352 under three
                    # processes). Judging it against this process's memory
                    # produces findings about the wrong process.
                    vollog.debug(f"pid {pid}: skipping tid {tid}, owned by pid {owner}")
                    continue
                # APCs are checked before the stack: a thread parked with
                # Foliage-style APCs may have no user context worth walking.
                for finding in detect.suspicious_apcs(
                    self._user_apcs(thread), pc.is_image, pc.is_private_unbacked,
                    pc.symbol_at,
                ):
                    yield self._row(pid, proc_name, tid, finding, pc)
                try:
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

                experimental = self.config.get("experimental", False)
                findings = detect.run_all(
                    frames,
                    state == THREAD_STATE_WAITING,
                    start_address,
                    pc.is_image,
                    pc.is_private_unbacked,
                    pc.call_preceded,
                    pc.module_name,
                    include_experimental=self.config.get("experimental", False),
                    code_differs=code_differs,
                    has_vad=pc.has_vad if pc.vad_tree_trustworthy else None,
                    in_own_stack=pc.in_own_stack,
                    is_readable=pc.is_readable,
                    syscall_preceded=pc.syscall_preceded,
                    call_site_mismatch=call_site_mismatch,
                    walk_gap=pc.walk_ended_on_gap(frames),
                    walk_complete=(pc.module_name(frames[-1].rip) or "").lower() == "ntdll.dll",
                    raw_stack=pc.raw_stack(ctx.rsp) if experimental else None,
                )
                for finding in findings:
                    yield self._row(pid, proc_name, tid, finding, pc)

            if not self.config.get("no-context-scan", False):
                for finding in detect.staged_contexts(
                    self._scan_contexts(pc), pc.symbol_at, sleepmask.classify_target
                ):
                    yield self._row(pid, proc_name, None, finding, pc)

        if getattr(self, "_last_stats", None):
            vollog.debug(f"SH07 comparison stats: {self._last_stats}")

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
