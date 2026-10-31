# This file is Copyright 2026 0xZyyz and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#

import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, threads
from volatility3.plugins.windows.stackhunter import context as thread_context

vollog = logging.getLogger(__name__)


class CallStack(interfaces.plugins.PluginInterface):
    """Recovers the call stack of each process thread"""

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
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="threads", component=threads.Threads, version=(3, 0, 0)
            ),
        ]

    @staticmethod
    def _enum_name(kernel, enum_name: str, value: int) -> str:
        try:
            return kernel.get_enumeration(enum_name).lookup(value)
        except (exceptions.SymbolError, ValueError):
            return str(value)

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        filter_func = pslist.PsList.create_pid_filter(self.config.get("pid", None))

        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=filter_func,
        ):
            try:
                pid = int(proc.UniqueProcessId)
                proc_name = utility.array_to_string(proc.ImageFileName)
            except exceptions.InvalidAddressException:
                continue

            for thread in threads.Threads.list_threads(
                self.context, self.config["kernel"], proc
            ):
                try:
                    tid = int(thread.Cid.UniqueThread)
                    state = self._enum_name(
                        kernel, "_KTHREAD_STATE", thread.Tcb.State
                    )
                    wait_reason = self._enum_name(
                        kernel, "_KWAIT_REASON", thread.Tcb.WaitReason
                    )
                    ctx = thread_context.get_user_context(
                        self.context, self.config["kernel"], thread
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
                            state,
                            wait_reason,
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                            renderers.NotAvailableValue(),
                        ),
                    )
                    continue

                yield (
                    0,
                    (
                        pid,
                        proc_name,
                        tid,
                        state,
                        wait_reason,
                        format_hints.Hex(ctx.rip),
                        format_hints.Hex(ctx.rsp),
                        format_hints.Hex(ctx.rbp),
                        ctx.source.value,
                        ctx.stale,
                    ),
                )

    def run(self):
        return renderers.TreeGrid(
            [
                ("PID", int),
                ("Process", str),
                ("TID", int),
                ("State", str),
                ("WaitReason", str),
                ("Rip", format_hints.Hex),
                ("Rsp", format_hints.Hex),
                ("Rbp", format_hints.Hex),
                ("ContextSource", str),
                ("Stale", bool),
            ],
            self._generator(),
        )
