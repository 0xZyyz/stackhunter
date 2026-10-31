# StackHunter

x64 call stack recovery and stack-based malware detection for Windows memory
images, built on [Volatility 3](https://github.com/volatilityfoundation/volatility3).

Volatility 3 can tell you where a Windows thread *started*, but not what it is
*doing*. StackHunter unwinds every thread's user- and kernel-mode call stack
from a memory image using the x64 exception directory (`.pdata` /
`UNWIND_INFO`), the same metadata Windows and WinDbg use, and builds detections
on top of it for techniques that hide from `malfind`: sleep obfuscation, call
stack spoofing, direct syscalls and unbacked execution.

> **Status:** early development, targeting the 2026 Volatility Plugin Contest.
> See [docs/PLAN.md](docs/PLAN.md) for the roadmap.

## Plugins

| Plugin | Status | Description |
|---|---|---|
| `windows.callstack` | thread context recovery | Per-thread call stacks (user + kernel) |
| `windows.stackhunt` | planned | Detections built on `windows.callstack` |

## Usage

Requires Volatility 3 ≥ 2.28.2 and an x64 Windows memory image.

```
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack
vol -p /path/to/stackhunter/plugins -f memory.raw windows.callstack --pid 4242
```

## Layout

```
plugins/windows/
├── callstack.py          # windows.callstack
└── stackhunter/          # shared engine, importable by other plugins
    └── context.py        # starting register state (trap frames)
docs/
└── PLAN.md               # design, detections, validation and milestones
```

## License

[Volatility Software License 1.0](LICENSE)
