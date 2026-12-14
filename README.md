# Kelu

A lightweight, Unix-like virtual OS built on Luau (running on the Lute runtime).  
More than just a command shell, Kelu aims to be a self-contained runtime environment complete with kernel scheduling, a virtual filesystem (VFS), pipelines, and centralized logging.

## Architecture & Virtual Specs

- **CPU / Execution Engine:** RISC-V (RV32IM) spec, coroutine-based preemptive/cooperative multitasking scheduler running on the Luau VM
- **Memory & Buffers:** Luau heap space + 128-line kernel ring buffer (`syslog`)
- **Storage (VFS):** Virtual disk capped at 2 MiB / 256 slots with standard Unix mount points (`/bin`, `/sys`, `/home`, `/var/log`)
- **Syscalls:** Sandboxed process control exposed via the `@os` and `@lib` namespaces

## Features

- **Unix-like Shell:** Supports pipes (`|`), background jobs (`&`), and boot automation scripts via `~/startup.txt`
- **Built-in Utilities:** Ships with core CLI tools including `ls`, `cat`, `grep`, `ps`, `edit`, and `log`
- **Safe Process Control:** Cleanly terminates foreground processes via `Ctrl + K` without taking down the host terminal, and prevents input hangs using `OS.isPiped()`
- **Centralized Logging:** A `logger` daemon that collects kernel, bootloader, and app events with automatic 64 KB log rotation

## Quick Start

### Prerequisites
- **[Lute](https://github.com/luau-lang/lute):** Required to run Kelu

### Getting Started
1. Open your terminal in any directory you'd like.
2. Run the commands below.
3. Have fun!

```bash
git clone [https://github.com/0a-r4/Kelu.git](https://github.com/0a-r4/Kelu.git)
cd kelu
lute run src/firmware/main.luau
```

> **Tip:** If you have [Rokit](https://github.com/rojo-rbx/rokit) installed, you can simply run `rokit install` in the project directory before executing `lute run src/firmware/main.luau`.

## Documentation

Comming soon.
