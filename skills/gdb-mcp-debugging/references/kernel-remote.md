# Linux Kernel Remote Debugging (`mode="remote"` + `kenv.py`)

Use this reference when debugging a QEMU-hosted Linux kernel target (with `vmlinux` and optional `.ko` kernel modules) via `gdb_open(mode="remote")`.

## 1. Start QEMU in the Background (Never Blocking `shell`)

1. Ensure `kenv.py init --extract-vmlinux` has extracted `/workspace/vmlinux` (with `nokaslr` and GDB stub on `127.0.0.1:1234` in debug mode).
2. Start the QEMU debug instance in the background using `start_process` (e.g. `./start.sh` or `python3 kenv.py run ...`) and verify boot output via `read_process` (`wait_ms <= 30000`).
3. Inside the guest boot log (or via `kenv.py`), note the loaded `.ko` section addresses (`.text`, `.data`, `.bss`) if debugging an out-of-tree module.

## 2. Connect via `gdb_open(mode="remote")`

Do NOT launch `gdb` or `./gdb.sh` in `shell`/`start_process`. Connect with GDB-MCP:

```json
{
  "mode": "remote",
  "remote_target": "127.0.0.1:1234",
  "binary": "/workspace/vmlinux",
  "auto_patch_libc": false,
  "timeout_ms": 15000
}
```

Notes for `remote` mode:
- `auto_patch_libc` is automatically skipped for `remote` mode, and `file "/workspace/vmlinux"` is loaded for kernel symbols.
- `/proc/<pid>/maps` is not applicable to kernel targets, so `vmmap` is empty—use `regs`, `disasm`, `stack`, `memory`, and `gdb_eval` instead.

## 3. Load `.ko` Module Symbols & Set Kernel Breakpoints

1. Generate the exact `add-symbol-file` command using `python3 kenv.py gdb-cmd <mod.ko> --sections-file <dump>` (or `--text <addr>`), then execute it inside the open session via `gdb_eval`:
   ```json
   {
     "session_id": "<id>",
     "command": "add-symbol-file /workspace/vuln.ko 0xffffffffc0000000 -s .data 0xffffffffc0002000 -s .bss 0xffffffffc0002100"
   }
   ```
2. Set breakpoints:
   - For standard kernel/module functions (with `nokaslr`): `gdb_break({ session_id, action: "set", location: "vuln_ioctl" })` or raw kernel address `0xffffffffc0000120`.
   - Under KVM, software breakpoints may occasionally miss or conflict with guest execution; use hardware breakpoints via `gdb_eval({ session_id, command: "hbreak *0xffffffffc0000120" })` (up to 4 hardware breakpoints on x86-64).
3. Resume the guest with `gdb_exec({ session_id, action: "continue", timeout_ms: 20000 })`, trigger the target operation in QEMU (via `write_process`), and inspect upon stop.

## 4. Inspect Kernel State & Clean Up

- Inspect registers and instructions: `gdb_inspect({ session_id, views: ["regs", "disasm", "stack"], count: 16 })`.
- Inspect kernel objects/slab chunks: `gdb_inspect({ session_id, views: ["memory"], addr: "$rdi", size: 128 })` or `gdb_eval({ session_id, command: "x/16gx $rdi" })`.
- Inspect call trace on panic/breakpoint: `gdb_eval({ session_id, command: "bt 16" })`.
- Persist verified kernel offsets, struct layouts, and device behavior via `ctf_record_fact`.
- Always call `gdb_close({ session_id })` before stopping QEMU (`stop_process`).
