# Process Attach & Core Dump Debugging (`mode="attach"` / `mode="core"`)

Use this reference when a local script (`exp.py` or test harness) behaves differently from expectations and you need to inspect the live target process or a post-mortem core dump.

## 1. Always Align the Binary First

Before debugging a local script, ensure the script launches the exact `effective_binary` returned by `gdb_snapshot` or `gdb_open(mode="launch")` (inside `/workspace/.saturn-gdb-cache/`), NOT the unpatched binary with host libc.

## 2. Attaching to a Script-Driven Process (`mode="attach"`)

NEVER call `pwntools` `gdb.attach(io)` or `gdb.debug(...)` inside the script. Instead:

1. In your local test script, print the child PID and pause briefly (e.g. `print(f"PID={io.pid}", flush=True)` and wait for a sentinel file or `time.sleep(3)` before sending the critical payload).
2. Start the script in the background with `start_process` and read the printed PID via `read_process`.
3. Attach using GDB-MCP:
   ```json
   {
     "mode": "attach",
     "pid": 12345,
     "binary": "/workspace/.saturn-gdb-cache/<effective_binary>"
   }
   ```
4. Set breakpoints (`gdb_break` supports `pie+0x...` and `libc+0x...` immediately because `attach` refreshes `/proc/<pid>/maps`), then resume with `gdb_exec({ session_id, action: "continue" })`.
5. Release the script's pause (if waiting on a file/input) so the process hits your breakpoint.
6. Inspect with `gdb_inspect(views=["regs", "disasm", "stack"])` to compare actual vs. expected state.
7. Close the session with `gdb_close({ session_id })` and stop the background script with `stop_process`.

## 3. Post-Mortem Core Dump Triage (`mode="core"`)

If a crash produces a core file (e.g., after `ulimit -c unlimited`):

1. Open the core file:
   ```json
   {
     "mode": "core",
     "binary": "/workspace/.saturn-gdb-cache/<effective_binary>",
     "core_path": "/workspace/core"
   }
   ```
2. Inspect crash site and backtrace:
   - `gdb_inspect({ session_id, views: ["regs", "disasm", "stack"], count: 24 })`
   - `gdb_eval({ session_id, command: "bt 16" })`
   - Check faulting address or signal reason via `gdb_eval({ session_id, command: "info signal" })` or `gdb_eval({ session_id, expr: "$_siginfo._sifields._sigfault.si_addr" })`.
3. Close with `gdb_close({ session_id })`.
