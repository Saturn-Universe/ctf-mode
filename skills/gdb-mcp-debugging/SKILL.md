---
name: gdb-mcp-debugging
description: Standardized dynamic debugging workflow using built-in Saturn GDB-MCP tools (gdb_snapshot, gdb_open, gdb_break, gdb_exec, gdb_inspect, gdb_eval, gdb_close) for ELF binaries, crash triage, process attach, and QEMU kernel remote targets.
---

# GDB-MCP Standardized Debugging Workflow

Use this skill whenever performing dynamic debugging inside a worker sandbox. All runtime inspection MUST go through the built-in `gdb_*` MCP tools instead of invoking raw `gdb` in `shell`.

## 1. Iron Rules

1. **GDB-MCP Only**: When `gdb_*` tools are available, NEVER invoke `gdb`, `gdb-multiarch`, `pwndbg`, `gdbserver`, or `gdb -batch` via `shell`/`start_process`, and NEVER call `pwntools` `gdb.debug()`/`gdb.attach()`.
2. **No Manual Libc Patching or `.deb` Downloads**: When `/workspace` contains a bundled `libc*.so*`, NEVER `curl`/`wget` glibc `.deb` packages, run `dpkg-deb`, or run `patchelf` in `shell`. Keep `auto_patch_libc: true` (default) on `gdb_snapshot` / `gdb_open(mode="launch")`—it automatically aligns bundled `libc.so.6` + matching `ld.so` inside `/workspace/.saturn-gdb-cache/` and returns `effective_binary`. Always reuse `effective_binary` in local scripts.
3. **`launch` -> `gdb_break` -> `continue` (NEVER `run`)**: `gdb_open(mode="launch")` already executes `starti` and resolves `pie+0x...`/`libc+0x...` against live ASLR mappings. After setting breakpoints with `gdb_break`, resume with `gdb_exec(action="continue")`—do NOT call `action="run"` or raw `gdb_eval("break *(main+0xc0)")`.
4. **Hypothesis-First**: Before every `gdb_snapshot` or `gdb_open`, state the exact 1-2 questions to answer (e.g., buffer offset to saved return address, register/stack state at a target call site, memory layout after an allocation sequence). For `printf` format-string targets, ALWAYS include `views: ["fmt_args"]` in your first `gdb_snapshot`. Never single-step blindly.
5. **Minimal Views**: Request only the `views` needed for the current question (`regs`, `vmmap`, `disasm`, `stack`, `fmt_args`, `telescope`, `memory`, `heap`). Avoid dumping all 8 views on every step.
6. **Session Hygiene**: Every `gdb_open` MUST be paired with `gdb_close` as soon as the question is answered (workers are capped at `gdb_max_sessions_per_worker`, default 3).
7. **Binary-Safe Input**: Use `stdin_hex` or `stdin_b64` whenever target input contains non-ASCII or NUL bytes; reserve `stdin` for plain UTF-8 text.
8. **Fallback Boundary**: Fall back to `shell` debugging ONLY if `gdb_*` returns `TOOL_UNAVAILABLE` or an explicit unsupported architecture/protocol error. Record the exact error in the ledger before falling back.

## 2. Tool Selection Matrix

| Scenario | Primary Tool Sequence | Notes |
| --- | --- | --- |
| First runtime check / auto-align bundled libc | `gdb_snapshot` | Auto-patches libc, sets breakpoints, feeds stdin, inspects views, closes cleanly |
| Multi-step interactive trace / allocator state | `gdb_open(mode="launch")` -> `gdb_break` -> `gdb_exec` -> `gdb_inspect` -> `gdb_close` | `launch` runs `starti` so `pie+0x...` / `libc+0x...` resolve immediately |
| Debug a running local test script | `gdb_open(mode="attach", pid=...)` -> `gdb_break` / `gdb_inspect` -> `gdb_close` | Start script against `effective_binary`, pause after printing PID |
| Post-mortem crash analysis | `gdb_open(mode="core", core_path=...)` -> `gdb_inspect` / `gdb_eval("bt")` -> `gdb_close` | Pass matching `binary` (`effective_binary`) |
| QEMU / kernel remote GDB stub | `gdb_open(mode="remote", remote_target="127.0.0.1:1234", binary="/workspace/vmlinux")` -> `gdb_eval` / `gdb_break` -> `gdb_close` | Start QEMU in background via `start_process`, load `.ko` sections via `gdb_eval` |
| Native GDB or pwndbg commands | `gdb_eval(command=...)` or `gdb_eval(expr=...)` | Use for `add-symbol-file`, `hbreak`, `bt`, `search`, `vis_heap_chunks`, `bins` |

## 3. Standard 5-Step Debugging Loop

### Step 1: Static Anchoring
Before opening GDB, gather exact static anchors with `file`, `readelf`, `objdump`, or `nm`:
- Architecture, PIE status, relocations, and bundled `libc.so.6` presence.
- Target breakpoint locations:
  - PIE binaries: `pie+0x<offset>` (or `base+0x<offset>`)
  - Libc targets: `libc+0x<offset>`
  - Dynamic linker: `ld+0x<offset>`
  - Named symbols: `main`, `main+0xc0`, or bare function name
  - Non-PIE / fixed addresses: `0x401234`

### Step 2: Initial Snapshot & Environment Alignment
Run one `gdb_snapshot` targeting the first key function or crash site:
- Keep `auto_patch_libc: true`.
- Record `effective_binary`, `patch_info`, and `vmmap.bases` (`pie`, `libc`, `ld`, `heap`).
- If this single snapshot answers your question, record verified facts (`ctf_record_fact`) and proceed without opening a persistent session.

### Step 3: Focused Persistent Session (When Multi-Step Is Needed)
1. Call `gdb_open` in the appropriate mode (`launch`, `attach`, `core`, or `remote`).
2. Set targeted breakpoints with `gdb_break`:
   - Prefer `temporary: true` (`tbreak`) for one-time stops.
   - Use `condition` (e.g., `$rdi == 0x20` or `$rcx == 0`) to avoid hitting breakpoints inside tight loops.
   - Use `action: "watch"` to catch unexpected memory writes.
3. Advance with `gdb_exec` (`continue`, `nexti`, `stepi`, `finish`, `interrupt`), feeding input via `stdin`, `stdin_hex`, or `stdin_b64`. Check `timed_out`, `state.pc_loc`, and `target_stdout`.

### Step 4: Targeted State Inspection
Call `gdb_inspect` with the smallest useful `views` subset:
- `regs`: architecture-aware registers with region/symbol annotations.
- `vmmap`: mapped regions and resolved `bases`.
- `disasm`: instructions at `$pc` (or `addr`, count via `disasm_count`).
- `stack`: stack slots with `saved_rbp` and `saved_ret` markers.
- `fmt_args`: x86-64 `printf` argument map (`arg1`..`argN`) plus `pointer_chains`.
- `telescope`: pointer dereference chains from `addr` (defaults to `$rsp`).
- `memory`: hex + ASCII dump at required `addr` (up to `size: 4096`).
- `heap`: pwndbg `bins`/`heap chunks` when available, or `[heap]` mapping summary.

Use `gdb_eval` only when structured views are insufficient (e.g., `bt`, `x/20gx ...`, `info proc mappings`, `add-symbol-file`, `hbreak`).

### Step 5: Persist Facts & Close Session
1. Immediately persist confirmed offsets, addresses, memory layouts, or falsified hypotheses via `ctf_record_fact` / `ctf_record_hypothesis`.
2. Call `gdb_close({ session_id })` before starting another session or switching to script iteration.

## 4. Common Anti-Patterns to Avoid

- **Calling `action="run"` after `gdb_open(mode="launch")`**: `launch` already stopped at `starti`; calling `run` restarts under fresh ASLR and invalidates fixed breakpoints—always use `action="continue"`.
- **Setting breakpoints via `gdb_eval("break *(main+0xc0)")`**: Fails on stripped/no-debuginfo ELFs with `'main' has unknown type`; always use `gdb_break(action="set", location="main+0xc0")` or `"pie+0x..."`.
- **Manually downloading glibc `.deb` / running `patchelf` in `shell`**: Wastes minutes duplicating what `gdb_snapshot(auto_patch_libc=true)` already does automatically.
- **Ignoring `effective_binary`**: Running local test scripts against the unpatched binary after `gdb_snapshot` created a libc-aligned copy in `/workspace/.saturn-gdb-cache/`.
- **Omitting `fmt_args` on format-string targets**: Writing manual `%p.%p` probe scripts instead of passing `views: ["fmt_args"]` in `gdb_snapshot`.
- **Missing `pie+` prefix**: Passing a raw PIE offset like `0x1234` instead of `pie+0x1234`.
- **Excessive single-stepping**: Calling `stepi`/`nexti` more than 5 times in a loop instead of setting a breakpoint or conditional breakpoint and calling `continue`.
- **Corrupting binary payloads**: Passing raw bytes through `stdin` instead of `stdin_hex` / `stdin_b64`.
- **Leaking open sessions**: Forgetting `gdb_close` and hitting `gdb_max_sessions_per_worker`.
- **View bloat**: Requesting all 8 views on every inspection step and filling context with irrelevant dumps.

## 5. Topic References (Read On Demand)

Load the matching reference with `skill(action="read_resource", skill="gdb-mcp-debugging", path="<path>")` as soon as the debugging scenario is identified:

- `references/stack-and-fmt.md` — Stack frame layout, saved return address/canary offsets, 16-byte stack alignment checks, and `fmt_args` pointer-chain analysis.
- `references/heap-debugging.md` — Multi-step allocator state tracing, `views: ["heap"]` vs raw `memory` inspection, and `gdb_eval` heap commands.
- `references/attach-and-core.md` — Attaching to running local Python scripts (`mode="attach"`) and diagnosing crashes from core dumps (`mode="core"`).
- `references/kernel-remote.md` — Live Linux kernel debugging with `kenv.py`, background QEMU, `gdb_open(mode="remote")`, and `.ko` symbol loading via `gdb_eval`.
