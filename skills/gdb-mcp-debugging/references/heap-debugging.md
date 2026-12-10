# Heap & Allocator State Debugging (`gdb_open` + `heap` / `memory`)

Use this reference when tracing dynamic memory allocations, chunk headers, freelist/bin transitions, or multi-step menu binaries.

## 1. Why Use `gdb_open(mode="launch")` Instead of `gdb_snapshot`

Heap state evolves across multiple menu choices (allocate, edit, free, show). Open a single persistent session so you can step through each menu transition and compare heap layouts:

1. `gdb_open({ mode: "launch", binary: "/workspace/target", auto_patch_libc: true })`
   - Saves `session_id` and records `effective_binary` + `patch_info` (confirming the bundled `libc.so.6` is loaded).
2. `gdb_break({ session_id, action: "set", location: "pie+0x<menu_or_handler>" })`
   - Prefer breaking at the menu dispatcher or right after `malloc`/`free` calls rather than single-stepping through libc internals.
3. `gdb_exec({ session_id, action: "continue", stdin: "1\n32\nAAAA\n" })`
   - Feed one menu operation (or a small batch) per `continue`.
   - Use `stdin_hex` or `stdin_b64` whenever payloads contain raw addresses or NUL bytes.

## 2. Inspecting Allocator State

Call `gdb_inspect({ session_id, views: ["heap", "regs"] })`:
- **When pwndbg is loaded**: `heap.backend == "pwndbg"` and `heap.output` returns structured `bins` / `heap chunks` output.
- **When pwndbg is absent**: `heap.backend == "proc_maps"` and returns `heap.heap_base` plus `[heap]` mappings. In this case, inspect raw chunk headers directly with:
  ```json
  {
    "session_id": "<id>",
    "views": ["memory"],
    "addr": "0x555555559000",
    "size": 512
  }
  ```
  Or inspect a specific pointer returned in `$rax` after `malloc`:
  ```json
  {
    "session_id": "<id>",
    "views": ["telescope", "memory"],
    "addr": "$rax-0x10",
    "size": 128,
    "count": 12
  }
  ```

## 3. Useful `gdb_eval` Commands for Heap Analysis

When `views: ["heap"]` needs deeper detail, use `gdb_eval({ session_id, command: "..." })`:
- `bins` / `tcachebins` / `fastbins` / `unsortedbin` (when pwndbg is present)
- `vis_heap_chunks 20` or `heap` (when pwndbg is present)
- `x/32gx <chunk_addr>` (raw 64-bit word dump of chunk metadata, `prev_size`, `size`, `fd`/`bk` pointers)
- `p/x *(unsigned long*)(<addr>)` (quick pointer/metadata check)

## 4. Cleanup & Fact Recording

- Record verified chunk sizes, glibc version (from `patch_info`), `heap_base` offsets, and observed bin behavior via `ctf_record_fact`.
- Always call `gdb_close({ session_id })` when done.
