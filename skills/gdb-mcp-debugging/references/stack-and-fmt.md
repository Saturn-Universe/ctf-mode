# Stack Frame & Format-String Debugging (`gdb_snapshot` / `fmt_args`)

Use this reference when verifying stack frame offsets, stack alignment, or `printf`-family argument mapping.

## 1. Verifying Buffer-to-Saved-Frame Offsets

1. Identify the target input call (e.g., `read`, `gets`, `fgets`) and the function epilogue (`leave; ret` or `ret`) from static disassembly.
2. Run a single `gdb_snapshot` breaking right after the input call (or at the function epilogue):
   ```json
   {
     "binary": "/workspace/target",
     "breakpoints": ["pie+0x1234"],
     "stdin": "AAAAAAAABBBBBBBB\n",
     "views": ["regs", "stack", "disasm"],
     "count": 32
   }
   ```
3. Inspect the `stack` view:
   - Look for the `marker: "saved_rbp"` and `marker: "saved_ret"` slots automatically annotated by the bridge.
   - Locate your marker bytes (`0x4141414141414141`) in the stack entries or via `gdb_inspect(views=["memory"], addr="$rsp", size=128)` / `gdb_eval(command="find $rsp, $rsp+0x200, 0x4141414141414141")`.
   - Compute exact distances:
     - `offset_to_canary = canary_slot_addr - buf_addr`
     - `offset_to_saved_rbp = saved_rbp_addr - buf_addr`
     - `offset_to_saved_ret = saved_ret_addr - buf_addr`

## 2. Checking 16-Byte Stack Alignment (x86-64)

When a crash occurs inside glibc SSE/SIMD instructions (`movaps`), inspect `regs` at the crashing instruction:
- Check `rsp` (on x86-64 System V ABI, `rsp % 16 == 8` at function entry and `rsp % 16 == 0` right before `call`).
- Use `gdb_inspect(views=["regs", "disasm", "stack"], count=12)` to verify exact `$rsp` alignment before adjusting call frames.

## 3. Format-String Argument Mapping (`fmt_args`)

Break right at the `call printf` (or `fprintf` / `snprintf`) instruction—NOT inside libc—so `$rsp` matches the caller's stack frame:

```json
{
  "binary": "/workspace/target",
  "breakpoints": ["pie+0x11a0"],
  "stdin": "MARKER_%p_%p\n",
  "views": ["regs", "fmt_args", "vmmap"],
  "fmt_count": 64
}
```

What `fmt_args` gives you directly (and is **auto-included** whenever `$pc` is stopped at a `call *printf` instruction even if omitted from `views`):
- `args`: x86-64 System V ABI mapping (`arg1=$rsi` .. `arg5=$r9`, `arg6=[$rsp+0x0]`, `arg7=[$rsp+0x8]`, ..., default 64 slots) with region annotations (`pie+0x...`, `libc+0x...`, `[stack]`, `[heap]`).
- `pointer_chains`: pre-computed 1-hop `argN (src) -> argM (addr)` links showing which stack slots hold pointers to other stack argument slots.
- `two_hop_chains`: pre-computed 2-hop `argA (src) -> argB (addrB) -> argC (addrC)` links for non-stack (BSS/heap) format strings—use these directly instead of writing manual `%p.%p` scanning scripts.

### Best Practices
- Always pass a distinctive `stdin` marker (e.g. `0x4141414141414141`) so you can confirm the exact argument index without guessing.
- If the target reads binary bytes (e.g., embedded target addresses), pass them with `stdin_hex` or `stdin_b64` instead of `stdin`.
- Record verified `arg` indices, `pie`/`libc` offsets, and `effective_binary` via `ctf_record_fact` immediately.
