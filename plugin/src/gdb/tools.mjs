const str = { type: 'string', minLength: 1, maxLength: 4096 };
const int = { type: 'integer', minimum: 0, maximum: 1_000_000 };
const schema = (properties, required = []) => ({
  type: 'object',
  additionalProperties: false,
  properties,
  required,
});

export const GDB_TOOL_NAMES = [
  'gdb_snapshot',
  'gdb_open',
  'gdb_break',
  'gdb_exec',
  'gdb_inspect',
  'gdb_eval',
  'gdb_close',
];

export function createGdbToolSpecs() {
  return [
    {
      name: 'gdb_snapshot',
      effects: 'non_idempotent_write',
      timeoutMs: 90_000,
      description:
        'One-shot dynamic debugging snapshot inside the worker sandbox: launches an ELF binary (auto-patching bundled libc.so.6 + matching ld.so into /workspace/.saturn-gdb-cache by default), sets PIE/libc-relative breakpoints (e.g. "pie+0xb27", "main"), feeds optional stdin, stops at the breakpoint, and returns structured regs/vmmap/disasm/stack/fmt_args/heap JSON before closing cleanly.',
      inputSchema: schema(
        {
          binary: str,
          breakpoints: { type: 'array', items: str, maxItems: 16 },
          stdin: { type: 'string', maxLength: 65536 },
          stdin_hex: { type: 'string', maxLength: 131072 },
          stdin_b64: { type: 'string', maxLength: 131072 },
          args: { type: 'array', items: { type: 'string' }, maxItems: 32 },
          env: { type: 'object', additionalProperties: { type: 'string' } },
          cwd: str,
          views: {
            type: 'array',
            items: {
              type: 'string',
              enum: ['regs', 'vmmap', 'disasm', 'stack', 'fmt_args', 'telescope', 'memory', 'heap'],
            },
            maxItems: 8,
          },
          count: int,
          fmt_count: int,
          disasm_count: int,
          addr: str,
          size: int,
          auto_patch_libc: { type: 'boolean' },
          libc_path: str,
          ld_path: str,
          run_to_end: { type: 'boolean' },
          timeout_ms: int,
        },
        ['binary'],
      ),
    },
    {
      name: 'gdb_open',
      effects: 'non_idempotent_write',
      timeoutMs: 90_000,
      description:
        'Open a persistent GDB debugging session inside the worker sandbox (modes: launch, attach, core, remote). Launch mode auto-aligns bundled libc.so.6 + matching ld.so and stops at entry (starti), so set breakpoints via gdb_break and resume with gdb_exec(action="continue") rather than action="run".',
      inputSchema: schema({
        mode: { type: 'string', enum: ['launch', 'attach', 'core', 'remote'] },
        binary: str,
        pid: int,
        core_path: str,
        remote_target: str,
        args: { type: 'array', items: { type: 'string' }, maxItems: 32 },
        env: { type: 'object', additionalProperties: { type: 'string' } },
        cwd: str,
        auto_patch_libc: { type: 'boolean' },
        libc_path: str,
        ld_path: str,
        timeout_ms: int,
      }),
    },
    {
      name: 'gdb_break',
      effects: 'non_idempotent_write',
      timeoutMs: 20_000,
      description:
        'Set, delete, or list breakpoints/watchpoints in an open GDB session. Supports "pie+0x...", "libc+0x...", "ld+0x...", "main+0xc0", bare symbols, and raw hex addresses.',
      inputSchema: schema(
        {
          session_id: str,
          action: { type: 'string', enum: ['set', 'watch', 'delete', 'list'] },
          location: str,
          temporary: { type: 'boolean' },
          condition: str,
          number: int,
        },
        ['session_id'],
      ),
    },
    {
      name: 'gdb_exec',
      effects: 'non_idempotent_write',
      timeoutMs: 60_000,
      description:
        'Control execution in an open GDB session (continue, stepi, nexti, step, next, finish, interrupt, run), optionally feeding stdin bytes and returning captured target stdout. After gdb_open(mode="launch") + gdb_break, use action="continue" (not "run").',
      inputSchema: schema(
        {
          session_id: str,
          action: {
            type: 'string',
            enum: ['run', 'continue', 'stepi', 'nexti', 'step', 'next', 'finish', 'interrupt'],
          },
          count: int,
          stdin: { type: 'string', maxLength: 65536 },
          stdin_hex: { type: 'string', maxLength: 131072 },
          stdin_b64: { type: 'string', maxLength: 131072 },
          timeout_ms: int,
        },
        ['session_id', 'action'],
      ),
    },
    {
      name: 'gdb_inspect',
      effects: 'read',
      timeoutMs: 20_000,
      description:
        'Inspect structured runtime state in an open GDB session: regs, vmmap, disasm, stack, fmt_args (x86-64 printf arg map + stack pointer chains), telescope, memory, heap.',
      inputSchema: schema(
        {
          session_id: str,
          views: {
            type: 'array',
            items: {
              type: 'string',
              enum: ['regs', 'vmmap', 'disasm', 'stack', 'fmt_args', 'telescope', 'memory', 'heap'],
            },
            maxItems: 8,
          },
          count: int,
          fmt_count: int,
          disasm_count: int,
          addr: str,
          size: int,
        },
        ['session_id'],
      ),
    },
    {
      name: 'gdb_eval',
      effects: 'non_idempotent_write',
      timeoutMs: 25_000,
      description:
        'Evaluate a GDB expression or run a raw GDB/Pwndbg command inside an open session (ANSI-stripped and bounded).',
      inputSchema: schema(
        {
          session_id: str,
          command: str,
          expr: str,
          timeout_ms: int,
        },
        ['session_id'],
      ),
    },
    {
      name: 'gdb_close',
      effects: 'non_idempotent_write',
      timeoutMs: 15_000,
      description: 'Close an open GDB debugging session and terminate its bridge process.',
      inputSchema: schema({ session_id: str }, ['session_id']),
    },
  ];
}

export function registerGdbTools(api, manager, scopeFromContext, { source, toolOptions } = {}) {
  const ok = (data, effect = 'none') => ({
    effect,
    outcome: {
      status: 'success',
      content: [{ type: 'text', text: JSON.stringify(data) }],
      data,
    },
  });
  const errResult = (err) => ({
    effect: 'none',
    outcome: {
      status: 'error',
      error: {
        code: typeof err?.code === 'string' && /^[A-Z0-9_]+$/u.test(err.code) ? err.code : 'GDB_OPERATION_FAILED',
        message: err instanceof Error ? err.message : String(err),
        retryable: false,
      },
    },
  });

  for (const spec of createGdbToolSpecs()) {
    api.registerTool(
      {
        name: spec.name,
        description: spec.description,
        inputSchema: spec.inputSchema,
        effects: spec.effects,
        source,
        version: '1',
        supportsIdempotencyKey: false,
        supportsReconcile: false,
        concurrency: 'serial_per_run',
        timeoutMs: spec.timeoutMs,
      },
      {
        async invoke(args = {}, context = {}) {
          const scope = scopeFromContext(context);
          try {
            if (spec.name === 'gdb_snapshot') {
              return ok(await manager.snapshot(args, scope), 'applied');
            }
            if (spec.name === 'gdb_open') {
              return ok(await manager.open(args, scope), 'applied');
            }
            if (spec.name === 'gdb_close') {
              return ok(await manager.close(args.session_id, scope), 'applied');
            }
            const method = spec.name.replace(/^gdb_/, '');
            const { session_id, ...rest } = args;
            const data = await manager.callSession(session_id, method, rest, scope);
            return ok(data, spec.effects === 'read' ? 'none' : 'applied');
          } catch (error) {
            return errResult(error);
          }
        },
      },
      toolOptions,
    );
  }
}
