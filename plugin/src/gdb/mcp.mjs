#!/usr/bin/env node
/**
 * Zero-dependency MCP stdio server for ctf-mode's embedded GDB debugging engine.
 * Supports MCP JSON-RPC 2.0 (initialize, tools/list, tools/call).
 * Optional env:
 *   SATURN_GDB_CONTAINER=<docker-container-id>
 *   SATURN_GDB_AUTO_PATCH_LIBC=true|false
 *   SATURN_GDB_TIMEOUT_MS=15000
 *   SATURN_GDB_MAX_SESSIONS=4
 */

import readline from 'node:readline';
import { GdbSessionManager } from './session-manager.mjs';
import { createGdbToolSpecs } from './tools.mjs';

const manager = new GdbSessionManager({
  autoPatchLibc: process.env.SATURN_GDB_AUTO_PATCH_LIBC !== 'false',
  defaultTimeoutMs: Number(process.env.SATURN_GDB_TIMEOUT_MS || 15000),
  maxSessionsPerWorker: Number(process.env.SATURN_GDB_MAX_SESSIONS || 4),
  allowLocalFallback: true,
});

const defaultScope = {
  containerId: process.env.SATURN_GDB_CONTAINER || undefined,
  localCwd: process.cwd(),
};

const toolSpecs = createGdbToolSpecs();

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleRequest(req) {
  const { id, method, params } = req;
  if (method === 'initialize') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'ctf-gdb-mcp', version: '0.4.0' },
      },
    });
  }
  if (method === 'notifications/initialized') {
    return;
  }
  if (method === 'tools/list') {
    return send({
      jsonrpc: '2.0',
      id,
      result: {
        tools: toolSpecs.map((t) => ({
          name: t.name,
          description: t.description,
          inputSchema: t.inputSchema,
        })),
      },
    });
  }
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments || {};
    try {
      let data;
      if (name === 'gdb_snapshot') {
        data = await manager.snapshot(args, defaultScope);
      } else if (name === 'gdb_open') {
        data = await manager.open(args, defaultScope);
      } else if (name === 'gdb_close') {
        data = await manager.close(args.session_id, defaultScope);
      } else if (name?.startsWith('gdb_')) {
        const { session_id, ...rest } = args;
        data = await manager.callSession(session_id, name.slice(4), rest, defaultScope);
      } else {
        throw new Error(`Unknown tool: ${name}`);
      }
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          isError: false,
        },
      });
    } catch (err) {
      return send({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: `Error: ${err instanceof Error ? err.message : String(err)}` }],
          isError: true,
        },
      });
    }
  }
  if (id !== undefined) {
    send({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  try {
    const req = JSON.parse(trimmed);
    handleRequest(req).catch((err) => {
      if (req.id !== undefined) {
        send({ jsonrpc: '2.0', id: req.id, error: { code: -32603, message: String(err) } });
      }
    });
  } catch {
    // Ignore malformed lines
  }
});

process.on('SIGINT', async () => {
  await manager.closeAll();
  process.exit(0);
});
process.on('SIGTERM', async () => {
  await manager.closeAll();
  process.exit(0);
});
