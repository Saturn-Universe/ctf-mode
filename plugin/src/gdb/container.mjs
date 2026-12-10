import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

/**
 * Resolve the Docker container ID belonging to a Saturn worker or run.
 * Matches Saturn's standard container labels:
 *   saturn.managed=true
 *   saturn.run=<runId>
 *   saturn.member=<memberId>
 */
export async function resolveWorkerContainer({
  runId,
  memberId,
  dockerBin = 'docker',
  explicitContainer = undefined,
} = {}) {
  if (explicitContainer && typeof explicitContainer === 'string') {
    return explicitContainer.trim();
  }
  if (!runId) return null;

  const filters = ['label=saturn.managed=true', `label=saturn.run=${runId}`];
  if (memberId) {
    filters.push(`label=saturn.member=${memberId}`);
  }

  const args = ['ps', '--filter', 'status=running'];
  for (const f of filters) {
    args.push('--filter', f);
  }
  args.push('--format', '{{.ID}}');

  try {
    const { stdout } = await execFileAsync(dockerBin, args, { timeout: 5000 });
    const ids = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    if (ids.length > 0) return ids[0];
  } catch {
    return null;
  }

  // Fallback: if memberId was omitted or didn't match, try matching by runId only
  // when exactly one non-main container is running for that run.
  if (memberId) {
    try {
      const { stdout } = await execFileAsync(
        dockerBin,
        [
          'ps',
          '--filter',
          'status=running',
          '--filter',
          'label=saturn.managed=true',
          '--filter',
          `label=saturn.run=${runId}`,
          '--format',
          '{{.ID}}\t{{.Label "saturn.member"}}',
        ],
        { timeout: 5000 },
      );
      const workers = stdout
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter(Boolean)
        .map((line) => line.split('\t'))
        .filter(([, member]) => member && member !== 'main');
      if (workers.length === 1) return workers[0][0];
    } catch {
      return null;
    }
  }

  return null;
}

/**
 * Copy the Python bridge script into the target container (idempotent, content-addressed).
 */
export async function ensureBridgeInContainer({
  containerId,
  bridgeSource,
  remotePath = '/tmp/saturn_gdb_bridge.py',
  dockerBin = 'docker',
}) {
  const b64 = Buffer.from(bridgeSource, 'utf8').toString('base64');
  const cmd = `printf '%s' '${b64}' | base64 -d > '${remotePath}'`;
  await execFileAsync(dockerBin, ['exec', containerId, 'sh', '-c', cmd], {
    timeout: 8000,
    maxBuffer: 1024 * 1024,
  });
  return remotePath;
}
