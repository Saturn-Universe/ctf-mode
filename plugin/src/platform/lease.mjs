/**
 * Process-level global lease manager for remote CTF platform instances.
 * Coordinates concurrent Worker/Helper requests against platform container quotas
 * and enforces post-stop cooldown windows without leaking platform credentials.
 */
export function createInstanceLeaseManager({
  maxRemoteInstances = 1,
  instanceCooldownMs = 30_000,
  now = () => Date.now(),
} = {}) {
  /** @type {Map<string, { challengeId: string, ownerSessionId?: string, startedAt: string, expiresAt: string | null, connection: Record<string, unknown> }>} */
  const activeLeases = new Map();
  /** @type {number | undefined} */
  let lastStoppedAt;

  function prune(currentMs = now()) {
    const expired = [];
    for (const [id, lease] of activeLeases.entries()) {
      if (typeof lease.expiresAt === 'string') {
        const expiresAtMs = Date.parse(lease.expiresAt);
        if (Number.isFinite(expiresAtMs) && expiresAtMs <= currentMs) {
          activeLeases.delete(id);
          expired.push(id);
        }
      }
    }
    return expired;
  }

  function list(currentMs = now(), ownerSessionId) {
    prune(currentMs);
    return [...activeLeases.values()]
      .filter((lease) => ownerSessionId === undefined || lease.ownerSessionId === ownerSessionId)
      .map(({ challengeId, ownerSessionId: leaseOwner, startedAt, expiresAt }) => ({
        challengeId,
        ...(leaseOwner !== undefined ? { ownerSessionId: leaseOwner } : {}),
        startedAt,
        expiresAt,
      }));
  }

  function get(challengeId, currentMs = now(), ownerSessionId) {
    prune(currentMs);
    const lease = activeLeases.get(challengeId);
    if (!lease) return undefined;
    if (ownerSessionId !== undefined && lease.ownerSessionId !== ownerSessionId) return undefined;
    return lease;
  }

  function has(challengeId, currentMs = now(), ownerSessionId) {
    return get(challengeId, currentMs, ownerSessionId) !== undefined;
  }

  function checkStart(challengeId, currentMs = now(), ownerSessionId) {
    prune(currentMs);
    const existing = activeLeases.get(challengeId);
    if (existing) {
      if (ownerSessionId === undefined || existing.ownerSessionId === ownerSessionId) {
        return { ok: true, reused: true, lease: existing };
      }
      return {
        ok: false,
        code: 'REMOTE_QUOTA_EXCEEDED',
        maxRemoteInstances,
        activeLeases: list(currentMs),
        ownedByOtherSession: true,
      };
    }
    if (activeLeases.size >= maxRemoteInstances) {
      return {
        ok: false,
        code: 'REMOTE_QUOTA_EXCEEDED',
        maxRemoteInstances,
        activeLeases: list(currentMs),
      };
    }
    if (lastStoppedAt !== undefined && instanceCooldownMs > 0) {
      const elapsed = currentMs - lastStoppedAt;
      if (elapsed < instanceCooldownMs) {
        return {
          ok: false,
          code: 'INSTANCE_COOLDOWN',
          retryAfterMs: instanceCooldownMs - elapsed,
          instanceCooldownMs,
        };
      }
    }
    return { ok: true, reused: false };
  }

  function acquire(challengeId, { startedAt, expiresAt, connection, ownerSessionId } = {}) {
    const currentMs = now();
    prune(currentMs);
    const lease = {
      challengeId,
      ...(ownerSessionId !== undefined ? { ownerSessionId } : {}),
      startedAt: startedAt ?? new Date(currentMs).toISOString(),
      expiresAt: expiresAt ?? null,
      connection: connection ?? { active: true, updatedAt: new Date(currentMs).toISOString() },
    };
    activeLeases.set(challengeId, lease);
    return lease;
  }

  function renew(challengeId, { expiresAt, connection, ownerSessionId } = {}) {
    const currentMs = now();
    prune(currentMs);
    const previous = activeLeases.get(challengeId);
    const resolvedOwner = ownerSessionId ?? previous?.ownerSessionId;
    const lease = {
      challengeId,
      ...(resolvedOwner !== undefined ? { ownerSessionId: resolvedOwner } : {}),
      startedAt: previous?.startedAt ?? new Date(currentMs).toISOString(),
      expiresAt: expiresAt !== undefined ? (expiresAt ?? null) : (previous?.expiresAt ?? null),
      connection: connection ??
        previous?.connection ?? { active: true, updatedAt: new Date(currentMs).toISOString() },
    };
    activeLeases.set(challengeId, lease);
    return lease;
  }

  function release(challengeId, currentMs = now(), ownerSessionId) {
    const existing = activeLeases.get(challengeId);
    if (!existing) return false;
    if (ownerSessionId !== undefined && existing.ownerSessionId !== ownerSessionId) return false;
    activeLeases.delete(challengeId);
    lastStoppedAt = currentMs;
    return true;
  }

  function reset(ownerSessionId) {
    if (ownerSessionId === undefined) {
      activeLeases.clear();
      lastStoppedAt = undefined;
      return;
    }
    for (const [id, lease] of activeLeases.entries()) {
      if (lease.ownerSessionId === ownerSessionId) activeLeases.delete(id);
    }
  }

  return {
    prune,
    list,
    get,
    has,
    checkStart,
    acquire,
    renew,
    release,
    reset,
  };
}
