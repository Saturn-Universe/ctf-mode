import { appendFile, mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const DEFAULT_LEDGER_MAX_BYTES = 6144;

const FACT_CATEGORIES = new Set(['target', 'mitigation', 'primitive', 'offset', 'asset', 'endpoint']);
const FACT_CONFIDENCES = new Set(['verified', 'inferred']);
const HYPOTHESIS_STATUSES = new Set(['open', 'testing', 'verified', 'falsified']);
const PLUGIN_SOURCE = { kind: 'plugin', sourceId: 'security' };
const MAX_CACHED_TURN_SNAPSHOTS = 256;
const TRUNCATION_NOTE =
  'Note: Older or lower-priority entries were truncated to fit ledger_max_bytes. Call security_query_ledger for the complete ledger.';

export function sanitizeRunId(runId) {
  const raw = typeof runId === 'string' ? runId.trim() : '';
  if (!raw) return 'unknown';
  const cleaned = raw.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/\.\.+/g, '_');
  if (!cleaned || cleaned === '.' || cleaned === '..') return 'unknown';
  return cleaned;
}

function isPlainObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function nonEmptyTrimmed(value) {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function resolveAuthorRole(input, context) {
  const explicit = nonEmptyTrimmed(input?.author_role);
  if (explicit) return explicit;
  const agentId = nonEmptyTrimmed(context?.agentId);
  return agentId ?? 'unknown';
}

function escapeField(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replace(/[\r\n]+/g, ' ')
    .trim();
}

function utf8Bytes(text) {
  return Buffer.byteLength(text, 'utf8');
}

function sliceUtf8Bytes(text, maxBytes) {
  if (maxBytes <= 0) return '';
  if (utf8Bytes(text) <= maxBytes) return text;
  let end = Math.min(text.length, maxBytes);
  while (end > 0 && utf8Bytes(text.slice(0, end)) > maxBytes) {
    end -= 1;
  }
  return text.slice(0, end);
}

function clipLineToBytes(line, maxBytes) {
  if (utf8Bytes(line) <= maxBytes) return line;
  if (maxBytes <= 3) return sliceUtf8Bytes(line, maxBytes);
  return `${sliceUtf8Bytes(line, maxBytes - 3)}...`;
}

function isValidRecord(record) {
  if (!isPlainObject(record) || typeof record.type !== 'string') return false;
  if (record.type === 'fact') {
    return (
      typeof record.id === 'string' &&
      FACT_CATEGORIES.has(record.category) &&
      typeof record.summary === 'string' &&
      typeof record.evidence === 'string' &&
      FACT_CONFIDENCES.has(record.confidence) &&
      typeof record.authorRole === 'string' &&
      typeof record.recordedAt === 'string'
    );
  }
  if (record.type === 'hypothesis') {
    return (
      typeof record.id === 'string' &&
      typeof record.title === 'string' &&
      typeof record.transition === 'string' &&
      HYPOTHESIS_STATUSES.has(record.status) &&
      (record.outcome === undefined || typeof record.outcome === 'string') &&
      (record.evidence === undefined || typeof record.evidence === 'string') &&
      typeof record.authorRole === 'string' &&
      typeof record.recordedAt === 'string'
    );
  }
  if (record.type === 'skill_unlocked') {
    return (
      typeof record.skill === 'string' &&
      typeof record.authorRole === 'string' &&
      typeof record.recordedAt === 'string'
    );
  }
  if (record.type === 'inherited_from') {
    return typeof record.sourceRunId === 'string' && typeof record.recordedAt === 'string';
  }
  return false;
}

function createEmptyState() {
  return {
    facts: new Map(),
    hypotheses: new Map(),
    unlockedSkills: new Map(),
    nextFactSeq: 1,
    nextHypothesisSeq: 1,
    needsLeadingNewline: false,
    inheritanceChecked: false,
  };
}

function allocateNextFactId(state) {
  while (state.facts.has(`F${state.nextFactSeq}`)) {
    state.nextFactSeq += 1;
  }
  return `F${state.nextFactSeq}`;
}

function allocateNextHypothesisId(state) {
  while (state.hypotheses.has(`H${state.nextHypothesisSeq}`)) {
    state.nextHypothesisSeq += 1;
  }
  return `H${state.nextHypothesisSeq}`;
}

function applyRecord(state, record) {
  if (record.type === 'fact') {
    state.facts.delete(record.id);
    state.facts.set(record.id, record);
    const match = /^F(\d+)$/.exec(record.id);
    if (match) {
      const seq = Number(match[1]) + 1;
      if (seq > state.nextFactSeq) state.nextFactSeq = seq;
    }
    return;
  }
  if (record.type === 'hypothesis') {
    state.hypotheses.delete(record.id);
    state.hypotheses.set(record.id, record);
    const match = /^H(\d+)$/.exec(record.id);
    if (match) {
      const seq = Number(match[1]) + 1;
      if (seq > state.nextHypothesisSeq) state.nextHypothesisSeq = seq;
    }
    return;
  }
  if (record.type === 'skill_unlocked') {
    if (!state.unlockedSkills.has(record.skill)) {
      state.unlockedSkills.set(record.skill, record);
    }
  }
}

function formatFactLine(fact) {
  const author =
    typeof fact.authorRole === 'string' && fact.authorRole.trim() && fact.authorRole !== 'unknown'
      ? ` by ${escapeField(fact.authorRole)}`
      : '';
  const parts = [`- [${escapeField(fact.id)}${author}] (${escapeField(fact.category)}) ${escapeField(fact.summary)}`];
  if (fact.evidence) parts.push(`evidence: ${escapeField(fact.evidence)}`);
  return parts.join(' | ');
}

function formatHypothesisLine(hypothesis) {
  const author =
    typeof hypothesis.authorRole === 'string' && hypothesis.authorRole.trim() && hypothesis.authorRole !== 'unknown'
      ? ` by ${escapeField(hypothesis.authorRole)}`
      : '';
  const parts = [
    `- [${escapeField(hypothesis.id)}${author}] (${escapeField(hypothesis.status)}) ${escapeField(hypothesis.title)}`,
    `transition: ${escapeField(hypothesis.transition)}`,
  ];
  if (hypothesis.outcome) parts.push(`outcome: ${escapeField(hypothesis.outcome)}`);
  if (hypothesis.evidence) parts.push(`evidence: ${escapeField(hypothesis.evidence)}`);
  return parts.join(' | ');
}

function formatSkillLine(record) {
  return `- ${escapeField(record.skill)} (unlocked by ${escapeField(record.authorRole)})`;
}

function composeLedgerXml(sections, truncated, options = {}) {
  const tagName = options.tagName || 'security_fact_ledger';
  const attrs = options.attrs ? ` ${options.attrs}` : '';
  const truncationNote = options.truncationNote || TRUNCATION_NOTE;
  const lines = [`<${tagName}${attrs}>`];
  for (const section of sections) {
    if (!section.items.length) continue;
    lines.push(section.header);
    for (const item of section.items) lines.push(item);
  }
  if (truncated) lines.push(truncationNote);
  lines.push(`</${tagName}>`);
  return lines.join('\n');
}

export function renderLedgerXml(state, maxBytes = DEFAULT_LEDGER_MAX_BYTES, options = {}) {
  const facts = [...state.facts.values()];
  const hypotheses = [...state.hypotheses.values()];
  const unlockedSkills = [...state.unlockedSkills.values()];

  if (facts.length === 0 && hypotheses.length === 0 && unlockedSkills.length === 0) {
    return '';
  }

  const tagName = options.tagName || 'security_fact_ledger';
  const queryToolName = options.queryToolName || 'security_query_ledger';
  const attrs = options.challengeId ? `challenge="${escapeField(options.challengeId)}"` : '';
  const truncationNote = `Note: Older or lower-priority entries were truncated to fit ledger_max_bytes. Call ${queryToolName} for the complete ledger.`;
  const composeOpts = { tagName, attrs, truncationNote };

  const verifiedFacts = facts.filter((f) => f.confidence === 'verified').map(formatFactLine);
  const inferredFacts = facts.filter((f) => f.confidence === 'inferred').map(formatFactLine);
  const falsifiedHypotheses = hypotheses.filter((h) => h.status === 'falsified').map(formatHypothesisLine);
  const otherHypotheses = hypotheses.filter((h) => h.status !== 'falsified').map(formatHypothesisLine);
  const skillLines = unlockedSkills.map(formatSkillLine);

  const fullSections = [
    { header: 'Verified Facts:', items: verifiedFacts },
    { header: 'Falsified Hypotheses (do not repeat):', items: falsifiedHypotheses },
    { header: 'Unlocked Skills:', items: skillLines },
    { header: 'Other Hypotheses:', items: otherHypotheses },
    { header: 'Inferred Facts:', items: inferredFacts },
  ];

  const fullRendered = composeLedgerXml(fullSections, false, composeOpts);
  if (utf8Bytes(fullRendered) <= maxBytes) {
    return fullRendered;
  }

  // Budget exceeded: prioritize Verified Facts and Falsified Hypotheses (newest kept first),
  // then remaining sections if room permits, always strictly <= maxBytes.
  const openTag = `<${tagName}${attrs ? ` ${attrs}` : ''}>`;
  const closeTag = `</${tagName}>`;
  const minEnvelope = `${openTag}\n${truncationNote}\n${closeTag}`;
  if (utf8Bytes(minEnvelope) >= maxBytes) {
    const bare = `${openTag}\n${closeTag}`;
    if (utf8Bytes(bare) >= maxBytes) {
      return sliceUtf8Bytes(bare, maxBytes);
    }
    const innerBudget = maxBytes - utf8Bytes(bare) - 1;
    const clippedNote = clipLineToBytes(truncationNote, Math.max(0, innerBudget));
    return clippedNote ? `${openTag}\n${clippedNote}\n${closeTag}` : bare;
  }

  const kept = {
    verifiedFacts: [],
    falsifiedHypotheses: [],
    skillLines: [],
    otherHypotheses: [],
    inferredFacts: [],
  };

  const buildCurrent = () =>
    composeLedgerXml(
      [
        { header: 'Verified Facts:', items: [...kept.verifiedFacts].reverse() },
        { header: 'Falsified Hypotheses (do not repeat):', items: [...kept.falsifiedHypotheses].reverse() },
        { header: 'Unlocked Skills:', items: [...kept.skillLines].reverse() },
        { header: 'Other Hypotheses:', items: [...kept.otherHypotheses].reverse() },
        { header: 'Inferred Facts:', items: [...kept.inferredFacts].reverse() },
      ],
      true,
      composeOpts,
    );

  const tryAdd = (bucketKey, line, allowClip) => {
    const bucket = kept[bucketKey];
    bucket.push(line);
    if (utf8Bytes(buildCurrent()) <= maxBytes) return true;
    bucket.pop();
    if (!allowClip) return false;

    const baselineBytes = utf8Bytes(buildCurrent());
    // Account for header line if this is the first item in the bucket plus newline(s).
    bucket.push('');
    const emptyLineOverhead = utf8Bytes(buildCurrent()) - baselineBytes;
    bucket.pop();
    const availableForLine = maxBytes - baselineBytes - emptyLineOverhead;
    if (availableForLine < 16) return false;

    const clipped = clipLineToBytes(line, availableForLine);
    if (!clipped) return false;
    bucket.push(clipped);
    if (utf8Bytes(buildCurrent()) <= maxBytes) return true;
    bucket.pop();
    return false;
  };

  // Tier 1: interleave newest Verified Facts and newest Falsified Hypotheses so neither starves the other.
  const vfNewest = [...verifiedFacts].reverse();
  const fhNewest = [...falsifiedHypotheses].reverse();
  const tier1Max = Math.max(vfNewest.length, fhNewest.length);
  let tier1Dropped = false;
  for (let i = 0; i < tier1Max; i += 1) {
    if (i < vfNewest.length) {
      if (!tryAdd('verifiedFacts', vfNewest[i], kept.verifiedFacts.length === 0)) {
        tier1Dropped = true;
      }
    }
    if (i < fhNewest.length) {
      if (!tryAdd('falsifiedHypotheses', fhNewest[i], kept.falsifiedHypotheses.length === 0)) {
        tier1Dropped = true;
      }
    }
  }

  // Tier 2: only add lower-priority sections if Tier 1 fit completely or space remains.
  if (!tier1Dropped) {
    for (const [key, source] of [
      ['skillLines', [...skillLines].reverse()],
      ['otherHypotheses', [...otherHypotheses].reverse()],
      ['inferredFacts', [...inferredFacts].reverse()],
    ]) {
      for (const line of source) {
        if (!tryAdd(key, line, kept[key].length === 0)) break;
      }
    }
  }

  const finalOutput = buildCurrent();
  return utf8Bytes(finalOutput) <= maxBytes ? finalOutput : sliceUtf8Bytes(finalOutput, maxBytes);
}

function findActiveTurnBlock(input) {
  const surface = input?.state?.surface;
  if (!surface || !Array.isArray(surface.continuations) || !Array.isArray(surface.items)) return undefined;
  const activeMessages = new Map();
  for (const item of surface.items) {
    if (item?.active && item.message?.id) {
      activeMessages.set(item.message.id, item.message);
    }
  }
  let latest;
  for (const block of surface.continuations) {
    if (!block?.active) continue;
    const message = activeMessages.get(block.assistantMessageId);
    if (message && message.turnId === input.turnId) {
      latest = block;
    }
  }
  return latest;
}

function extractLedgerFromContinuationBlock(block, surface) {
  const candidates = [
    block,
    ...(Array.isArray(surface?.continuations) && block?.state?.epochId
      ? surface.continuations.filter(
          (candidate) =>
            candidate !== block && candidate?.active && candidate?.state?.epochId === block.state.epochId,
        )
      : []),
  ];
  for (const candidate of candidates) {
    const fullInput = candidate?.requestPlan?.fullInput;
    if (Array.isArray(fullInput)) {
      for (const item of fullInput) {
        if (item?.type !== 'message' || item.role !== 'user' || !Array.isArray(item.content)) continue;
        for (const part of item.content) {
          const text = typeof part?.text === 'string' ? part.text : '';
          const match = /<security_fact_ledger>[\s\S]*?<\/security_fact_ledger>/.exec(text);
          if (match) return match[0];
        }
      }
    }
    const initialBackground = candidate?.requestPlan?.initialBackground;
    if (Array.isArray(initialBackground)) {
      for (const msg of initialBackground) {
        if (msg?.role !== 'user' || !Array.isArray(msg.content)) continue;
        for (const part of msg.content) {
          const text = typeof part?.text === 'string' ? part.text : '';
          const match = /<security_fact_ledger>[\s\S]*?<\/security_fact_ledger>/.exec(text);
          if (match) return match[0];
        }
      }
    }
  }
  return '';
}

function errorObservation(code, message) {
  return {
    effect: 'none',
    outcome: {
      status: 'error',
      error: { code, message, retryable: false },
    },
  };
}

export function createLedgerController({
  workspaceRoot,
  logger,
  maxBytes = DEFAULT_LEDGER_MAX_BYTES,
  ledgerDir = path.join(workspaceRoot, '.saturn', 'plugins', 'security'),
  resolveLedgerDir,
  filenameFor = (id) => `ledger-${id}.jsonl`,
  keyFor = sanitizeRunId,
  sanitizeRecord = (record) => record,
}) {
  const states = new Map();
  const pendingLoads = new Map();
  const writeChains = new Map();
  const turnSnapshots = new Map();
  const runLedgerDirs = new Map();
  let disposed = false;

  function effectiveLedgerDir(runId, context) {
    if (context && resolveLedgerDir) {
      const resolved = resolveLedgerDir(context);
      if (resolved) {
        runLedgerDirs.set(runId, resolved);
        return resolved;
      }
    }
    return runLedgerDirs.get(runId) ?? ledgerDir;
  }

  function ledgerPathFor(runId, context) {
    return path.join(effectiveLedgerDir(runId, context), filenameFor(keyFor(runId)));
  }

  function legacyLedgerPathFor(runId) {
    return path.join(ledgerDir, filenameFor(keyFor(runId)));
  }

  function parseRawIntoState(raw, runId, state) {
    if (raw.length > 0 && !raw.endsWith('\n')) {
      state.needsLeadingNewline = true;
    }

    const lines = raw.split(/\r?\n/);
    let validCount = 0;
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index].trim();
      if (!line) continue;
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        logger.error(
          { code: 'SECURITY_LEDGER_CORRUPT_LINE', runId, lineNumber: index + 1 },
          'Skipped corrupted JSONL line in security ledger',
        );
        continue;
      }
      if (!isValidRecord(parsed)) {
        logger.error(
          { code: 'SECURITY_LEDGER_CORRUPT_LINE', runId, lineNumber: index + 1 },
          'Skipped malformed record in security ledger',
        );
        continue;
      }
      applyRecord(state, parsed);
      if (parsed.type !== 'inherited_from') validCount += 1;
    }
    return validCount;
  }

  async function tryInheritFromSource(runId, sourceRunId, state) {
    const sourcePath = ledgerPathFor(sourceRunId);
    let sourceRaw;
    try {
      sourceRaw = await readFile(sourcePath, 'utf8');
    } catch (error) {
      if (error?.code === 'ENOENT') {
        logger.info(
          { code: 'SECURITY_LEDGER_INHERIT_SOURCE_MISSING', runId, sourceRunId },
          'Checkpoint source security ledger does not exist; starting with empty ledger',
        );
      } else {
        logger.error(
          {
            code: 'SECURITY_LEDGER_INHERIT_FAILED',
            runId,
            sourceRunId,
            reason: String(error?.message ?? error),
          },
          'Failed to read checkpoint source security ledger; degrading to empty ledger',
        );
      }
      return;
    }

    const sourceState = createEmptyState();
    parseRawIntoState(sourceRaw, sourceRunId, sourceState);
    const inheritedEntries = [
      ...sourceState.facts.values(),
      ...sourceState.hypotheses.values(),
      ...sourceState.unlockedSkills.values(),
    ];
    if (inheritedEntries.length === 0) {
      logger.info(
        { code: 'SECURITY_LEDGER_INHERIT_SOURCE_EMPTY', runId, sourceRunId },
        'Checkpoint source security ledger contained no valid entries; starting with empty ledger',
      );
      return;
    }

    const auditRecord = {
      type: 'inherited_from',
      sourceRunId,
      recordedAt: new Date().toISOString(),
    };
    const serialized =
      [auditRecord, ...inheritedEntries].map((item) => JSON.stringify(item)).join('\n') + '\n';
    const targetPath = ledgerPathFor(runId);

    try {
      await mkdir(ledgerDir, { recursive: true });
      await writeFile(targetPath, serialized, { encoding: 'utf8', flag: 'wx' });
    } catch (error) {
      if (error?.code === 'EEXIST') {
        try {
          const existingRaw = await readFile(targetPath, 'utf8');
          parseRawIntoState(existingRaw, runId, state);
          return;
        } catch (readError) {
          logger.error(
            {
              code: 'SECURITY_LEDGER_READ_FAILED',
              runId,
              reason: String(readError?.message ?? readError),
            },
            'Failed to read existing security ledger file after concurrent inheritance',
          );
          return;
        }
      }
      logger.error(
        {
          code: 'SECURITY_LEDGER_INHERIT_WRITE_FAILED',
          runId,
          sourceRunId,
          reason: String(error?.message ?? error),
        },
        'Failed to persist inherited security ledger; degrading to empty ledger',
      );
      return;
    }

    for (const record of inheritedEntries) {
      applyRecord(state, record);
    }
  }

  async function loadState(runId, options = {}) {
    const context = options?.context;
    const sourceRunId = nonEmptyTrimmed(options?.checkpointSourceRunId);
    const canInherit = Boolean(sourceRunId && sanitizeRunId(sourceRunId) !== sanitizeRunId(runId));
    const cached = states.get(runId);
    if (cached && (!canInherit || cached.inheritanceChecked)) {
      return cached;
    }

    const pending = pendingLoads.get(runId);
    if (pending) {
      const loaded = await pending;
      if (!canInherit || loaded.inheritanceChecked) return loaded;
    }

    const task = (async () => {
      const state = cached ?? createEmptyState();
      const filePath = ledgerPathFor(runId, context);
      const legacyPath = legacyLedgerPathFor(runId);
      let raw;
      try {
        raw = await readFile(filePath, 'utf8');
      } catch (error) {
        if (error?.code === 'ENOENT' && filePath !== legacyPath) {
          try {
            raw = await readFile(legacyPath, 'utf8');
          } catch (legacyError) {
            error = legacyError;
          }
        }
        if (raw === undefined) {
          if (error?.code !== 'ENOENT') {
            logger.error(
              { code: 'SECURITY_LEDGER_READ_FAILED', runId, reason: String(error?.message ?? error) },
              'Failed to read security ledger file',
            );
            state.inheritanceChecked = true;
            states.set(runId, state);
            return state;
          }
          if (canInherit) {
            await tryInheritFromSource(runId, sourceRunId, state);
            state.inheritanceChecked = true;
          }
          states.set(runId, state);
          return state;
        }
      }

      if (!cached) {
        parseRawIntoState(raw, runId, state);
      }
      state.inheritanceChecked = true;
      states.set(runId, state);
      return state;
    })();

    pendingLoads.set(runId, task);
    try {
      return await task;
    } finally {
      if (pendingLoads.get(runId) === task) pendingLoads.delete(runId);
    }
  }

  function enqueueWrite(runId, work) {
    const key = keyFor(runId);
    const previous = writeChains.get(key) ?? Promise.resolve();
    const next = previous.then(work);
    const tail = next.then(
      () => undefined,
      () => undefined,
    );
    writeChains.set(key, tail);
    tail.finally(() => {
      if (writeChains.get(key) === tail) writeChains.delete(key);
    });
    return next;
  }

  async function appendRecord(runId, buildRecord, options = {}) {
    return enqueueWrite(runId, async () => {
      const targetDir = effectiveLedgerDir(runId, options?.context);
      const targetFile = ledgerPathFor(runId, options?.context);
      const state = await loadState(runId, options);
      const record = sanitizeRecord(buildRecord(state));
      await mkdir(targetDir, { recursive: true });
      const prefix = state.needsLeadingNewline ? '\n' : '';
      await appendFile(targetFile, `${prefix}${JSON.stringify(record)}\n`, 'utf8');
      state.needsLeadingNewline = false;
      state.inheritanceChecked = true;
      applyRecord(state, record);
      return record;
    });
  }

  async function recordSkillUnlocked({ runId, checkpointSourceRunId, skill, authorRole }) {
    return appendRecord(
      runId,
      () => ({
        type: 'skill_unlocked',
        skill,
        authorRole,
        recordedAt: new Date().toISOString(),
      }),
      { checkpointSourceRunId },
    );
  }

  function rememberTurnSnapshot(turnKey, text) {
    if (turnSnapshots.size >= MAX_CACHED_TURN_SNAPSHOTS && !turnSnapshots.has(turnKey)) {
      const oldest = turnSnapshots.keys().next().value;
      if (oldest !== undefined) turnSnapshots.delete(oldest);
    }
    turnSnapshots.set(turnKey, text);
  }

  function register(api) {
    api.registerTool(
      {
        name: 'security_record_fact',
        version: '1',
        description:
          'Record a verified or inferred security fact in the current Run fact ledger. Omit id when creating a new record so the system auto-assigns a unique ID; only pass id with update=true when intentionally updating an existing record. Verified facts require non-empty empirical evidence.',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description:
                'Optional fact ID. Omit when creating a new record (auto-assigned). Pass an existing ID with update=true only when explicitly updating that record.',
            },
            update: {
              type: 'boolean',
              description:
                'Set to true only when intentionally updating an existing fact with the given id (default false).',
            },
            category: {
              type: 'string',
              enum: ['target', 'mitigation', 'primitive', 'offset', 'asset', 'endpoint'],
              description: 'Fact category.',
            },
            summary: {
              type: 'string',
              description: 'Concise factual summary.',
            },
            evidence: {
              type: 'string',
              description:
                'Empirical evidence backing the fact. Must be a non-empty string when confidence is "verified".',
            },
            confidence: {
              type: 'string',
              enum: ['verified', 'inferred'],
              description:
                'Fact confidence. Allowed values: "verified" (requires non-empty evidence) or "inferred" (do NOT pass high/medium/low).',
            },
            author_role: {
              type: 'string',
              description: 'Optional author role label.',
            },
          },
          required: ['category', 'summary', 'confidence'],
          additionalProperties: false,
        },
        source: PLUGIN_SOURCE,
        effects: 'idempotent_write',
        supportsIdempotencyKey: true,
        supportsReconcile: false,
        concurrency: 'serial_per_run',
        timeoutMs: 5000,
      },
      {
        async invoke(input, context) {
          if (!isPlainObject(input)) {
            return errorObservation('INVALID_INPUT', 'Expected an object payload for security_record_fact.');
          }
          const category = input.category;
          if (!FACT_CATEGORIES.has(category)) {
            return errorObservation(
              'INVALID_INPUT',
              'category must be one of target, mitigation, primitive, offset, asset, endpoint.',
            );
          }
          const summary = nonEmptyTrimmed(input.summary);
          if (!summary) {
            return errorObservation('INVALID_INPUT', 'summary must be a non-empty string.');
          }
          const confidence = input.confidence;
          if (!FACT_CONFIDENCES.has(confidence)) {
            return errorObservation('INVALID_INPUT', 'confidence must be "verified" or "inferred".');
          }
          if (input.id !== undefined && !nonEmptyTrimmed(input.id)) {
            return errorObservation('INVALID_INPUT', 'id must be a non-empty string when provided.');
          }
          if (input.update !== undefined && typeof input.update !== 'boolean') {
            return errorObservation('INVALID_INPUT', 'update must be a boolean when provided.');
          }
          if (input.evidence !== undefined && typeof input.evidence !== 'string') {
            return errorObservation('INVALID_INPUT', 'evidence must be a string when provided.');
          }
          const evidence = typeof input.evidence === 'string' ? input.evidence.trim() : '';
          if (confidence === 'verified' && evidence.length === 0) {
            return errorObservation(
              'EVIDENCE_REQUIRED',
              'Verified facts require a non-empty evidence string.',
            );
          }

          const explicitId = nonEmptyTrimmed(input.id);
          const allowUpdate = input.update === true;
          const authorRole = resolveAuthorRole(input, context);
          let reassignedFrom;
          const record = await appendRecord(
            context.runId,
            (state) => {
              reassignedFrom = undefined;
              let id;
              if (!explicitId) {
                id = allocateNextFactId(state);
              } else if (state.facts.has(explicitId) && !allowUpdate) {
                id = allocateNextFactId(state);
                reassignedFrom = explicitId;
              } else {
                id = explicitId;
              }
              return {
                type: 'fact',
                id,
                category,
                summary,
                evidence,
                confidence,
                authorRole,
                recordedAt: new Date().toISOString(),
              };
            },
            { checkpointSourceRunId: context?.checkpointSourceRunId, context },
          );

          const responseData = reassignedFrom ? { ...record, reassignedFrom } : record;
          return {
            effect: 'applied',
            outcome: {
              status: 'success',
              content: [{ type: 'text', text: JSON.stringify(responseData) }],
              data: responseData,
            },
          };
        },
      },
    );

    api.registerTool(
      {
        name: 'security_record_hypothesis',
        version: '1',
        description:
          'Record or update a security hypothesis in the current Run ledger. Omit id when creating a new record so the system auto-assigns a unique ID; only pass id with update=true when intentionally updating an existing record. Status "verified" or "falsified" requires non-empty outcome and evidence.',
        inputSchema: {
          type: 'object',
          properties: {
            id: {
              type: 'string',
              description:
                'Optional hypothesis ID. Omit when creating a new record (auto-assigned). Pass an existing ID with update=true only when explicitly updating that record.',
            },
            update: {
              type: 'boolean',
              description:
                'Set to true only when intentionally updating an existing hypothesis with the given id (default false).',
            },
            title: {
              type: 'string',
              description: 'Short hypothesis title.',
            },
            transition: {
              type: 'string',
              description: 'State transition or attack step being tested.',
            },
            status: {
              type: 'string',
              enum: ['open', 'testing', 'verified', 'falsified'],
              description: 'Lifecycle status of the hypothesis. Allowed values: open, testing, verified, falsified.',
            },
            outcome: {
              type: 'string',
              description: 'Observed outcome. Required when status is "verified" or "falsified".',
            },
            evidence: {
              type: 'string',
              description: 'Empirical evidence. Required when status is "verified" or "falsified".',
            },
            author_role: {
              type: 'string',
              description: 'Optional author role label.',
            },
          },
          required: ['title', 'transition', 'status'],
          additionalProperties: false,
        },
        source: PLUGIN_SOURCE,
        effects: 'idempotent_write',
        supportsIdempotencyKey: true,
        supportsReconcile: false,
        concurrency: 'serial_per_run',
        timeoutMs: 5000,
      },
      {
        async invoke(input, context) {
          if (!isPlainObject(input)) {
            return errorObservation(
              'INVALID_INPUT',
              'Expected an object payload for security_record_hypothesis.',
            );
          }
          const title = nonEmptyTrimmed(input.title);
          if (!title) {
            return errorObservation('INVALID_INPUT', 'title must be a non-empty string.');
          }
          const transition = nonEmptyTrimmed(input.transition);
          if (!transition) {
            return errorObservation('INVALID_INPUT', 'transition must be a non-empty string.');
          }
          const status = input.status;
          if (!HYPOTHESIS_STATUSES.has(status)) {
            return errorObservation(
              'INVALID_INPUT',
              'status must be one of open, testing, verified, falsified.',
            );
          }
          if (input.id !== undefined && !nonEmptyTrimmed(input.id)) {
            return errorObservation('INVALID_INPUT', 'id must be a non-empty string when provided.');
          }
          if (input.update !== undefined && typeof input.update !== 'boolean') {
            return errorObservation('INVALID_INPUT', 'update must be a boolean when provided.');
          }
          if (input.outcome !== undefined && typeof input.outcome !== 'string') {
            return errorObservation('INVALID_INPUT', 'outcome must be a string when provided.');
          }
          if (input.evidence !== undefined && typeof input.evidence !== 'string') {
            return errorObservation('INVALID_INPUT', 'evidence must be a string when provided.');
          }

          const outcome = nonEmptyTrimmed(input.outcome);
          const evidence = nonEmptyTrimmed(input.evidence);
          if ((status === 'verified' || status === 'falsified') && (!outcome || !evidence)) {
            return errorObservation(
              'EVIDENCE_REQUIRED',
              `Hypotheses with status "${status}" require both non-empty outcome and non-empty evidence.`,
            );
          }

          const explicitId = nonEmptyTrimmed(input.id);
          const allowUpdate = input.update === true;
          const authorRole = resolveAuthorRole(input, context);
          let reassignedFrom;
          const record = await appendRecord(
            context.runId,
            (state) => {
              reassignedFrom = undefined;
              let id;
              if (!explicitId) {
                id = allocateNextHypothesisId(state);
              } else if (state.hypotheses.has(explicitId) && !allowUpdate) {
                id = allocateNextHypothesisId(state);
                reassignedFrom = explicitId;
              } else {
                id = explicitId;
              }
              return {
                type: 'hypothesis',
                id,
                title,
                transition,
                status,
                ...(outcome ? { outcome } : {}),
                ...(evidence ? { evidence } : {}),
                authorRole,
                recordedAt: new Date().toISOString(),
              };
            },
            { checkpointSourceRunId: context?.checkpointSourceRunId, context },
          );

          const responseData = reassignedFrom ? { ...record, reassignedFrom } : record;
          return {
            effect: 'applied',
            outcome: {
              status: 'success',
              content: [{ type: 'text', text: JSON.stringify(responseData) }],
              data: responseData,
            },
          };
        },
      },
    );

    api.registerTool(
      {
        name: 'security_query_ledger',
        version: '1',
        description:
          'Query the current Run security fact ledger, optionally filtering by category, hypothesis status, or keyword.',
        inputSchema: {
          type: 'object',
          properties: {
            category: {
              type: 'string',
              enum: ['target', 'mitigation', 'primitive', 'offset', 'asset', 'endpoint'],
              description: 'Optional fact category filter.',
            },
            status: {
              type: 'string',
              enum: ['open', 'testing', 'verified', 'falsified'],
              description: 'Optional hypothesis status filter.',
            },
            keyword: {
              type: 'string',
              description: 'Optional case-insensitive substring filter.',
            },
          },
          additionalProperties: false,
        },
        source: PLUGIN_SOURCE,
        effects: 'read',
        supportsIdempotencyKey: true,
        supportsReconcile: false,
        concurrency: 'parallel',
        timeoutMs: 5000,
      },
      {
        async invoke(input, context) {
          const payload = input === undefined || input === null ? {} : input;
          if (!isPlainObject(payload)) {
            return errorObservation('INVALID_INPUT', 'Expected an object payload for security_query_ledger.');
          }
          if (payload.category !== undefined && !FACT_CATEGORIES.has(payload.category)) {
            return errorObservation(
              'INVALID_INPUT',
              'category must be one of target, mitigation, primitive, offset, asset, endpoint.',
            );
          }
          if (payload.status !== undefined && !HYPOTHESIS_STATUSES.has(payload.status)) {
            return errorObservation(
              'INVALID_INPUT',
              'status must be one of open, testing, verified, falsified.',
            );
          }
          if (payload.keyword !== undefined && typeof payload.keyword !== 'string') {
            return errorObservation('INVALID_INPUT', 'keyword must be a string when provided.');
          }

          const state = await loadState(context.runId, {
            checkpointSourceRunId: context?.checkpointSourceRunId,
            context,
          });
          const category = payload.category;
          const status = payload.status;
          const keyword = payload.keyword ? payload.keyword.trim().toLowerCase() : '';

          const matchesKeyword = (fields) =>
            !keyword ||
            fields.some((field) =>
              String(field ?? '')
                .toLowerCase()
                .includes(keyword),
            );

          const includeFacts = category !== undefined || status === undefined;
          const includeHypotheses = status !== undefined || category === undefined;
          const includeSkills = category === undefined && status === undefined;

          const facts = includeFacts
            ? [...state.facts.values()].filter(
                (fact) =>
                  (category === undefined || fact.category === category) &&
                  matchesKeyword([
                    fact.id,
                    fact.category,
                    fact.summary,
                    fact.evidence,
                    fact.confidence,
                    fact.authorRole,
                  ]),
              )
            : [];

          const hypotheses = includeHypotheses
            ? [...state.hypotheses.values()].filter(
                (hyp) =>
                  (status === undefined || hyp.status === status) &&
                  matchesKeyword([
                    hyp.id,
                    hyp.title,
                    hyp.transition,
                    hyp.status,
                    hyp.outcome,
                    hyp.evidence,
                    hyp.authorRole,
                  ]),
              )
            : [];

          const unlockedSkills = includeSkills
            ? [...state.unlockedSkills.values()].filter((item) =>
                matchesKeyword([item.skill, item.authorRole]),
              )
            : [];

          const result = {
            runId: context.runId,
            facts,
            hypotheses,
            unlockedSkills,
            counts: {
              facts: facts.length,
              hypotheses: hypotheses.length,
              unlockedSkills: unlockedSkills.length,
            },
          };

          return {
            effect: 'none',
            outcome: {
              status: 'success',
              content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
              data: result,
            },
          };
        },
      },
    );

    api.registerContextProvider(
      {
        id: 'security:fact-ledger',
        version: '1',
        phase: 'extensions',
        priority: 20,
        required: false,
        timeoutMs: 2000,
        async collect(input) {
          const empty = {
            providerId: 'security:fact-ledger',
            version: '1',
            prompt: [],
            background: [],
            tools: [],
            relevantTurnIds: [],
          };
          if (disposed) return empty;

          const turnKey = `${input.runId}:${input.agentSessionId}:${input.turnId}`;
          const activeBlock = findActiveTurnBlock(input);
          let rendered;

          if (activeBlock) {
            if (turnSnapshots.has(turnKey)) {
              rendered = turnSnapshots.get(turnKey);
            } else {
              // Preserve the active turn's continuation prefix after a mid-turn Host restart.
              rendered = extractLedgerFromContinuationBlock(activeBlock, input?.state?.surface);
              rememberTurnSnapshot(turnKey, rendered);
            }
          } else {
            const state = await loadState(input.runId, {
              checkpointSourceRunId: input?.checkpointSourceRunId ?? input?.config?.checkpoint?.sourceRunId,
              context: input,
            });
            rendered = renderLedgerXml(state, maxBytes);
            rememberTurnSnapshot(turnKey, rendered);
          }

          if (!rendered) return empty;

          return {
            ...empty,
            background: [
              {
                id: 'security:fact-ledger',
                source: 'security:fact-ledger',
                priority: 20,
                required: false,
                text: rendered,
              },
            ],
          };
        },
      },
      { scope: { kind: 'global' } },
    );
  }

  async function dispose() {
    disposed = true;
    await Promise.allSettled([...writeChains.values(), ...pendingLoads.values()]);
    writeChains.clear();
    pendingLoads.clear();
    states.clear();
    turnSnapshots.clear();
  }

  return {
    register,
    loadState,
    recordSkillUnlocked,
    ledgerPathFor,
    dispose,
  };
}
