import { lstat, mkdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { checkFile, fail, safeSegment } from './board.mjs';

export const DEFAULT_WIKI_RAW_DIR = '.saturn-wiki/raw/ctf';

const FLAG_PATTERNS = [
  /\b(?:[a-z0-9_-]*flag|ctf|[a-z0-9]{1,12}ctf|htb|thm|picoctf|hitcon|ciscn|qwb|xctf|rwctf|dasctf|d3ctf|wdb|datacon|saturn)\{[^{}\r\n]{1,256}\}/giu,
  /\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"'<>]{4,160}\}/gu,
];

const PEM_KEY_BLOCK_PATTERN =
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu;
const PEM_KEY_HEADER_PATTERN = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu;

const TOKEN_PATTERNS = [
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gu,
  /\bAIza[A-Za-z0-9_-]{35}\b/gu,
  /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/gu,
  /\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/gu,
  /\b(?:Bearer|Token)[ \t]+[A-Za-z0-9._~+/=-]{8,}/giu,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/gu,
];

const INLINE_CREDENTIAL_PATTERN =
  /\b(api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|secret[_-]?key|aws_secret_access_key|AZURE_CLIENT_SECRET|GOOGLE_API_KEY|Cookie|Authorization)([ \t]*[:=][ \t]*)(["']?)[A-Za-z0-9._~+/;=%-]{8,}\3/giu;

const IPV4_PORT_PATTERN = /\b((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})\b/gu;
const NC_IPV4_PORT_PATTERN = /\b(nc|ncat)[ \t]+((?:\d{1,3}\.){3}\d{1,3})[ \t]+(\d{1,5})\b/giu;
const IPV6_PORT_PATTERN = /\[([0-9a-fA-F:]+)\]:(\d{1,5})\b/gu;

function isValidIpv4(ip) {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    const n = Number(part);
    return Number.isInteger(n) && n >= 0 && n <= 255;
  });
}

function isValidPort(portText) {
  const port = Number(portText);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function validateDirSegment(segment) {
  if (
    typeof segment !== 'string' ||
    !segment ||
    segment.length > 180 ||
    segment === '.' ||
    segment === '..' ||
    segment === '.git' ||
    segment === '.saturn' ||
    /^\.env(?:\.|$)/iu.test(segment) ||
    /[<>:"/\\|?*\u0000-\u001f]/u.test(segment) ||
    /[. ]$/u.test(segment) ||
    /^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)/iu.test(segment)
  ) {
    throw fail('INVALID_PATH', 'wiki_raw_dir must stay within the workspace and use portable directory names.');
  }
  return segment;
}

export function normalizeWikiRawDir(rawDir = DEFAULT_WIKI_RAW_DIR) {
  if (typeof rawDir !== 'string' || /[\0\r\n]/u.test(rawDir)) {
    throw fail('INVALID_PATH', 'Invalid wiki_raw_dir configuration.');
  }
  const trimmed = rawDir.trim().replaceAll('\\', '/').replace(/\/+$/u, '');
  if (!trimmed || trimmed.startsWith('/') || /^[a-zA-Z]:/u.test(trimmed)) {
    throw fail('INVALID_PATH', 'wiki_raw_dir must be a workspace-relative path.');
  }
  const segments = trimmed.split('/');
  if (segments.length === 0 || segments.some((seg) => !seg)) {
    throw fail('INVALID_PATH', 'wiki_raw_dir must not contain empty path segments.');
  }
  for (const segment of segments) {
    validateDirSegment(segment);
  }
  return {
    normalized: segments.join('/'),
    segments,
  };
}

export function resolveEventSegment(explicitEvent, boardTitle, fallbackDate) {
  if (explicitEvent !== undefined) {
    if (typeof explicitEvent !== 'string' || /[\\/:]/u.test(explicitEvent)) {
      throw fail('INVALID_PATH', 'Event name must be a single portable directory name.');
    }
    return safeSegment(explicitEvent.trim());
  }
  const rawTitle = typeof boardTitle === 'string' ? boardTitle.trim() : '';
  const cleaned = rawTitle
    .replace(/[<>:"/\\|?*\u0000-\u001f]+/gu, '-')
    .replace(/\s+/gu, '-')
    .replace(/-+/gu, '-')
    .replace(/^[.\-]+|[.\-]+$/gu, '')
    .slice(0, 80);
  if (cleaned && cleaned.toLowerCase() !== 'saturn') {
    try {
      return safeSegment(cleaned);
    } catch {
      // Fall back to date when sanitized board title is reserved/unportable.
    }
  }
  return safeSegment(fallbackDate);
}

export function normalizeChallengeLookup(rawChallenge) {
  if (typeof rawChallenge !== 'string' || /[\0\r\n]/u.test(rawChallenge)) {
    throw fail('INVALID_PATH', 'Expected a valid challenge ID or workSubpath.');
  }
  const trimmed = rawChallenge.trim().replaceAll('\\', '/').replace(/\/+$/u, '');
  if (!trimmed || trimmed.startsWith('/') || /^[a-zA-Z]:/u.test(trimmed)) {
    throw fail('INVALID_PATH', 'Expected a valid challenge ID or workSubpath.');
  }
  const parts = trimmed.split('/');
  if (parts.some((part) => !part || part === '.' || part === '..')) {
    throw fail('INVALID_PATH', 'Challenge identifier must not escape the workspace.');
  }
  for (const part of parts) {
    safeSegment(part);
  }
  return trimmed;
}

export function sanitizeWriteupText(rawText, hostRedact) {
  const input = typeof rawText === 'string' ? rawText : String(rawText ?? '');
  const beforeHostCount = (input.match(/\[REDACTED\]/gu) ?? []).length;
  let text = typeof hostRedact === 'function' ? String(hostRedact(input) ?? input) : input;
  const afterHostCount = (text.match(/\[REDACTED\]/gu) ?? []).length;
  let tokens = Math.max(0, afterHostCount - beforeHostCount);
  let flags = 0;
  let endpoints = 0;

  text = text.replace(PEM_KEY_BLOCK_PATTERN, () => {
    tokens += 1;
    return '[REDACTED_TOKEN]';
  });
  text = text.replace(PEM_KEY_HEADER_PATTERN, () => {
    tokens += 1;
    return '[REDACTED_TOKEN]';
  });

  for (const pattern of FLAG_PATTERNS) {
    text = text.replace(pattern, () => {
      flags += 1;
      return '[REDACTED_FLAG]';
    });
  }

  for (const pattern of TOKEN_PATTERNS) {
    text = text.replace(pattern, () => {
      tokens += 1;
      return '[REDACTED_TOKEN]';
    });
  }

  text = text.replace(INLINE_CREDENTIAL_PATTERN, (_match, key, sep) => {
    tokens += 1;
    return `${key}${sep}[REDACTED_TOKEN]`;
  });

  text = text.replace(NC_IPV4_PORT_PATTERN, (full, cmd, ip, port) => {
    if (!isValidIpv4(ip) || !isValidPort(port)) return full;
    endpoints += 1;
    return `${cmd} [REDACTED_ENDPOINT]`;
  });

  text = text.replace(IPV4_PORT_PATTERN, (full, ip, port) => {
    if (!isValidIpv4(ip) || !isValidPort(port)) return full;
    endpoints += 1;
    return '[REDACTED_ENDPOINT]';
  });

  text = text.replace(IPV6_PORT_PATTERN, (full, host, port) => {
    if (!host.includes(':') || !isValidPort(port)) return full;
    endpoints += 1;
    return '[REDACTED_ENDPOINT]';
  });

  return {
    text,
    redactionCount: flags + tokens + endpoints,
    redactionsByKind: { flags, tokens, endpoints },
  };
}

function singleLine(text) {
  return String(text ?? '')
    .replace(/[\r\n]+/gu, ' ')
    .replace(/\s+/gu, ' ')
    .trim();
}

function yamlScalar(value) {
  return JSON.stringify(String(value ?? ''));
}

export function renderWriteupMarkdown({
  challenge,
  event,
  summary,
  facts = [],
  hypotheses = [],
  exportedAt,
  redact,
}) {
  const totals = { flags: 0, tokens: 0, endpoints: 0 };
  const clean = (value) => {
    const result = sanitizeWriteupText(value, redact);
    totals.flags += result.redactionsByKind.flags;
    totals.tokens += result.redactionsByKind.tokens;
    totals.endpoints += result.redactionsByKind.endpoints;
    return result.text;
  };

  const exportedDate = exportedAt.slice(0, 10);
  const safeTitle = singleLine(clean(challenge.title || challenge.id));
  const safeEvent = singleLine(clean(event));
  const safeCategory = singleLine(clean(challenge.category || 'Uncategorized'));
  const safeSummary = summary ? clean(summary).trim() : '';

  const verifiedFacts = [];
  const inferredFacts = [];
  for (const fact of facts) {
    const summaryText = singleLine(clean(fact.summary));
    const evidenceText = singleLine(clean(fact.evidence));
    const line = `- [${fact.id}] (${fact.category}, ${fact.confidence}) ${summaryText}${
      evidenceText ? ` | evidence: ${evidenceText}` : ''
    }`;
    if (fact.confidence === 'verified') verifiedFacts.push(line);
    else inferredFacts.push(line);
  }

  const falsifiedHypotheses = [];
  const activeOrVerifiedHypotheses = [];
  for (const hyp of hypotheses) {
    const titleText = singleLine(clean(hyp.title));
    const transitionText = singleLine(clean(hyp.transition));
    const outcomeText = hyp.outcome ? singleLine(clean(hyp.outcome)) : '';
    const evidenceText = hyp.evidence ? singleLine(clean(hyp.evidence)) : '';
    const parts = [`- [${hyp.id}] (${hyp.status}) ${titleText}`];
    if (transitionText) parts.push(`path: ${transitionText}`);
    if (outcomeText) parts.push(`outcome: ${outcomeText}`);
    if (evidenceText) parts.push(`evidence: ${evidenceText}`);
    const line = parts.join(' | ');
    if (hyp.status === 'falsified') falsifiedHypotheses.push(line);
    else activeOrVerifiedHypotheses.push(line);
  }

  const lines = [
    '---',
    `date: ${exportedDate}`,
    `exported_at: ${yamlScalar(exportedAt)}`,
    `event: ${yamlScalar(safeEvent)}`,
    `challenge_id: ${yamlScalar(challenge.id)}`,
    `title: ${yamlScalar(safeTitle)}`,
    `category: ${yamlScalar(safeCategory)}`,
    `status: ${yamlScalar(challenge.status || 'queued')}`,
    ...(challenge.points !== undefined ? [`points: ${challenge.points}`] : []),
    ...(challenge.elapsedMs !== undefined ? [`elapsed_ms: ${challenge.elapsedMs}`] : []),
    'source_type: "ctf-writeup"',
    '---',
    '',
    `# ${safeTitle} (${challenge.id})`,
    '',
    `- Event: ${safeEvent}`,
    `- Category: ${safeCategory}`,
    `- Status: ${challenge.status || 'queued'}`,
    ...(challenge.points !== undefined ? [`- Points: ${challenge.points}`] : []),
    ...(challenge.elapsedMs !== undefined ? [`- ElapsedMs: ${challenge.elapsedMs}`] : []),
    `- ExportedAt: ${exportedAt}`,
    '',
  ];

  if (safeSummary) {
    lines.push('## Methodology Summary', '', safeSummary, '');
  }

  lines.push('## Verified Facts', '');
  if (verifiedFacts.length > 0) lines.push(...verifiedFacts, '');
  else lines.push('- (none recorded)', '');

  if (inferredFacts.length > 0) {
    lines.push('## Inferred Facts', '', ...inferredFacts, '');
  }

  lines.push('## Falsified Hypotheses & Pitfalls', '');
  if (falsifiedHypotheses.length > 0) lines.push(...falsifiedHypotheses, '');
  else lines.push('- (none recorded)', '');

  if (activeOrVerifiedHypotheses.length > 0) {
    lines.push('## Verified & Open Hypotheses', '', ...activeOrVerifiedHypotheses, '');
  }

  const redactionCount = totals.flags + totals.tokens + totals.endpoints;
  return {
    markdown: `${lines.join('\n').trimEnd()}\n`,
    exportedEntries: {
      facts: facts.length,
      verifiedFacts: verifiedFacts.length,
      hypotheses: hypotheses.length,
      falsifiedHypotheses: falsifiedHypotheses.length,
      total: facts.length + hypotheses.length,
    },
    redactionCount,
    redactionsByKind: totals,
  };
}

export async function resolveContainedOutputPath(workspaceRoot, wikiRawDir, eventSegment, fileSegment) {
  const realRoot = await realpath(workspaceRoot);
  const { segments } = normalizeWikiRawDir(wikiRawDir);
  const safeEvent = safeSegment(eventSegment);
  const safeFile = safeSegment(fileSegment);

  let current = realRoot;
  for (const segment of [...segments, safeEvent]) {
    current = path.join(current, segment);
    const info = await lstat(current).catch((error) => {
      if (error?.code !== 'ENOENT') throw error;
      return undefined;
    });
    if (!info) {
      await mkdir(current);
    } else if (info.isSymbolicLink() || !info.isDirectory()) {
      throw fail('INVALID_PATH', 'Writeup directory must be a real directory inside workspace root.');
    }
    const resolvedDir = await realpath(current);
    const rel = path.relative(realRoot, resolvedDir);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw fail('INVALID_PATH', 'Writeup directory escapes workspace root.');
    }
  }

  const filename = `${safeFile}.md`;
  const absolutePath = path.join(current, filename);
  await checkFile(absolutePath);
  const relativePath = [...segments, safeEvent, filename].join('/');
  return { absolutePath, relativePath };
}
