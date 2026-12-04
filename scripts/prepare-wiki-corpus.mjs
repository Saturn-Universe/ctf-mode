#!/usr/bin/env node
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SKIP_DIRS = new Set([
  '.git',
  '.github',
  '.saturn',
  '.saturn-wiki',
  '.vscode',
  '.idea',
  'node_modules',
  '__pycache__',
  '.venv',
  'venv',
  'dist',
  'build',
  'target',
  'vendor',
  '.cache',
  'images',
  'img',
  'assets',
  'screenshots',
  'media',
  'fonts',
]);

const SKIP_FILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'cargo.lock',
  'poetry.lock',
  'composer.lock',
  'go.sum',
  'gemfile.lock',
  'npm-shrinkwrap.json',
  '.ds_store',
  'thumbs.db',
  'license',
  'license.md',
  'license.txt',
  'code_of_conduct.md',
  'contributing.md',
  'security.md',
]);

const BINARY_EXTENSIONS = new Set([
  '.exe', '.dll', '.so', '.dylib', '.o', '.obj', '.a', '.lib', '.bin', '.elf', '.macho',
  '.class', '.jar', '.war', '.ear', '.pyc', '.pyo', '.wasm', '.apk', '.ipa', '.dex',
  '.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.zst', '.lz4', '.cpio',
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.bmp', '.ico', '.svg', '.tiff', '.psd',
  '.mp3', '.mp4', '.wav', '.avi', '.mkv', '.mov', '.flac', '.ogg', '.webm',
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.pcap', '.pcapng', '.cap', '.dmp', '.vmem', '.raw', '.img', '.iso', '.rom', '.trx', '.ubi', '.squashfs',
  '.sqlite', '.sqlite3', '.db', '.mdb', '.woff', '.woff2', '.ttf', '.otf', '.eot',
]);

const TEXT_EXTENSIONS = new Set([
  '.md', '.markdown', '.txt', '.rst', '.adoc',
  '.yml', '.yaml', '.json', '.toml', '.ini', '.conf', '.cfg', '.xml', '.properties',
  '.py', '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx',
  '.sh', '.bash', '.zsh', '.ps1', '.bat',
  '.c', '.h', '.cc', '.cpp', '.hpp', '.rs', '.go', '.java', '.kt', '.scala',
  '.php', '.rb', '.pl', '.lua', '.sol', '.cs', '.swift', '.asm', '.s',
  '.sql', '.html', '.htm', '.css', '.http', '.req', '.dockerfile',
]);

const WRITEUP_OR_SOLVE_RE =
  /(?:^|[/\\])(?:writeup|wp|solution|solutions|solve|solver|exp|exploit|poc|payload|walkthrough)(?:[._-].*)?$/i;

const CTF_CATEGORY_DIRS = new Set([
  'pwn', 'reverse', 'rev', 'web', 'crypto', 'forensics', 'misc', 'ppc',
  'blockchain', 'blockchains', 'ai', 'ml', 'ai-ml', 'hardware', 'mobile', 'osint', 'cloud',
]);

const CTF_SCAFFOLD_SEGMENTS = new Set([
  'lib', 'libs', 'wrappers', 'wrapper', 'framework', 'test', 'tests',
  'broadcast', 'out', 'artifacts', 'cache', 'typechain', 'typechain-types',
]);

const CTF_INNER_SUBDIRS = new Set([
  'solution', 'solutions', 'solve', 'writeup', 'writeups', 'challenge', 'challenges',
  'src', 'script', 'scripts', 'dist', 'attachments', 'files', 'server', 'app', 'deploy', 'exploit',
]);

const SECRET_RULES = [
  {
    name: 'pem-private-key',
    regex: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu,
    replace: '<REDACTED_PRIVATE_KEY>',
  },
  {
    name: 'pem-private-key-header',
    regex: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/gu,
    replace: '<REDACTED_PRIVATE_KEY_HEADER>',
  },
  {
    name: 'aws-key',
    regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/gu,
    replace: '<REDACTED_AWS_KEY>',
  },
  {
    name: 'google-api-key',
    regex: /\bAIza[A-Za-z0-9_-]{35}\b/gu,
    replace: '<REDACTED_GOOGLE_API_KEY>',
  },
  {
    name: 'github-token',
    regex: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/gu,
    replace: '<REDACTED_GITHUB_TOKEN>',
  },
  {
    name: 'api-or-slack-token',
    regex: /\b(?:sk-(?:proj-)?[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{12,})\b/gu,
    replace: '<REDACTED_API_TOKEN>',
  },
  {
    name: 'bearer-token',
    regex: /\b[Bb][Ee][Aa][Rr][Ee][Rr][ \t]+[A-Za-z0-9._~+/=-]{8,}/gu,
    replace: 'Bearer <REDACTED_TOKEN>',
  },
  {
    name: 'cloud-secret-assignment',
    regex: /\b(aws_secret_access_key|AZURE_CLIENT_SECRET|GOOGLE_API_KEY)([ \t]*[:=][ \t]*["']?)[A-Za-z0-9_+/-]{20,}={0,2}/gu,
    replace: '$1$2<REDACTED_SECRET>',
  },
  {
    name: 'jwt',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}\b/gu,
    replace: '<REDACTED_JWT>',
  },
  {
    name: 'ctf-flag-common',
    regex: /\b(?:flag|ctf|[a-z0-9]{1,12}ctf|datacon|saturn)\{[^{}\r\n]{1,256}\}/giu,
    replace: '<REDACTED_FLAG>',
  },
  {
    name: 'ctf-flag-uppercase',
    regex: /\b[A-Z][A-Z0-9_-]{1,23}\{[^\s{};"'<>]{4,160}\}/gu,
    replace: '<REDACTED_FLAG>',
  },
  {
    name: 'rfc1918-endpoint',
    regex: /\b(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}:\d{1,5}\b/gu,
    replace: '<REDACTED_INTERNAL_ENDPOINT>',
  },
];

export function slugify(input, maxLen = 72) {
  const cleaned = String(input ?? '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/gu, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .replace(/-{2,}/gu, '-');
  if (!cleaned) return 'item';
  return cleaned.slice(0, maxLen).replace(/-+$/gu, '') || 'item';
}

export function sanitizeCorpusText(text, options = {}) {
  const counts = {};
  let out = String(text ?? '').replace(/\r\n?/gu, '\n').replace(/\u0000/gu, '');
  for (const rule of SECRET_RULES) {
    if (rule.name === 'rfc1918-endpoint' && options.keepInternalIps) continue;
    let hits = 0;
    out = out.replace(rule.regex, (...args) => {
      hits += 1;
      if (rule.name === 'cloud-secret-assignment') {
        return `${args[1]}${args[2]}<REDACTED_SECRET>`;
      }
      return rule.replace;
    });
    if (hits > 0) counts[rule.name] = (counts[rule.name] ?? 0) + hits;
  }
  return { text: out, redactions: counts };
}

export function extractCves(text) {
  const found = new Set();
  for (const match of String(text ?? '').matchAll(/\bCVE-(\d{4})-(\d{4,7})\b/giu)) {
    found.add(`cve-${match[1]}-${match[2]}`);
  }
  return [...found].sort();
}

export function orderCvesByPriority(primaryCves, secondaryCves = []) {
  const seen = new Set();
  const ordered = [];
  for (const c of [...primaryCves, ...secondaryCves]) {
    if (!seen.has(c)) {
      seen.add(c);
      ordered.push(c);
    }
  }
  return ordered;
}

export function extractYears(text) {
  const years = [];
  for (const match of String(text ?? '').matchAll(/\b(199\d|20[0-3]\d)\b/gu)) {
    years.push(Number(match[1]));
  }
  return years;
}

function sha256(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function isLikelyTextFilename(filename) {
  const base = path.basename(filename).toLowerCase();
  if (SKIP_FILES.has(base)) return false;
  if (base === 'dockerfile' || base === 'makefile' || base.startsWith('readme')) return true;
  const ext = path.extname(base);
  if (BINARY_EXTENSIONS.has(ext)) return false;
  if (TEXT_EXTENSIONS.has(ext)) return true;
  return ext === '' && WRITEUP_OR_SOLVE_RE.test(base);
}

async function readSafeText(filePath, maxBytes) {
  const stat = await fs.stat(filePath);
  if (!stat.isFile() || stat.size === 0) return { ok: false, reason: 'empty' };
  const readLen = Math.min(stat.size, maxBytes);
  const fh = await fs.open(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(readLen);
    const { bytesRead } = await fh.read(buf, 0, readLen, 0);
    const slice = buf.subarray(0, bytesRead);
    if (slice.includes(0)) return { ok: false, reason: 'binary-nul' };
    let text;
    try {
      text = new TextDecoder('utf-8', { fatal: true }).decode(slice);
    } catch {
      return { ok: false, reason: 'non-utf8' };
    }
    const truncated = stat.size > maxBytes;
    if (truncated) {
      text = `${text}\n\n[... truncated at ${maxBytes} of ${stat.size} bytes ...]`;
    }
    return { ok: true, text, bytes: stat.size, truncated };
  } finally {
    await fh.close();
  }
}

async function walkFiles(rootDir, maxDepth = 8) {
  const results = [];
  async function visit(dir, depth) {
    if (depth > maxDepth) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name.toLowerCase())) continue;
        await visit(full, depth + 1);
      } else if (entry.isFile()) {
        results.push(full);
      }
    }
  }
  await visit(rootDir, 0);
  return results;
}

export async function detectProfile(sourceDir) {
  const dirName = path.basename(sourceDir).toLowerCase();
  let topEntries = [];
  try {
    topEntries = await fs.readdir(sourceDir, { withFileTypes: true });
  } catch {
    return 'guide';
  }
  const names = new Set(topEntries.map((e) => e.name.toLowerCase()));
  if (names.has('files_exploits.csv') || dirName.includes('exploitdb')) return 'exploitdb';
  if ((names.has('advisories') && names.has('pocs')) || dirName.includes('security-research')) return 'google-sec';
  if ((names.has('http') && names.has('network')) || dirName.includes('nuclei')) return 'nuclei';
  if (names.has('environments.toml') || (names.has('base') && names.has('spring')) || dirName.includes('vulhub')) {
    return 'vulhub';
  }

  const sample = (await walkFiles(sourceDir, 3)).slice(0, 80);
  let yamlTemplates = 0;
  let composeCount = 0;
  let ctfSignals = 0;
  for (const file of sample) {
    const base = path.basename(file).toLowerCase();
    const rel = path.relative(sourceDir, file).replaceAll('\\', '/').toLowerCase();
    if (base === 'docker-compose.yml' || base === 'docker-compose.yaml') composeCount += 1;
    if (base.endsWith('.yaml') || base.endsWith('.yml')) {
      if (/cve-\d{4}-\d+/i.test(base)) yamlTemplates += 1;
    }
    if (/(?:^|\/)(?:pwn|crypto|rev|reverse|web|misc|forensics)\//i.test(rel) || base === 'challenge.yml' || /writeup|solve/i.test(base)) {
      ctfSignals += 1;
    }
  }
  if (yamlTemplates >= 1) return 'nuclei';
  if (composeCount >= 1 && ctfSignals < composeCount) return 'vulhub';
  if (ctfSignals >= 1 || dirName.includes('ctf')) return 'ctf';
  return 'guide';
}

function fenceLang(filePath) {
  const ext = path.extname(filePath).toLowerCase().slice(1);
  const map = {
    py: 'python', js: 'javascript', mjs: 'javascript', ts: 'typescript',
    yml: 'yaml', yaml: 'yaml', sh: 'bash', rb: 'ruby', php: 'php',
    go: 'go', rs: 'rust', java: 'java', c: 'c', cpp: 'cpp', h: 'c',
    json: 'json', xml: 'xml', sql: 'sql', html: 'html', http: 'http',
    md: 'markdown',
  };
  return map[ext] ?? '';
}

function parseNucleiMetadata(yamlText) {
  const grab = (key) => {
    const m = new RegExp(`^\\s*${key}:\\s*(.+)$`, 'mi').exec(yamlText);
    return m ? m[1].trim().replace(/^["']|["']$/gu, '') : '';
  };
  const id = grab('id');
  const name = grab('name');
  const severity = grab('severity');
  const tags = grab('tags');
  const cwe = grab('cwe-id');
  const cveField = grab('cve-id');
  const descBlock = /^\s*description:\s*\|\s*\n((?:\s{4,}.*\n?)+)/mi.exec(yamlText);
  const description = descBlock
    ? descBlock[1].split('\n').map((l) => l.trim()).filter(Boolean).join(' ')
    : grab('description');
  return { id, name, severity, tags, cwe, cveField, description };
}

function parseCsvRow(line) {
  const fields = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      fields.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  fields.push(cur);
  return fields;
}

function yearPasses(candidates, sinceYear) {
  if (!sinceYear) return true;
  const valid = candidates.filter((y) => Number.isFinite(y) && y >= 1995 && y <= 2035);
  if (valid.length === 0) return true;
  return Math.max(...valid) >= sinceYear;
}

function renderDocument({ title, profile, sourceLabel, sourceRel, trust, cves, tags, sections, maxDocBytes }) {
  const header = [
    `# ${title}`,
    '',
    `- **Profile**: \`${profile}\``,
    `- **Source**: \`${sourceLabel}/${sourceRel}\``,
    `- **Trust Tier**: \`${trust}\``,
    ...(cves.length ? [`- **CVEs**: ${cves.map((c) => `\`${c.toUpperCase()}\``).join(', ')}`] : []),
    ...(tags.length ? [`- **Hints**: ${tags.map((t) => `\`${t}\``).join(', ')}`] : []),
    '',
  ].join('\n');

  let body = header;
  let used = Buffer.byteLength(body, 'utf8');
  for (const sec of sections) {
    const chunk = `## ${sec.heading}\n\n${sec.content.trim()}\n\n`;
    const chunkBytes = Buffer.byteLength(chunk, 'utf8');
    if (used + chunkBytes > maxDocBytes) {
      const remaining = Math.max(0, maxDocBytes - used - 128);
      if (remaining > 512) {
        const sliced = Buffer.from(chunk, 'utf8').subarray(0, remaining).toString('utf8');
        body += `${sliced}\n\n[... document truncated at ${maxDocBytes} bytes ...]\n`;
      }
      break;
    }
    body += chunk;
    used += chunkBytes;
  }
  return `${body.trimEnd()}\n`;
}

async function collectVulhub(sourceDir, opts, stats) {
  const docs = [];
  const files = await walkFiles(sourceDir, 5);
  const byDir = new Map();
  for (const file of files) {
    const dir = path.dirname(file);
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(file);
  }
  for (const [dir, dirFiles] of byDir) {
    if (dir === sourceDir) continue;
    const relDir = path.relative(sourceDir, dir).replaceAll('\\', '/');
    const parts = relDir.split('/').filter(Boolean);
    if (parts[0]?.toLowerCase() === 'base') {
      stats.skipped.binaryOrIgnored += dirFiles.length;
      continue;
    }
    const names = dirFiles.map((f) => path.basename(f).toLowerCase());
    const hasReadme = names.some((n) => n === 'readme.md' || n === 'readme.zh-cn.md');
    const hasCompose = names.some((n) => n === 'docker-compose.yml' || n === 'docker-compose.yaml');
    if (!hasReadme && !hasCompose) continue;

    const cvesFromPath = extractCves(relDir);
    const yearsFromPath = extractYears(relDir);
    if (!yearPasses(yearsFromPath, opts.sinceYear)) {
      stats.skipped.filteredYear += 1;
      continue;
    }

    const product = slugify(parts[0] ?? 'vulhub', 36);
    const vulnSlug = slugify(parts.slice(1).join('-') || parts[0], 56);
    const hasZhReadme = names.includes('readme.zh-cn.md');
    const filteredFiles = dirFiles.filter((f) => {
      const n = path.basename(f).toLowerCase();
      // Prefer single primary README (zh-cn when present) to halve raw tokens and keep language uniform.
      if (hasZhReadme && n === 'readme.md') return false;
      return true;
    });
    const ordered = [...filteredFiles].sort((a, b) => {
      const rank = (f) => {
        const n = path.basename(f).toLowerCase();
        if (n === 'readme.zh-cn.md') return 0;
        if (n === 'readme.md') return 1;
        if (n === 'docker-compose.yml' || n === 'docker-compose.yaml') return 2;
        return 3;
      };
      return rank(a) - rank(b) || a.localeCompare(b);
    });

    const sections = [];
    const bodyCves = new Set();
    let substantiveChars = 0;
    for (const file of ordered) {
      if (!isLikelyTextFilename(file)) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      const res = await readSafeText(file, opts.maxFileBytes);
      if (!res.ok) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      for (const cve of extractCves(res.text)) bodyCves.add(cve);
      const base = path.basename(file);
      const lang = fenceLang(file);
      const isMd = base.toLowerCase().endsWith('.md');
      substantiveChars += res.text.trim().length;
      sections.push({
        heading: base,
        content: isMd ? res.text : `\`\`\`${lang}\n${res.text}\n\`\`\``,
      });
    }
    if (sections.length === 0) continue;
    if (substantiveChars < 280 && !hasCompose) {
      stats.skipped.tooShort += 1;
      continue;
    }

    const cves = orderCvesByPriority(cvesFromPath, [...bodyCves].sort());
    const docSlug = slugify(`${product}--${vulnSlug}`, 72);
    const entities =
      opts.shardBy === 'component'
        ? [...new Set([product, ...cves.slice(0, 3)])]
        : cves.length > 0
          ? [cves[0]]
          : [docSlug];

    docs.push({
      outRel: `raw/${opts.trust}/vulhub/${docSlug}.md`,
      trust: opts.trust,
      entities,
      markdown: renderDocument({
        title: `${parts.join(' / ')}`,
        profile: 'vulhub',
        sourceLabel: opts.label,
        sourceRel: relDir,
        trust: opts.trust,
        cves,
        tags: ['cve', product],
        sections,
        maxDocBytes: opts.maxDocBytes,
      }),
    });
  }
  return docs;
}

async function collectNuclei(sourceDir, opts, stats) {
  const docs = [];
  const files = await walkFiles(sourceDir, 6);
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (ext !== '.yaml' && ext !== '.yml') continue;
    const rel = path.relative(sourceDir, file).replaceAll('\\', '/');
    const yearsFromPath = extractYears(rel);
    if (!yearPasses(yearsFromPath, opts.sinceYear)) {
      stats.skipped.filteredYear += 1;
      continue;
    }
    const res = await readSafeText(file, opts.maxFileBytes);
    if (!res.ok) {
      stats.skipped.binaryOrIgnored += 1;
      continue;
    }
    const meta = parseNucleiMetadata(res.text);
    const primaryCves = orderCvesByPriority(extractCves(meta.id), extractCves(rel));
    const cves = orderCvesByPriority(primaryCves, extractCves(meta.cveField));
    const yearDir = yearsFromPath[0] ? String(Math.max(...yearsFromPath)) : 'misc';
    const docSlug = slugify(meta.id || path.basename(file, ext), 72);
    const tagList = meta.tags
      ? meta.tags.split(',').map((t) => slugify(t, 32)).filter(Boolean).slice(0, 8)
      : [];
    const primaryProduct = tagList.find((t) => !['cve', 'cve2023', 'cve2024', 'cve2025', 'cve2026', 'kev', 'vkev', 'rce', 'sqli', 'xss', 'ssrf', 'lfi', 'oast', 'unauth', 'auth-bypass'].includes(t));
    const entities =
      opts.shardBy === 'component' && primaryProduct
        ? [...new Set([primaryProduct, ...(cves.length ? [cves[0]] : [docSlug])])]
        : cves.length > 0
          ? [cves[0]]
          : [docSlug];

    const summaryLines = [
      meta.id ? `- **Template ID**: \`${meta.id}\`` : '',
      meta.name ? `- **Name**: ${meta.name}` : '',
      meta.severity ? `- **Severity**: \`${meta.severity}\`` : '',
      meta.cwe ? `- **CWE**: \`${meta.cwe}\`` : '',
      meta.description ? `- **Description**: ${meta.description}` : '',
    ].filter(Boolean);

    docs.push({
      outRel: `raw/${opts.trust}/nuclei/${yearDir}/${docSlug}.md`,
      trust: opts.trust,
      entities,
      markdown: renderDocument({
        title: meta.name || meta.id || path.basename(file, ext),
        profile: 'nuclei',
        sourceLabel: opts.label,
        sourceRel: rel,
        trust: opts.trust,
        cves,
        tags: tagList,
        sections: [
          ...(summaryLines.length ? [{ heading: 'Template Metadata', content: summaryLines.join('\n') }] : []),
          { heading: 'Nuclei YAML Template', content: `\`\`\`yaml\n${res.text}\n\`\`\`` },
        ],
        maxDocBytes: opts.maxDocBytes,
      }),
    });
  }
  return docs;
}

async function collectExploitDb(sourceDir, opts, stats) {
  const docs = [];
  const csvPath = path.join(sourceDir, 'files_exploits.csv');
  let csvText;
  try {
    csvText = await fs.readFile(csvPath, 'utf8');
  } catch {
    csvText = undefined;
  }
  if (csvText) {
    const rows = csvText.split(/\r?\n/u).filter(Boolean);
    const header = parseCsvRow(rows[0]).map((h) => h.trim().toLowerCase());
    const idx = (name) => header.indexOf(name);
    const iId = idx('id');
    const iFile = idx('file');
    const iDesc = idx('description');
    const iDate = idx('date_published');
    const iType = idx('type');
    const iPlatform = idx('platform');
    const iCodes = idx('codes');
    for (let r = 1; r < rows.length; r += 1) {
      const cols = parseCsvRow(rows[r]);
      const edbId = cols[iId]?.trim();
      const relFile = cols[iFile]?.trim();
      if (!edbId || !relFile) continue;
      const dateStr = cols[iDate]?.trim() ?? '';
      const year = extractYears(dateStr)[0];
      if (!yearPasses(year ? [year] : [], opts.sinceYear)) {
        stats.skipped.filteredYear += 1;
        continue;
      }
      const fullPath = path.join(sourceDir, relFile);
      if (!isLikelyTextFilename(fullPath)) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      let res;
      try {
        res = await readSafeText(fullPath, opts.maxFileBytes);
      } catch {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      if (!res.ok) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      const codes = cols[iCodes] ?? '';
      const cves = orderCvesByPriority(extractCves(codes), extractCves(res.text));
      const desc = cols[iDesc]?.trim() || `ExploitDB ${edbId}`;
      const docSlug = slugify(`edb-${edbId}-${desc}`, 72);
      const yearDir = year ? String(year) : 'misc';
      const entities = cves.length > 0 ? [cves[0]] : [slugify(`edb-${edbId}`, 40)];
      const lang = fenceLang(fullPath);
      docs.push({
        outRel: `raw/${opts.trust}/exploitdb/${yearDir}/${docSlug}.md`,
        trust: opts.trust,
        entities,
        markdown: renderDocument({
          title: `EDB-${edbId}: ${desc}`,
          profile: 'exploitdb',
          sourceLabel: opts.label,
          sourceRel: relFile.replaceAll('\\', '/'),
          trust: opts.trust,
          cves,
          tags: [cols[iType], cols[iPlatform]].map((v) => slugify(v, 24)).filter((v) => v && v !== 'item'),
          sections: [
            {
              heading: 'ExploitDB Metadata',
              content: [
                `- **EDB-ID**: \`${edbId}\``,
                dateStr ? `- **Published**: \`${dateStr}\`` : '',
                cols[iPlatform] ? `- **Platform**: \`${cols[iPlatform]}\`` : '',
                cols[iType] ? `- **Type**: \`${cols[iType]}\`` : '',
              ].filter(Boolean).join('\n'),
            },
            { heading: path.basename(fullPath), content: `\`\`\`${lang}\n${res.text}\n\`\`\`` },
          ],
          maxDocBytes: opts.maxDocBytes,
        }),
      });
    }
    return docs;
  }
  return collectGoogleSecOrGeneric(sourceDir, 'exploitdb', opts, stats);
}

async function collectGoogleSecOrGeneric(sourceDir, profileName, opts, stats) {
  const docs = [];
  const files = await walkFiles(sourceDir, 7);
  const byDir = new Map();
  for (const file of files) {
    const dir = path.dirname(file);
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(file);
  }
  for (const [dir, dirFiles] of byDir) {
    const relDir = path.relative(sourceDir, dir).replaceAll('\\', '/') || '.';
    const years = extractYears(relDir);
    if (!yearPasses(years, opts.sinceYear)) {
      stats.skipped.filteredYear += 1;
      continue;
    }
    const sections = [];
    const pathCves = extractCves(relDir);
    const bodyCves = new Set();
    for (const file of dirFiles) {
      if (!isLikelyTextFilename(file)) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      const res = await readSafeText(file, opts.maxFileBytes);
      if (!res.ok) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      for (const cve of extractCves(res.text)) bodyCves.add(cve);
      const base = path.basename(file);
      const isMd = base.toLowerCase().endsWith('.md');
      sections.push({
        heading: base,
        content: isMd ? res.text : `\`\`\`${fenceLang(file)}\n${res.text}\n\`\`\``,
      });
    }
    if (sections.length === 0) continue;
    const cves = orderCvesByPriority(pathCves, [...bodyCves].sort());
    const docSlug = slugify(`${opts.label}-${relDir === '.' ? 'root' : relDir}`, 72);
    docs.push({
      outRel: `raw/${opts.trust}/${profileName}/${docSlug}.md`,
      trust: opts.trust,
      entities: cves.length > 0 ? [cves[0]] : [docSlug],
      markdown: renderDocument({
        title: `${opts.label} / ${relDir}`,
        profile: profileName,
        sourceLabel: opts.label,
        sourceRel: relDir,
        trust: opts.trust,
        cves,
        tags: [profileName],
        sections,
        maxDocBytes: opts.maxDocBytes,
      }),
    });
  }
  return docs;
}

function resolveCtfChallengeRoot(relFile) {
  const parts = relFile.split('/').filter(Boolean);
  if (parts.length <= 1) return null; // Repo root files (e.g. root README.md)
  const dirParts = parts.slice(0, -1);
  // Skip vendored/scaffold directories like lib/, wrappers/, framework/, test/
  if (dirParts.some((seg) => CTF_SCAFFOLD_SEGMENTS.has(seg.toLowerCase()))) return null;
  // Skip category-index-only dirs like "blockchains/README.md" or "crypto/README.md"
  if (dirParts.length === 1 && CTF_CATEGORY_DIRS.has(dirParts[0].toLowerCase())) return null;
  // Fold inner subdirectories (solution/, challenge/, src/, dist/, etc.) up to the challenge root
  const innerIdx = dirParts.findIndex((seg, idx) => idx >= 1 && CTF_INNER_SUBDIRS.has(seg.toLowerCase()));
  const rootParts = innerIdx > 0 ? dirParts.slice(0, innerIdx) : dirParts;
  if (rootParts.length === 1 && CTF_CATEGORY_DIRS.has(rootParts[0].toLowerCase())) return null;
  return rootParts.join('/');
}

async function collectCtf(sourceDir, opts, stats) {
  const docs = [];
  const files = await walkFiles(sourceDir, 7);
  const byChallenge = new Map();
  for (const file of files) {
    const relFile = path.relative(sourceDir, file).replaceAll('\\', '/');
    const challRoot = resolveCtfChallengeRoot(relFile);
    if (!challRoot) {
      stats.skipped.binaryOrIgnored += 1;
      continue;
    }
    if (!byChallenge.has(challRoot)) byChallenge.set(challRoot, []);
    byChallenge.get(challRoot).push({ file, relFile });
  }

  for (const [relDir, entries] of byChallenge) {
    const years = extractYears(`${opts.label}/${relDir}`);
    if (!yearPasses(years, opts.sinceYear)) {
      stats.skipped.filteredYear += 1;
      continue;
    }

    const textEntries = entries.filter(({ file }) => isLikelyTextFilename(file));
    const hasWpOrSolve = textEntries.some(({ relFile }) => {
      const subRel = relFile.slice(relDir.length + 1);
      const segments = subRel.split('/');
      const base = segments[segments.length - 1];
      const inSolutionDir = segments.slice(0, -1).some((s) => /^(?:solution|solutions|solve|writeup|writeups|exploit)$/i.test(s));
      return inSolutionDir || WRITEUP_OR_SOLVE_RE.test(base);
    });
    if (!hasWpOrSolve && !opts.includeNoWp) {
      stats.skipped.noWriteup += 1;
      continue;
    }

    const ordered = [...textEntries].sort((a, b) => {
      const score = ({ relFile }) => {
        const sub = relFile.slice(relDir.length + 1).toLowerCase();
        const n = path.basename(sub);
        if (/(?:writeup|wp|solution|walkthrough)/i.test(sub) && n.endsWith('.md')) return 0;
        if (/(?:^|\/)(?:solution|solutions|solve|exploit)\//i.test(sub) || /(?:solve|solver|exp|exploit|poc)/i.test(n)) return 1;
        if (n === 'readme.md' || n === 'challenge.yml' || n === 'metadata.json') return 2;
        return 3;
      };
      return score(a) - score(b) || a.relFile.localeCompare(b.relFile);
    });

    const sections = [];
    const pathCves = extractCves(relDir);
    const bodyCves = new Set();
    let totalChars = 0;
    for (const { file, relFile } of ordered) {
      const res = await readSafeText(file, opts.maxFileBytes);
      if (!res.ok) {
        stats.skipped.binaryOrIgnored += 1;
        continue;
      }
      for (const cve of extractCves(res.text)) bodyCves.add(cve);
      const subRel = relFile.slice(relDir.length + 1);
      const isMd = subRel.toLowerCase().endsWith('.md');
      totalChars += res.text.trim().length;
      sections.push({
        heading: subRel,
        content: isMd ? res.text : `\`\`\`${fenceLang(file)}\n${res.text}\n\`\`\``,
      });
    }
    if (sections.length === 0) continue;
    if (totalChars < 240) {
      stats.skipped.tooShort += 1;
      continue;
    }

    const categoryMatch = /(?:^|\/)(pwn|reverse|rev|web|crypto|forensics|misc|ai|ml|blockchain|blockchains|hardware|mobile)(?:\/|$)/i.exec(relDir);
    const category = categoryMatch ? slugify(categoryMatch[1].replace(/^rev$/i, 'reverse').replace(/^blockchains$/i, 'misc'), 20) : 'misc';
    const docSlug = slugify(`${opts.label}-${relDir}`, 72);
    const cves = orderCvesByPriority(pathCves, [...bodyCves].sort());
    const entities = cves.length > 0 ? [cves[0], docSlug] : [docSlug];

    docs.push({
      outRel: `raw/${opts.trust}/ctf/${slugify(opts.label, 32)}/${docSlug}.md`,
      trust: opts.trust,
      entities: [...new Set(entities)],
      markdown: renderDocument({
        title: `${opts.label}: ${relDir}`,
        profile: 'ctf',
        sourceLabel: opts.label,
        sourceRel: relDir,
        trust: opts.trust,
        cves,
        tags: ['ctf', category],
        sections,
        maxDocBytes: opts.maxDocBytes,
      }),
    });
  }
  return docs;
}

async function collectGuide(sourceDir, opts, stats) {
  const docs = [];
  const files = await walkFiles(sourceDir, 7);
  for (const file of files) {
    const ext = path.extname(file).toLowerCase();
    if (ext !== '.md' && ext !== '.markdown') continue;
    const base = path.basename(file).toLowerCase();
    if (SKIP_FILES.has(base)) continue;
    const rel = path.relative(sourceDir, file).replaceAll('\\', '/');
    const res = await readSafeText(file, opts.maxFileBytes);
    if (!res.ok) {
      stats.skipped.binaryOrIgnored += 1;
      continue;
    }
    if (res.text.trim().length < 160) {
      stats.skipped.tooShort += 1;
      continue;
    }
    const cves = extractCves(res.text).slice(0, 6);
    const docSlug = slugify(rel.replace(/\.(?:md|markdown)$/i, ''), 72);
    const repoSlug = slugify(opts.label, 32);
    docs.push({
      outRel: `raw/${opts.trust}/guide/${repoSlug}/${docSlug}.md`,
      trust: opts.trust,
      entities: [slugify(`${repoSlug}-${docSlug}`, 72)],
      markdown: renderDocument({
        title: `${opts.label}: ${rel}`,
        profile: 'guide',
        sourceLabel: opts.label,
        sourceRel: rel,
        trust: opts.trust,
        cves,
        tags: [repoSlug],
        sections: [{ heading: path.basename(file), content: res.text }],
        maxDocBytes: opts.maxDocBytes,
      }),
    });
  }
  return docs;
}

function estimateBatches(entitiesByPath) {
  const ownership = new Map();
  const groups = new Set();
  let serial = 0;
  for (const [filePath, slugs] of Object.entries(entitiesByPath)) {
    if (!slugs.length) {
      serial += 1;
      continue;
    }
    const group = { docs: [filePath], slugs: new Set(slugs) };
    const overlaps = new Set(slugs.map((s) => ownership.get(s)).filter(Boolean));
    for (const existing of overlaps) {
      group.docs.push(...existing.docs);
      for (const s of existing.slugs) group.slugs.add(s);
      groups.delete(existing);
    }
    for (const s of group.slugs) ownership.set(s, group);
    groups.add(group);
  }
  const sizes = [...groups].map((g) => g.docs.length);
  return {
    parallelBatches: groups.size,
    serialBatches: serial,
    maxDocsPerBatch: sizes.length ? Math.max(...sizes) : 0,
  };
}

export async function prepareCorpus(config) {
  const outDir = path.resolve(config.outDir);
  const maxFileBytes = config.maxFileBytes ?? 48 * 1024;
  const maxDocBytes = config.maxDocBytes ?? 140 * 1024;
  const maxFiles = config.maxFiles ?? 0;
  const maxPerSource = config.maxPerSource ?? 0;
  const waveSize = config.waveSize ?? 120;
  const shardBy = config.shardBy ?? 'doc';
  const promptConcurrency = config.promptConcurrency ?? 12;
  const schemaPath = config.schemaPath ?? 'F:/Saturn-Modes/ctf-mode/assets/vuln-wiki-schema.md';

  const stats = {
    sourcesProcessed: 0,
    documentsWritten: 0,
    bySource: {},
    totalBytes: 0,
    estimatedTokens: 0,
    redactions: {},
    skipped: {
      binaryOrIgnored: 0,
      filteredYear: 0,
      noWriteup: 0,
      tooShort: 0,
      duplicate: 0,
      perSourceCap: 0,
    },
  };

  const collected = [];
  for (const src of config.sources) {
    const absDir = path.resolve(src.dir);
    let srcStat;
    try {
      srcStat = await fs.stat(absDir);
    } catch {
      throw new Error(`Source directory not found: ${absDir}`);
    }
    if (!srcStat.isDirectory()) {
      throw new Error(`Source path is not a directory: ${absDir}`);
    }
    const profile = src.profile && src.profile !== 'auto' ? src.profile : await detectProfile(absDir);
    const defaultTrust = profile === 'guide' ? 'secondary' : 'primary';
    const trust = src.trust ?? defaultTrust;
    const label = src.label ?? path.basename(absDir);
    const opts = {
      label,
      trust,
      sinceYear: config.sinceYear,
      includeNoWp: Boolean(config.includeNoWp),
      keepInternalIps: Boolean(config.keepInternalIps),
      maxFileBytes,
      maxDocBytes,
      shardBy,
    };

    let items = [];
    if (profile === 'vulhub') items = await collectVulhub(absDir, opts, stats);
    else if (profile === 'nuclei') items = await collectNuclei(absDir, opts, stats);
    else if (profile === 'exploitdb') items = await collectExploitDb(absDir, opts, stats);
    else if (profile === 'google-sec') items = await collectGoogleSecOrGeneric(absDir, 'google-sec', opts, stats);
    else if (profile === 'ctf') items = await collectCtf(absDir, opts, stats);
    else items = await collectGuide(absDir, opts, stats);

    if (maxPerSource > 0 && items.length > maxPerSource) {
      stats.skipped.perSourceCap += items.length - maxPerSource;
      items = items.slice(0, maxPerSource);
    }
    for (const item of items) item.sourceLabel = label;
    collected.push(...items);
    stats.sourcesProcessed += 1;
  }

  const seenHashes = new Set();
  const seenPaths = new Set();
  const entitiesByPath = {};
  const trustByPath = {};
  const writtenPaths = [];

  for (const doc of collected) {
    if (maxFiles > 0 && writtenPaths.length >= maxFiles) break;
    const { text: sanitized, redactions } = sanitizeCorpusText(doc.markdown, {
      keepInternalIps: Boolean(config.keepInternalIps),
    });
    for (const [k, v] of Object.entries(redactions)) {
      stats.redactions[k] = (stats.redactions[k] ?? 0) + v;
    }
    const digest = sha256(sanitized);
    if (seenHashes.has(digest)) {
      stats.skipped.duplicate += 1;
      continue;
    }
    seenHashes.add(digest);

    let outRel = doc.outRel.replaceAll('\\', '/');
    if (seenPaths.has(outRel)) {
      const ext = path.posix.extname(outRel);
      const base = outRel.slice(0, -ext.length);
      outRel = `${base}-${digest.slice(0, 8)}${ext}`;
    }
    seenPaths.add(outRel);

    const normalizedEntities = [...new Set((doc.entities ?? []).map((e) => slugify(e, 72)).filter(Boolean))].sort();
    entitiesByPath[outRel] = normalizedEntities.length ? normalizedEntities : [slugify(path.posix.basename(outRel, '.md'), 72)];
    trustByPath[outRel] = doc.trust;
    writtenPaths.push(outRel);

    const byteLen = Buffer.byteLength(sanitized, 'utf8');
    stats.totalBytes += byteLen;
    stats.documentsWritten += 1;
    const srcKey = doc.sourceLabel ?? 'unknown';
    stats.bySource[srcKey] = (stats.bySource[srcKey] ?? 0) + 1;

    if (!config.dryRun) {
      const targetPath = path.join(outDir, ...outRel.split('/'));
      await fs.mkdir(path.dirname(targetPath), { recursive: true });
      await fs.writeFile(targetPath, sanitized, 'utf8');
    }
  }

  stats.estimatedTokens = Math.ceil(stats.totalBytes / 3.5);
  const batchPlan = estimateBatches(entitiesByPath);
  const intakeDir = path.join(outDir, '_intake');
  const waves = [];

  if (writtenPaths.length > 0) {
    const step = waveSize > 0 ? waveSize : writtenPaths.length;
    for (let i = 0; i < writtenPaths.length; i += step) {
      const slice = writtenPaths.slice(i, i + step);
      const waveEntities = {};
      const waveTrust = {};
      for (const p of slice) {
        waveEntities[p] = entitiesByPath[p];
        waveTrust[p] = trustByPath[p];
      }
      waves.push({
        wave: waves.length + 1,
        count: slice.length,
        batchPlan: estimateBatches(waveEntities),
        entities_by_path: waveEntities,
        trust_by_path: waveTrust,
      });
    }
  }

  const fullManifest = {
    generated_at: new Date().toISOString(),
    wiki_root: outDir,
    stats,
    batch_plan: batchPlan,
    entities_by_path: entitiesByPath,
    trust_by_path: trustByPath,
  };

  if (!config.dryRun) {
    await fs.mkdir(intakeDir, { recursive: true });
    await fs.writeFile(
      path.join(intakeDir, 'batches-input.json'),
      `${JSON.stringify(fullManifest, null, 2)}\n`,
      'utf8',
    );
    await fs.writeFile(
      path.join(intakeDir, 'batches-prompt.md'),
      renderWavePrompt({
        title: `全量批次（${writtenPaths.length} 篇）`,
        entitiesByPath,
        concurrency: promptConcurrency,
        schemaPath,
      }),
      'utf8',
    );
    for (const wave of waves) {
      const tag = `wave-${String(wave.wave).padStart(2, '0')}`;
      await fs.writeFile(
        path.join(intakeDir, `${tag}.json`),
        `${JSON.stringify(wave, null, 2)}\n`,
        'utf8',
      );
      await fs.writeFile(
        path.join(intakeDir, `${tag}-prompt.md`),
        renderWavePrompt({
          title: `第 ${wave.wave} 波（${wave.count} 篇）`,
          entitiesByPath: wave.entities_by_path,
          concurrency: promptConcurrency,
          schemaPath,
        }),
        'utf8',
      );
    }
  }

  return { outDir, intakeDir, stats, batchPlan, waves: waves.length, manifest: fullManifest };
}

export function renderWavePrompt({ title, entitiesByPath, concurrency = 12, schemaPath = 'F:/Saturn-Modes/ctf-mode/assets/vuln-wiki-schema.md' }) {
  const entitiesJson = JSON.stringify(entitiesByPath);
  return [
    `请以 \`wiki-build@1\` Coordinator 身份，基于当前工作区 \`.saturn-wiki\` 执行本波次（${title}）的多路并行建库、独立核验与提交闭环：`,
    '',
    '1. **初始化与并行分片**：',
    `   - 先调用 \`wiki_orient\` 读取 \`SCHEMA.md\` 与现有索引（若尚未初始化，先派 1 名 setup worker 执行 \`wiki_init({ schemaTemplatePath: "${schemaPath}", initGit: true })\`）。`,
    '   - 使用文末提供的 `entities_by_path` 调用 `wiki_prepare_batches`（`trust_tier` 按 `raw/primary/`、`raw/secondary/` 自动识别）。若返回 `batches` 为空则直接汇总结束。',
    '',
    `2. **阶段 1：多路并行提取（Extractor，\`concurrency: ${concurrency}\`）**：`,
    `   - 用 \`spawn_team(concurrency: ${concurrency})\` 分批派发默认 Extractor 处理全部 \`parallel: true\` 批次（每批严格限定 \`exclusive_slugs\`，使用唯一 \`memberId\`），派发后立即结束本轮等待异步汇报；剩余 \`parallel: false\` 批次随后串行处理。`,
    '   - 给 Extractor 下达以下硬性提效与质量约束：',
    '     - **先学规范**：首次写入前调用 `skill(action="load", skill="wiki-authoring-rules")`；',
    '     - **单次全文读取，严禁反复试探行号**：每篇文档只需调用 1 次 `wiki_trace("raw/...")` 读全文；写 `source_ref` 时直接使用整文件（`raw/...`）或大粒度段落区间（如 `#L1-L60`），**禁止为了凑单行号反复分段调用 `wiki_trace`**，避免 `E_PATH_INVALID` 与 `E_PROVENANCE_FAILED`；',
    '     - **禁止对空库/新 slug 盲调 `wiki_read`**：先对照 `wiki_orient` 索引，索引中不存在的新 slug 直接 `wiki_stage_entry`（不传 `base_rev`），只有更新已发布页时才调用 `wiki_read` 获取 `base_rev`；',
    '     - **正文统一中文（专有名词保原样）**：所有页面的 `title` 与事实 `claim` 统一使用简洁、专业的技术中文撰写；CVE 编号、软件/组件名、协议/算法/函数/类名、HTTP 路由、CLI 命令与代码标识符保持英文原样；`evidence_quote` 必须逐字摘录 `raw/` 原文（不翻译引文，确保 `wiki_trace` 校验通过）；',
    '     - **严格拒收废文与靶场废条**：遇到纯迁移重定向存根（stub）、纯比赛横幅/出题人/分值 README、基础 Docker 镜像脚手架或无任何可复用技术机制的文档，直接汇报 `SKIP` 而不要硬凑页面；禁止单独为 Vulhub Docker 镜像名或宿主机映射端口建条目（除非该镜像揭示受影响软件精确版本号或版本陷阱）；',
    '     - **内容与关系纪律**：重方法论与版本范围/前置条件/根因/PoC 机制/绕过/防御规则，不照搬大段代码和 CTF 剧情；严守单页 200 行上限与零敏感信息；写 `relations` 时仅指向已存在或本批次确定会创建的规范 slug，避免产生 `broken-relation`。',
    '   - 若某 Worker 连续两次报错卡死，用 `team_steer_member` 纠偏；仍无进展则 `team_stop_member` 止损。',
    '',
    `3. **阶段 2：独立溯源核验（Verifier，\`concurrency: ${concurrency}\`）**：`,
    `   - 先调用 \`wiki_list_staging({ summary_only: true })\` 获取轻量待审 slug 清单（切勿全量拉取条目正文，避免上下文膨胀）；按每片 8–12 个 slug 互不重叠地用 \`spawn_team(concurrency: ${concurrency})\` 派发 \`modeRef: "wiki-verify@1"\` 的独立 Verifier；`,
    '   - 明确要求每名 Verifier **只调用 `wiki_list_staging({ slugs: ["自己负责的 slug 列表"] })`** 读取负责提案的正文，逐条用 `wiki_trace` 核对 `source_ref` 与 `evidence_quote` 后执行 `wiki_promote_staging`（传 `expected_base_rev` 和简洁 `verification_note`）或 `wiki_reject_staging`；',
    '   - 被驳回的高价值条目最多补派 1 轮 Extractor 重提 + Verifier 复审，避免死循环。',
    '',
    '4. **阶段 3：巡检与提交**：',
    '   - 全部审核完成后运行 `wiki_lint`，汇总 error / warning 数量及遗留问题；',
    '   - 有受控变更时调用一次 `wiki_commit` 提交本波次更新，并汇报处理篇数、发布页数、驳回/跳过清单与 lint 结论。',
    '',
    '## 本波次 `entities_by_path`',
    '```json',
    entitiesJson,
    '```',
    '',
  ].join('\n');
}

function parseSourceSpec(spec) {
  // Handle Windows drive letters like F:\path\to\repo:vulhub:primary safely.
  const winDrive = /^[A-Za-z]:[/\\]/.test(spec);
  const rest = winDrive ? spec.slice(2) : spec;
  const parts = rest.split(':');
  const dir = (winDrive ? spec.slice(0, 2) : '') + parts[0];
  const profile = parts[1] || 'auto';
  const trust = parts[2] || undefined;
  return { dir, profile, trust };
}

function parseCliArgs(argv) {
  const config = {
    sources: [],
    outDir: '.saturn-wiki',
    sinceYear: undefined,
    maxFileBytes: 48 * 1024,
    maxDocBytes: 140 * 1024,
    maxFiles: 0,
    maxPerSource: 0,
    waveSize: 120,
    shardBy: 'doc',
    promptConcurrency: 12,
    schemaPath: 'F:/Saturn-Modes/ctf-mode/assets/vuln-wiki-schema.md',
    includeNoWp: false,
    keepInternalIps: false,
    dryRun: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      i += 1;
      return argv[i];
    };
    if (arg === '-h' || arg === '--help') config.help = true;
    else if (arg === '--source' || arg === '-s') config.sources.push(parseSourceSpec(next()));
    else if (arg === '--profile' || arg === '-p') {
      if (!config.sources.length) throw new Error('--profile must follow --source');
      config.sources[config.sources.length - 1].profile = next();
    } else if (arg === '--trust' || arg === '-t') {
      if (!config.sources.length) throw new Error('--trust must follow --source');
      config.sources[config.sources.length - 1].trust = next();
    } else if (arg === '--out' || arg === '-o') config.outDir = next();
    else if (arg === '--since') config.sinceYear = Number(next());
    else if (arg === '--max-file-bytes') config.maxFileBytes = Number(next());
    else if (arg === '--max-doc-bytes') config.maxDocBytes = Number(next());
    else if (arg === '--max-files') config.maxFiles = Number(next());
    else if (arg === '--max-per-source') config.maxPerSource = Number(next());
    else if (arg === '--wave-size') config.waveSize = Number(next());
    else if (arg === '--shard-by') config.shardBy = next();
    else if (arg === '--prompt-concurrency') config.promptConcurrency = Number(next());
    else if (arg === '--schema-path') config.schemaPath = next();
    else if (arg === '--include-no-wp') config.includeNoWp = true;
    else if (arg === '--keep-internal-ips') config.keepInternalIps = true;
    else if (arg === '--dry-run') config.dryRun = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return config;
}

const HELP_TEXT = `
Prepare & sanitize CVE/PoC and CTF/WP corpora for Saturn Knowledge Wiki multi-worker ingestion.

Usage:
  node scripts/prepare-wiki-corpus.mjs --source <dir>[:<profile>][:<trust>] [options]

Profiles:
  auto | vulhub | nuclei | exploitdb | google-sec | ctf | guide

Options:
  -s, --source <spec>       Source repository directory (repeatable). Optional :profile[:trust] suffix.
  -p, --profile <name>      Override profile for the preceding --source.
  -t, --trust <tier>        Override trust tier (primary | secondary | unverified) for preceding --source.
  -o, --out <dir>           Target Knowledge Wiki root (default: .saturn-wiki). Writes to <out>/raw/ and <out>/_intake/.
  --since <year>            Only include items from year >= <year> when a year can be inferred (e.g. 2023).
  --shard-by <doc|component> Entity ownership strategy for parallel wiki_prepare_batches (default: doc).
  --wave-size <N>           Split manifests & ready-to-paste prompts into _intake/wave-XX.{json,md} (default: 120, 0 disables).
  --max-per-source <N>      Cap documents taken from each --source so multi-repo waves stay balanced (0 = unlimited).
  --max-file-bytes <N>      Truncate individual source files above N bytes (default: 49152).
  --max-doc-bytes <N>       Cap combined raw Markdown doc size in bytes (default: 143360).
  --max-files <N>           Hard cap total documents emitted across all sources (0 = unlimited).
  --prompt-concurrency <N>  Concurrency value embedded into generated _intake/*-prompt.md (default: 12).
  --schema-path <path>      Schema path embedded into generated prompts (default: vuln-wiki-schema.md).
  --include-no-wp           For ctf profile, include challenge dirs without detected writeup/solve files.
  --keep-internal-ips       Do not redact RFC1918 ip:port strings.
  --dry-run                 Scan and print summary without writing files.
  -h, --help                Show this help.

Example:
  node scripts/prepare-wiki-corpus.mjs \\
    --source F:\\corpora\\vulhub:vulhub:primary \\
    --source F:\\corpora\\nuclei-templates\\http\\cves:nuclei:primary \\
    --source F:\\corpora\\sekaictf-2025:ctf:primary \\
    --source F:\\corpora\\PayloadsAllTheThings:guide:secondary \\
    --since 2024 --max-per-source 30 --out F:\\sec-wiki\\.saturn-wiki
`.trim();

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    const config = parseCliArgs(process.argv.slice(2));
    if (config.help || config.sources.length === 0) {
      console.log(HELP_TEXT);
      process.exit(config.help ? 0 : 1);
    }
    const result = await prepareCorpus(config);
    console.log(JSON.stringify({
      outDir: result.outDir,
      intakeManifest: path.join(result.intakeDir, 'batches-input.json'),
      promptFile: path.join(result.intakeDir, 'batches-prompt.md'),
      waves: result.waves,
      stats: result.stats,
      batchPlan: result.batchPlan,
    }, null, 2));
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
