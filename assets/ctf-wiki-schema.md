---
entityTypes: [technique, vuln-pattern, tool-trick, component, pitfall]
tagTaxonomy: [pwn, reverse, web, crypto, forensics, misc, ai-ml]
relationTypes: [exploits, bypasses, requires, mitigated-by, supersedes]
typeDirectories:
  technique: concepts
  vuln-pattern: concepts
  tool-trick: decisions
  component: entities
  pitfall: conflicts
freshnessWarnDays: 90
minEntries: 1
---
# CTF Knowledge Wiki Schema

Capture reusable offensive/defensive CTF methodology, vulnerability mechanics, tool quirks, and verified pitfalls distilled from solved or analyzed challenges.

## Directory Mapping
- `technique` -> `wiki/concepts/` — Reusable exploitation, cryptanalysis, reversing, or forensics techniques (e.g., `house-of-apple2`, `lattice-hnp-bias`).
- `vuln-pattern` -> `wiki/concepts/` — Recurring bug classes, logic flaws, and root-cause signatures (e.g., `prototype-pollution-ejs-rce`, `uaf-freelist-poisoning`).
- `tool-trick` -> `wiki/decisions/` — Reliable CLI/debugger/solver idioms and environment workarounds (e.g., `gdb-pwndbg-heap-fork`, `z3-bitvec-overflow-guard`).
- `component` -> `wiki/entities/` — Libraries, runtimes, frameworks, libc/kernel versions, or protocols and their security-relevant behavior (e.g., `glibc-2-39-tcache`, `werkzeug-pin-gen`).
- `pitfall` -> `wiki/conflicts/` — Misleading assumptions, false positives, version regressions, or environment traps that waste contest time.

## Strict Admission & Sanitization Rules
1. **ZERO secrets or ephemeral competition artifacts**: NEVER store concrete flags (`flag{...}`, `CTF{...}`, custom competition flags), platform credentials, session cookies, Bearer/API tokens, private keys, or ephemeral target `ip:port` / `nc` endpoints in `raw/` or published `wiki/` pages.
2. **Methodology over challenge narration**: Do not create pages dedicated to one-off challenge story lore. Extract only generalizable mechanics, preconditions, detection signals, and exploit/bypass invariants.
3. **Verifiable provenance**: Every staged or published fact MUST carry a dated `as_of` / `valid_from`, a `source_ref` pointing into `raw/`, and a verbatim `evidence_quote` traceable via `wiki_trace`.
4. **Trust tiers & confidence**: Use `primary` for first-hand verified exploit/analysis logs exported from `ctf_export_writeup`, `secondary` for synthesized summaries, and `unverified` for external notes.

## Tagging & Typed Relations
- Assign one or more domain tags from `tagTaxonomy`: `pwn`, `reverse`, `web`, `crypto`, `forensics`, `misc`, `ai-ml`.
- Connect pages with typed `relations` from `relationTypes`:
  - `exploits`: a `technique` or `tool-trick` targets a `vuln-pattern` or `component`.
  - `bypasses`: a `technique` defeats a mitigation or `component` hardening.
  - `requires`: a `technique` or `vuln-pattern` depends on another `component` or precondition.
  - `mitigated-by`: a `vuln-pattern` or `technique` is blocked by a specific `component` defense or patch.
  - `supersedes`: a newer `technique` or `tool-trick` replaces an older approach on newer versions.
