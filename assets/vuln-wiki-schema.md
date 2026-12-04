---
entityTypes: [technique, vuln-pattern, tool-trick, component, pitfall, cve-advisory, exploit-chain, defense-rule]
tagTaxonomy: [pwn, reverse, web, crypto, forensics, misc, ai-ml, cve, rce, sqli, ssrf, xss, deserialization, auth-bypass, privesc, memory-corruption, kernel, iot-firmware, cloud-container, supply-chain, code-audit, pentest, java, php, python, nodejs, go, c-cpp, rust]
relationTypes: [exploits, bypasses, requires, mitigated-by, supersedes, affects, chains-with, variant-of, detected-by]
typeDirectories:
  technique: concepts
  vuln-pattern: concepts
  tool-trick: decisions
  component: entities
  pitfall: conflicts
  cve-advisory: entities
  exploit-chain: concepts
  defense-rule: decisions
freshnessWarnDays: 180
minEntries: 1
---
# Security & Vulnerability Knowledge Wiki Schema

Unified source-backed security knowledge base serving `ctf@1` and downstream offensive/defensive Saturn Modes (vulnerability research, code audit, penetration testing, exploit engineering, and patch verification). This schema is a strict superset of `assets/ctf-wiki-schema.md`.

## Directory & Entity Mapping
- `cve-advisory` -> `wiki/entities/` — Concrete, high-signal CVE entries capturing affected version ranges, root cause, triggering preconditions, minimal sanitized PoC mechanics, and official fix/mitigation (e.g., `cve-2021-44228`, `cve-2024-3094`).
- `component` -> `wiki/entities/` — Software stacks, frameworks, middleware, runtimes, libc/kernel versions, or protocols and their security-relevant internals (e.g., `apache-log4j2`, `spring-framework`, `glibc-2-39-tcache`, `werkzeug-pin-gen`).
- `vuln-pattern` -> `wiki/concepts/` — Reusable bug classes, root-cause code patterns, and sink/source signatures across codebases (e.g., `cwe-502-java-deserialization`, `prototype-pollution-ejs-rce`, `uaf-freelist-poisoning`).
- `technique` -> `wiki/concepts/` — Generalizable exploitation, bypass, cryptanalysis, reversing, or forensics techniques (e.g., `house-of-apple2`, `jndi-ldap-rce-chain`, `lattice-hnp-bias`).
- `exploit-chain` -> `wiki/concepts/` — Multi-step attack chains combining primitives, privilege escalations, or sandbox escapes (e.g., `ssrf-to-imds-iam-takeover`, `nginx-alias-to-source-leak`).
- `tool-trick` -> `wiki/decisions/` — Verified debugger, scanner, solver, and exploit-dev idioms (e.g., `gdb-pwndbg-heap-fork`, `nuclei-interactsh-oob-matcher`, `z3-bitvec-overflow-guard`).
- `defense-rule` -> `wiki/decisions/` — Reliable detection rules, hardening invariants, code-audit checklists, and patch verification criteria (e.g., `java-objectinputfilter-allowlist`).
- `pitfall` -> `wiki/conflicts/` — Misleading assumptions, false positives, version regressions, WAF/filter traps, or dead-end paths that waste investigation time.

## Strict Admission & Sanitization Rules
1. **ZERO live secrets or ephemeral artifacts**: NEVER record real flags (`flag{...}`, `CTF{...}`, competition-specific flags), cloud API keys, JWT/Bearer tokens, session cookies, PEM/SSH private keys, or ephemeral internal `ip:port` endpoints in `raw/` or `wiki/` pages. Replace illustrative values with inert placeholders (e.g., `<REDACTED_FLAG>`, `<REDACTED_TOKEN>`, `target.example:8080`).
2. **Distill reusable mechanics, not raw dumps**: Do not copy full exploit scripts, long HTTP logs, or one-off CTF story lore verbatim into Wiki pages. Extract precise preconditions, version boundaries, root causes, payload invariants, detection signals, and verification steps.
3. **Respect the 200-line page limit**: Keep each page focused and atomic. Split large product families into a parent `component` page linked to individual `cve-advisory` and `vuln-pattern` pages via typed relations rather than bloating one page.
4. **Verifiable provenance on every fact**: Every staged or published fact MUST include a dated `valid_from` and `as_of`, a line-scoped `source_ref` (e.g., `raw/primary/vulhub/log4j--cve-2021-44228.md#L12-L20`), and a verbatim `evidence_quote` traceable via `wiki_trace`.
5. **Trust tiers & confidence**:
   - `primary`: Official advisories, verified PoC/reproduction environments (Vulhub, Nuclei Templates, Google Security Research, official CTF solutions, first-hand `ctf_export_writeup` logs).
   - `secondary`: Community writeups, team blogs, curated cheatsheets (PayloadsAllTheThings, HackTricks, CTF-Wiki, community WPs).
   - `unverified`: Unconfirmed 0-day claims or unverified scraped PoCs (must not supersede `primary` facts without reproduction evidence).

## Tagging & Typed Relations
- Assign concise, unique tags from `tagTaxonomy` combining **domain** (`web`, `pwn`, `reverse`, `crypto`, `forensics`, `misc`, `ai-ml`, `cve`, `code-audit`, `pentest`), **bug class** (`rce`, `sqli`, `ssrf`, `xss`, `deserialization`, `auth-bypass`, `privesc`, `memory-corruption`, `kernel`, `iot-firmware`, `cloud-container`, `supply-chain`), and **stack** (`java`, `php`, `python`, `nodejs`, `go`, `c-cpp`, `rust`).
- Connect pages with typed `relations` from `relationTypes`:
  - `affects`: a `cve-advisory` or `vuln-pattern` impacts a specific `component`.
  - `exploits`: a `technique`, `exploit-chain`, or `tool-trick` leverages a `vuln-pattern`, `cve-advisory`, or `component`.
  - `bypasses`: a `technique` defeats a mitigation, WAF, or `defense-rule`.
  - `requires`: a `technique`, `exploit-chain`, or `cve-advisory` depends on a `component`, configuration, or precondition.
  - `chains-with`: one `cve-advisory` or `technique` composes with another to achieve higher impact.
  - `variant-of`: a `cve-advisory` or `vuln-pattern` is a bypass/regression variant of an earlier bug.
  - `detected-by`: a `cve-advisory` or `vuln-pattern` is reliably identified by a `tool-trick` or `defense-rule`.
  - `mitigated-by`: a `cve-advisory`, `vuln-pattern`, or `technique` is blocked by a `defense-rule` or patched `component`.
  - `supersedes`: a newer `technique`, `tool-trick`, or `defense-rule` replaces an older one on modern versions.
