---
name: ctf-reverse
description: CTF reverse engineering and embedded firmware analysis workflow (ELF/PE/Mach-O/firmware triage, CLI binary inspection instead of read_file, filesystem extraction, static/dynamic reversing, and Windows host-fallback guidance).
---

# CTF Reverse Engineering & Firmware Analysis

## 1. Binary & Firmware Inspection Discipline (Never `read_file` on Binaries)

- **NEVER** call `read_file` on compiled executables (ELF, PE, Mach-O), shared libraries (`.so`, `.dll`), firmware images (`.bin`, `.img`, `.rom`, `.trx`, `.ubi`, `.squashfs`, `.jffs2`), or compressed archives (`.zip`, `.tar*`, `.gz`, `.xz`, `.7z`, `.cpio`). `read_file` rejects non-UTF-8 or NUL bytes with `BINARY_FILE`.
- Use `shell` CLI tools for binary and archive triage:
  - Identification & headers: `file`, `hexdump -C` / `xxd`, `readelf -h -S -s -d`, `objdump -d -M intel` (or target arch), `nm`, `checksec`.
  - Strings & entropy: `strings -n 6`, `strings -el` (UTF-16LE), `binwalk`, `binwalk -E` (entropy/encryption check).
  - Extraction: `binwalk -e`, `unsquashfs`, `jefferson`, `ubireader_extract_images` / `ubireader_extract_files`, `cpio -idmv`, `tar`, `7z x`, `unzip`.
  - Disassembly / debugging / scripting: `radare2` / `r2`, `gdb` / `gdb-multiarch`, `ltrace`, `strace`, `qemu-<arch>-static`, Python (`struct`, `zlib`, `lzma`, `bz2`, `hashlib`, `z3`).
- Reserve `read_file` strictly for confirmed UTF-8 text files (extracted configs, init scripts, source code, Python solvers, logs).

## 2. Embedded Firmware Analysis Workflow

1. **Triage container & layers**: run `file <target>`, `hexdump -C -n 256 <target>`, and `binwalk <target>` to map bootloader, kernel, compressed streams, and filesystems (SquashFS, JFFS2, UBIFS, CramFS, ext2/4, initramfs/cpio). Check entropy (`binwalk -E`) before assuming raw data is unencrypted.
2. **Extract filesystems**: unpack via `binwalk -e` or targeted extractors (`unsquashfs`, `7z`, `cpio`, `tar`). Keep extracted trees tidy and remove bulky temporary artifacts before finishing.
3. **Locate attack surface & credentials**: inspect `/etc/init.d/*`, `/etc/rc*`, web server configs/CGI/Lua/PHP/Go/C binaries, hardcoded NVRAM defaults, certificates/keys, and custom daemons.
4. **Analyze target userland binaries**: check architecture, endianness, ABI, and dynamic linker with `file` and `readelf -h -l -d`; identify libc (`glibc`, `uclibc`, `musl`) and custom crypto/validation functions.
5. **Emulate & verify**: when dynamic verification is needed inside Linux containers, test with `qemu-<arch>-static` (e.g., `chroot <rootfs> /qemu-<arch>-static <bin>`) and verify candidate flags/inputs empirically.

## 3. Binary Reverse Engineering Workflow

1. **Architecture & mitigations**: run `file`, `readelf -h`, `checksec`, and `strings` to confirm ISA, bitness, stripped/unstripped status, and interesting error/success messages or constants.
2. **Locate core logic**: cross-reference key strings, import tables (`readelf -s` / `objdump -T`), or entrypoint/main to isolate input parsing, custom VM dispatchers, anti-debug checks, or crypto/check routines.
3. **Recover & solve**: inspect disassembly (`objdump -d`, `r2 -q -c "aaa; pdf @ sym.main"`), detect standard constants (CRC32, AES S-box, ChaCha20, TEA/XTEA, Base64/custom alphabets), and implement an offline Python / Z3 / angr solver rather than brute-forcing manually.
4. **Verify end-to-end**: run the recovered input against the binary (or emulated target) and confirm the exact output / flag format.

## 4. Windows Host-Fallback Guidance (No Docker)

- Check your runtime environment banner before running deep POSIX pipelines. If Docker is unavailable and the runtime is in **Windows host fallback** (`UNSAFE HOST FALLBACK ACTIVE` or Windows shell where Linux tools like `file`, `strings`, `hexdump`, `binwalk`, `unsquashfs`, `readelf`, `objdump`, `qemu-*` are missing):
  - **Do NOT waste turns** repeatedly calling missing Linux binaries.
  - Perform best-effort static triage with available cross-platform tools: Python 3 (`struct`, `re`, `zlib`, `gzip`, `lzma`, `bz2`, `zipfile`, `tarfile`, `hashlib`, custom ELF/SquashFS header & string scanners), PowerShell (`Format-Hex`, `Expand-Archive`), or `tar` / `7z` if installed.
  - Clearly inform the Coordinator / user which Linux firmware/reverse toolchains are unavailable under Windows host fallback, and recommend running firmware and ELF challenges in a **Docker sandbox or a Linux environment with standard analysis toolchains** (such as a Docker container or Linux host/VM) so `saturn-sandbox` / native tooling is available.

## 5. Challenge Ledger Hygiene

- Persist verified facts (architecture, offsets, magic bytes, extracted paths, crypto keys/constants) and falsified hypotheses via `ctf_record_fact` and `ctf_record_hypothesis`.
- If a ledger or board tool returns `CHALLENGE_SCOPE_REQUIRED` indicating an unbound or unregistered `workSubpath`, stop retrying ledger calls immediately; report findings directly or notify `main` once via `team_notify_parent`.
