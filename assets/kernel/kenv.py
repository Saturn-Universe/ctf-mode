#!/usr/bin/env python3
"""Minimalist Linux Kernel Pwn helper for ctf-mode (Python 3 stdlib only).

Subcommands:
  init     Triage kernel assets, unpack rootfs, generate start.sh/pack.sh/gdb.sh/exp.c.
  pack     Static-compile exp.c (musl/gcc fallback), build rootfs.debug.cpio and exp.gz.
  gdb-cmd  Generate add-symbol-file arguments for a loaded .ko and refresh gdb.sh.
  chunk    Emit serial-safe base64 upload commands for remote delivery.
  clean    Remove bulky temporary artifacts (rootfs_debug, rootfs.debug.cpio, vmlinux).
"""

from __future__ import annotations

import argparse
import base64
import bz2
import gzip
import json
import lzma
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

GENERATED_NAMES = {
    "kenv.py",
    "start.sh",
    "pack.sh",
    "gdb.sh",
    "gdbscript.sh",
    "exp",
    "exp.c",
    "exp.gz",
    "init.debug",
    "rootfs.debug.cpio",
    "vmlinux",
    ".gdb-module-args",
    ".kenv-state.json",
}

GENERATED_DIRS = {"rootfs_debug", ".rootfs_pack_tmp"}

EXP_C_TEMPLATE = """#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static void die(const char *msg) {
    perror(msg);
    exit(1);
}

int main(void) {
    puts("[*] exp started");
    return 0;
}
"""

GDBSCRIPT_TEMPLATE = """# Example breakpoints (comments starting with # are stripped by gdb.sh)
# b *0xffffffffc0000000
# c
"""


def _read_magic(path: Path, size: int = 64) -> bytes:
    try:
        with path.open("rb") as f:
            return f.read(size)
    except OSError:
        return b""


def _is_cpio_magic(data: bytes) -> bool:
    return data.startswith((b"070701", b"070702", b"070707"))


def _detect_compression(path: Path) -> str:
    magic = _read_magic(path, 16)
    if magic.startswith(b"\x1f\x8b"):
        return "gzip"
    if magic.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if magic.startswith(b"BZh"):
        return "bz2"
    if magic.startswith(b"\x28\xb5\x2f\xfd"):
        return "zstd"
    if magic.startswith(b"\x04\x22\x4d\x18"):
        return "lz4"
    if _is_cpio_magic(magic):
        return "none"
    suffixes = "".join(path.suffixes).lower()
    if suffixes.endswith(".gz"):
        return "gzip"
    if suffixes.endswith(".xz"):
        return "xz"
    if suffixes.endswith(".bz2"):
        return "bz2"
    if suffixes.endswith(".zst"):
        return "zstd"
    if suffixes.endswith(".lz4"):
        return "lz4"
    return "none"


def _is_kernel_image(path: Path) -> bool:
    name = path.name.lower()
    if any(
        name == prefix or name.startswith(prefix)
        for prefix in ("bzimage", "vmlinuz", "zimage", "uimage")
    ) or path.name == "Image":
        return True
    magic = _read_magic(path, 520)
    if len(magic) >= 518 and magic[514:518] == b"HdrS":
        return True
    if len(magic) >= 60 and magic[56:60] == b"ARMd":
        return True
    return False


def _is_rootfs_archive(path: Path) -> bool:
    name = path.name.lower()
    if name in GENERATED_NAMES or ".origin" in name:
        return False
    if any(tok in name for tok in (".cpio", "rootfs", "initramfs", "initrd")):
        if name.endswith((".sh", ".txt", ".md", ".py", ".c")):
            return False
        return True
    return _is_cpio_magic(_read_magic(path, 8))


def _is_run_script(path: Path) -> bool:
    name = path.name.lower()
    if name in GENERATED_NAMES or ".origin" in name:
        return False
    if not name.endswith(".sh"):
        return False
    try:
        text = path.read_text("utf-8", errors="ignore")
    except OSError:
        return False
    return "qemu-system-" in text


def _candidate_files(work_dir: Path) -> list[Path]:
    found: list[Path] = []
    for base in (work_dir, work_dir / "attachments"):
        if not base.is_dir():
            continue
        for entry in sorted(base.iterdir(), key=lambda p: p.name):
            if entry.is_file() and entry.name not in GENERATED_NAMES:
                found.append(entry)
    return found


def discover_assets(work_dir: Path) -> dict[str, Any]:
    files = _candidate_files(work_dir)
    kernel: Path | None = None
    rootfs: Path | None = None
    run_script: Path | None = None
    modules: list[Path] = []

    for f in files:
        if f.suffix == ".ko":
            modules.append(f)
        if run_script is None and _is_run_script(f):
            run_script = f
        if kernel is None and _is_kernel_image(f):
            kernel = f
        if rootfs is None and _is_rootfs_archive(f):
            rootfs = f

    return {
        "kernel": kernel,
        "rootfs": rootfs,
        "run_script": run_script,
        "modules": modules,
    }


def _decompress_to_bytes(path: Path) -> bytes:
    comp = _detect_compression(path)
    raw = path.read_bytes()
    if comp == "none":
        return raw
    if comp == "gzip":
        return gzip.decompress(raw)
    if comp == "xz":
        return lzma.decompress(raw)
    if comp == "bz2":
        return bz2.decompress(raw)
    if comp in ("zstd", "lz4"):
        tool = "zstd" if comp == "zstd" else "lz4"
        if shutil.which(tool):
            proc = subprocess.run([tool, "-dc", str(path)], check=True, capture_output=True)
            return proc.stdout
        raise RuntimeError(f"Rootfs uses {comp} compression, but `{tool}` is not installed.")
    return raw


def _unpack_cpio_python(data: bytes, dest: Path) -> None:
    """Pure-Python newc (070701/070702) CPIO extractor with path traversal protection."""
    dest_resolved = dest.resolve()
    pos = 0
    total = len(data)
    while pos + 110 <= total:
        magic = data[pos : pos + 6]
        if magic not in (b"070701", b"070702"):
            raise RuntimeError(f"Unsupported CPIO header magic at offset {pos}: {magic!r}")
        fields = [int(data[pos + 6 + i * 8 : pos + 14 + i * 8], 16) for i in range(13)]
        mode, filesize, namesize = fields[1], fields[6], fields[11]
        pos += 110
        raw_name = data[pos : pos + namesize].rstrip(b"\x00").decode("utf-8", errors="surrogateescape")
        pos = (pos + namesize + 3) & ~3
        filedata = data[pos : pos + filesize]
        pos = (pos + filesize + 3) & ~3

        if raw_name == "TRAILER!!!":
            break
        rel = raw_name.lstrip("/")
        if not rel or rel == ".":
            continue
        target = (dest_resolved / rel).resolve()
        if target != dest_resolved and dest_resolved not in target.parents:
            continue

        ftype = stat.S_IFMT(mode)
        perm = stat.S_IMODE(mode)
        target.parent.mkdir(parents=True, exist_ok=True)
        if ftype == stat.S_IFDIR:
            target.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(target, perm or 0o755)
            except OSError:
                pass
        elif ftype == stat.S_IFLNK:
            link_target = filedata.decode("utf-8", errors="surrogateescape")
            if target.exists() or target.is_symlink():
                target.unlink()
            os.symlink(link_target, target)
        elif ftype == stat.S_IFREG:
            if target.exists() or target.is_symlink():
                target.unlink()
            target.write_bytes(filedata)
            try:
                os.chmod(target, perm or 0o644)
            except OSError:
                pass
        # Character/block devices and FIFOs are skipped in unprivileged extraction;
        # devtmpfs inside QEMU recreates standard /dev nodes at boot.


def unpack_rootfs(rootfs_path: Path, dest_dir: Path) -> str:
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    cpio_bytes = _decompress_to_bytes(rootfs_path)
    if shutil.which("cpio"):
        proc = subprocess.run(
            ["cpio", "-id", "--no-absolute-filenames", "--quiet"],
            input=cpio_bytes,
            cwd=str(dest_dir),
            capture_output=True,
        )
        if proc.returncode == 0:
            return "cpio"
    _unpack_cpio_python(cpio_bytes, dest_dir)
    return "python-newc"


def _pack_cpio_python(src_dir: Path, out_path: Path) -> None:
    """Pure-Python newc (070701) CPIO packer with deterministic uid/gid=0 ownership."""
    chunks: list[bytes] = []
    ino = 1

    def add_entry(rel_name: str, mode: int, payload: bytes) -> None:
        nonlocal ino
        name_bytes = rel_name.encode("utf-8", errors="surrogateescape") + b"\x00"
        header = (
            "070701"
            f"{ino:08x}"
            f"{mode:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{1:08x}"
            f"{0:08x}"
            f"{len(payload):08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{0:08x}"
            f"{len(name_bytes):08x}"
            f"{0:08x}"
        ).encode("ascii")
        ino += 1
        entry = header + name_bytes
        pad = (-len(entry)) & 3
        entry += b"\x00" * pad
        entry += payload
        pad2 = (-len(payload)) & 3
        entry += b"\x00" * pad2
        chunks.append(entry)

    add_entry(".", stat.S_IFDIR | 0o755, b"")
    for root, dirs, files in os.walk(src_dir):
        dirs.sort()
        files.sort()
        rel_root = Path(root).relative_to(src_dir)
        for name in dirs + files:
            full = Path(root) / name
            rel = (rel_root / name).as_posix()
            st = full.lstat()
            if stat.S_ISLNK(st.st_mode):
                target = os.readlink(full).encode("utf-8", errors="surrogateescape")
                add_entry(rel, stat.S_IFLNK | 0o777, target)
            elif stat.S_ISDIR(st.st_mode):
                add_entry(rel, stat.S_IFDIR | stat.S_IMODE(st.st_mode), b"")
            elif stat.S_ISREG(st.st_mode):
                add_entry(rel, stat.S_IFREG | stat.S_IMODE(st.st_mode), full.read_bytes())

    add_entry("TRAILER!!!", 0, b"")
    out_path.write_bytes(b"".join(chunks))


def pack_rootfs(src_dir: Path, out_path: Path) -> str:
    if shutil.which("cpio"):
        rel_paths: list[bytes] = [b"."]
        for root, dirs, files in os.walk(src_dir):
            dirs.sort()
            files.sort()
            rel_root = Path(root).relative_to(src_dir)
            for name in dirs + files:
                rel_paths.append((rel_root / name).as_posix().encode("utf-8", errors="surrogateescape"))
        listing = b"\x00".join(rel_paths) + b"\x00"
        for extra in (["-R", "0:0"], []):
            proc = subprocess.run(
                ["cpio", "--null", "-o", "-H", "newc", "--quiet", *extra],
                input=listing,
                cwd=str(src_dir),
                capture_output=True,
            )
            if proc.returncode == 0 and proc.stdout:
                out_path.write_bytes(proc.stdout)
                return f"cpio{' -R 0:0' if extra else ''}"
    _pack_cpio_python(src_dir, out_path)
    return "python-newc"


def parse_run_script(run_script: Path | None) -> dict[str, Any]:
    info: dict[str, Any] = {
        "arch": "x86_64",
        "qemu_bin": "qemu-system-x86_64",
        "memory": "128M",
        "cpu": None,
        "append": "console=ttyS0 oops=panic panic=1 quiet",
        "has_kvm": False,
        "mitigations": {
            "kaslr": True,
            "smep": False,
            "smap": False,
            "kpti": True,
            "oops_panic": False,
        },
        "raw_command": None,
    }
    if not run_script or not run_script.is_file():
        return info

    text = run_script.read_text("utf-8", errors="ignore")
    joined = re.sub(r"\\\r?\n", " ", text)
    qemu_line = None
    for line in joined.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "qemu-system-" in stripped:
            qemu_line = stripped
            break
    if not qemu_line:
        return info

    info["raw_command"] = qemu_line
    m_bin = re.search(r"(qemu-system-([a-zA-Z0-9_]+))", qemu_line)
    if m_bin:
        info["qemu_bin"] = m_bin.group(1)
        info["arch"] = m_bin.group(2)

    try:
        tokens = shlex.split(qemu_line)
    except ValueError:
        tokens = qemu_line.split()

    def flag_value(flag: str) -> str | None:
        for i, tok in enumerate(tokens):
            if tok == flag and i + 1 < len(tokens):
                return tokens[i + 1]
        return None

    mem = flag_value("-m")
    if mem:
        info["memory"] = mem
    cpu = flag_value("-cpu")
    if cpu:
        info["cpu"] = cpu
    append = flag_value("-append")
    if append:
        info["append"] = append

    info["has_kvm"] = any(
        tok in ("-enable-kvm", "--enable-kvm") or "kvm" in tok.lower()
        for tok in tokens
        if tok.startswith("-") or tok == "kvm"
    )
    append_lower = (info["append"] or "").lower()
    cpu_lower = (info["cpu"] or "").lower()
    info["mitigations"] = {
        "kaslr": "nokaslr" not in append_lower,
        "smep": ("+smep" in cpu_lower or "smep" in append_lower) and "nosmep" not in append_lower,
        "smap": ("+smap" in cpu_lower or "smap" in append_lower) and "nosmap" not in append_lower,
        "kpti": not any(tok in append_lower for tok in ("nopti", "pti=off", "kpti=0")),
        "oops_panic": "oops=panic" in append_lower,
    }
    return info


def parse_init_script(rootfs_dir: Path) -> dict[str, Any]:
    candidates = [
        rootfs_dir / "init",
        rootfs_dir / "etc" / "init.d" / "rcS",
    ]
    init_path = next((p for p in candidates if p.is_file()), None)
    ko_files = sorted(p.relative_to(rootfs_dir).as_posix() for p in rootfs_dir.rglob("*.ko"))
    summary: dict[str, Any] = {
        "init_path": init_path.relative_to(rootfs_dir).as_posix() if init_path else None,
        "ko_files": ko_files,
        "insmod_lines": [],
        "device_lines": [],
        "flag_lines": [],
        "shell_lines": [],
        "restrictions": [],
    }
    if not init_path:
        return summary

    text = init_path.read_text("utf-8", errors="ignore")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(r"\b(insmod|modprobe)\b", line):
            summary["insmod_lines"].append(line)
        if re.search(r"\b(mknod|chmod|chown)\b", line) and "/dev/" in line:
            summary["device_lines"].append(line)
        if "flag" in line.lower() or "/dev/sd" in line or "/dev/vd" in line:
            summary["flag_lines"].append(line)
        if any(k in line for k in ("kptr_restrict", "dmesg_restrict", "perf_event_paranoid")):
            summary["restrictions"].append(line)
        if any(k in line for k in ("setsid", "cttyhack", "setuidgid", "/bin/sh", "su ")):
            summary["shell_lines"].append(line)
    return summary


def build_debug_init(
    rootfs_dir: Path,
    init_summary: dict[str, Any],
    extra_modules: list[Path] | None = None,
) -> str:
    init_rel = init_summary.get("init_path")
    module_names = sorted(
        {
            *[Path(ko).stem for ko in init_summary.get("ko_files", [])],
            *[m.stem for m in (extra_modules or [])],
        }
    )
    debug_banner = [
        "# --- kenv.py debug helpers ---",
        "echo 0 > /proc/sys/kernel/kptr_restrict 2>/dev/null || true",
        "echo 0 > /proc/sys/kernel/dmesg_restrict 2>/dev/null || true",
        'echo "[kenv] key symbols:"',
        "grep -wE '_text|prepare_kernel_cred|commit_creds|modprobe_path' /proc/kallsyms 2>/dev/null || true",
    ]
    for mod in module_names:
        debug_banner.extend(
            [
                f'if [ -d /sys/module/{mod}/sections ]; then',
                f'  echo "[kenv] module {mod} sections:"',
                f"  grep '' /sys/module/{mod}/sections/.text /sys/module/{mod}/sections/.data /sys/module/{mod}/sections/.bss /sys/module/{mod}/sections/.rodata* 2>/dev/null || true",
                "fi",
            ]
        )

    debug_shell = "setsid /bin/cttyhack /bin/sh 2>/dev/null || setsid cttyhack /bin/sh 2>/dev/null || /bin/sh"
    if init_rel and (rootfs_dir / init_rel).is_file():
        orig = (rootfs_dir / init_rel).read_text("utf-8", errors="ignore")
        lines = orig.splitlines()
        out: list[str] = []
        inserted_banner = False
        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                out.append(line)
                continue
            if any(k in stripped for k in ("kptr_restrict", "dmesg_restrict")):
                out.append(f"# [kenv disabled] {line}")
                continue
            if not inserted_banner and any(
                k in stripped for k in ("setsid", "cttyhack", "setuidgid", "exec /bin/sh", "/bin/sh")
            ):
                out.extend(debug_banner)
                inserted_banner = True
                # Launch root shell in debug mode while preserving original line as comment
                out.append(f"# [kenv original shell] {line}")
                out.append(debug_shell)
                continue
            out.append(line)
        if not inserted_banner:
            out.extend(debug_banner)
            out.append(debug_shell)
        return "\n".join(out) + "\n"

    return (
        "#!/bin/sh\n"
        "mount -t proc proc /proc\n"
        "mount -t sysfs sysfs /sys\n"
        "mount -t devtmpfs devtmpfs /dev\n"
        "mount -t tmpfs tmpfs /tmp\n"
        + "\n".join(debug_banner)
        + f"\n{debug_shell}\n"
        "poweroff -d 0 -f\n"
    )


def build_debug_start_sh(
    work_dir: Path,
    assets: dict[str, Any],
    run_info: dict[str, Any],
) -> str:
    kernel_path = assets["kernel"]
    kernel_rel = kernel_path.relative_to(work_dir).as_posix() if kernel_path else "bzImage"
    qemu_bin = run_info["qemu_bin"]
    mem = run_info["memory"]
    append = run_info["append"] or "console=ttyS0 oops=panic panic=1 quiet"
    if "nokaslr" not in append.lower():
        append = re.sub(r"\bkaslr\b", "nokaslr", append)
        if "nokaslr" not in append.lower():
            append = f"{append} nokaslr".strip()

    extra_args: list[str] = []
    if run_info.get("raw_command"):
        try:
            tokens = shlex.split(run_info["raw_command"])
        except ValueError:
            tokens = []
        skip_next = False
        for i, tok in enumerate(tokens[1:], start=1):
            if skip_next:
                skip_next = False
                continue
            if tok in ("-kernel", "-initrd", "-m", "-cpu", "-append", "-monitor", "-gdb"):
                skip_next = True
                continue
            if tok in ("-enable-kvm", "--enable-kvm", "-nographic", "-no-reboot", "-s", "-S"):
                continue
            if tok in ("-accel",):
                nxt = tokens[i + 1] if i + 1 < len(tokens) else ""
                if "kvm" in nxt.lower():
                    skip_next = True
                    continue
            extra_args.append(tok)

    cpu_spec = run_info.get("cpu") or ("qemu64,+smep,+smap" if run_info["arch"] == "x86_64" else "")
    tcg_cpu = re.sub(r"\bhost\b", "qemu64", cpu_spec) if cpu_spec else ""

    extra_block = ""
    if extra_args:
        extra_block = "    " + " ".join(shlex.quote(a) for a in extra_args) + " \\\n"

    cpu_block = ""
    if cpu_spec:
        cpu_block = (
            f'CPU_ARG="{tcg_cpu}"\n'
            'if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then\n'
            '  KVM_ARGS="-enable-kvm"\n'
            f'  CPU_ARG="{cpu_spec}"\n'
            "fi\n"
        )
        cpu_flag = '    -cpu "$CPU_ARG" \\\n'
    else:
        cpu_block = (
            'if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then\n'
            '  KVM_ARGS="-enable-kvm"\n'
            "fi\n"
        )
        cpu_flag = ""

    return (
        "#!/bin/sh\n"
        "set -eu\n"
        'GDB_PORT="${GDB_PORT:-1234}"\n'
        'KVM_ARGS=""\n'
        f"{cpu_block}"
        f"exec {qemu_bin} \\\n"
        "    $KVM_ARGS \\\n"
        f"    -m {shlex.quote(mem)} \\\n"
        f"{cpu_flag}"
        f"    -kernel {shlex.quote(kernel_rel)} \\\n"
        "    -initrd rootfs.debug.cpio \\\n"
        "    -nographic \\\n"
        "    -monitor none \\\n"
        "    -no-reboot \\\n"
        f"{extra_block}"
        f"    -append {shlex.quote(append)} \\\n"
        '    -gdb "tcp::${GDB_PORT}" \\\n'
        '    "$@"\n'
    )


def build_gdb_sh(work_dir: Path, port: int = 1234) -> str:
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        f'GDB_PORT="${{GDB_PORT:-{port}}}"\n'
        'GDB_BIN="$(command -v gdb-multiarch || command -v gdb || true)"\n'
        'if [ -z "$GDB_BIN" ]; then\n'
        '  echo "[kenv] gdb not found" >&2\n'
        "  exit 1\n"
        "fi\n"
        'MOD_EX=""\n'
        'if [ -f .gdb-module-args ]; then\n'
        '  MOD_EX="$(cat .gdb-module-args)"\n'
        "fi\n"
        'SCRIPT_ARGS=""\n'
        'if [ -f gdbscript.sh ]; then\n'
        '  sed \'s/#.*//g\' gdbscript.sh > /tmp/.kenv-gdbscript.gdb\n'
        '  SCRIPT_ARGS="-x /tmp/.kenv-gdbscript.gdb"\n'
        "fi\n"
        'VMLINUX_ARG=""\n'
        '[ -f vmlinux ] && VMLINUX_ARG="vmlinux"\n'
        'if [ -n "$MOD_EX" ]; then\n'
        '  exec "$GDB_BIN" -q $VMLINUX_ARG -ex "target remote 127.0.0.1:${GDB_PORT}" -ex "$MOD_EX" $SCRIPT_ARGS "$@"\n'
        "else\n"
        '  exec "$GDB_BIN" -q $VMLINUX_ARG -ex "target remote 127.0.0.1:${GDB_PORT}" $SCRIPT_ARGS "$@"\n'
        "fi\n"
    )


def build_pack_sh() -> str:
    return '#!/bin/sh\nset -eu\nexec python3 "$(dirname "$0")/kenv.py" pack "$@"\n'


def extract_vmlinux(kernel_path: Path, out_path: Path) -> dict[str, Any]:
    tool = shutil.which("extract-vmlinux")
    if tool:
        proc = subprocess.run([tool, str(kernel_path)], capture_output=True)
        if proc.returncode == 0 and proc.stdout.startswith(b"\x7fELF"):
            out_path.write_bytes(proc.stdout)
            return {"extracted": True, "method": "extract-vmlinux", "size": len(proc.stdout)}

    blob = kernel_path.read_bytes()
    if blob.startswith(b"\x7fELF"):
        out_path.write_bytes(blob)
        return {"extracted": True, "method": "direct-elf", "size": len(blob)}

    decompressors = [
        ("gzip", b"\x1f\x8b\x08", lambda b: gzip.decompress(b)),
        ("xz", b"\xfd7zXZ\x00", lambda b: lzma.decompress(b)),
        ("bz2", b"BZh", lambda b: bz2.decompress(b)),
    ]
    for name, sig, fn in decompressors:
        offset = 0
        while True:
            idx = blob.find(sig, offset)
            if idx < 0:
                break
            offset = idx + 1
            try:
                raw = fn(blob[idx:])
                if raw.startswith(b"\x7fELF"):
                    out_path.write_bytes(raw)
                    return {"extracted": True, "method": f"python-{name}@{idx}", "size": len(raw)}
            except Exception:
                continue
    return {"extracted": False, "reason": "no embedded ELF stream found"}


def detect_compiler(arch: str, preferred: str | None = None) -> str | None:
    if preferred:
        return preferred if shutil.which(preferred) or Path(preferred).is_file() else None
    candidates: list[str] = []
    if arch in ("x86_64", "amd64"):
        candidates.extend(
            [
                "x86_64-linux-musl-gcc",
                "/usr/local/linux-musl-cross/x86_64-linux-musl-cross/bin/x86_64-linux-musl-gcc",
                "musl-gcc",
                "gcc",
                "clang",
            ]
        )
    elif arch in ("aarch64", "arm64"):
        candidates.extend(["aarch64-linux-musl-gcc", "aarch64-linux-gnu-gcc", "gcc"])
    elif arch == "arm":
        candidates.extend(["arm-linux-musleabi-gcc", "arm-linux-gnueabi-gcc", "gcc"])
    else:
        candidates.extend([f"{arch}-linux-musl-gcc", f"{arch}-linux-gnu-gcc", "musl-gcc", "gcc"])

    for cand in candidates:
        if "/" in cand:
            if Path(cand).is_file() and os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def _write_executable(path: Path, content: str, force: bool = True) -> bool:
    if path.exists() and not force:
        return False
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(0o755)
    return True


def cmd_init(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).resolve()
    assets = discover_assets(work_dir)
    run_info = parse_run_script(assets["run_script"])
    rootfs_dir = work_dir / "rootfs_debug"

    unpack_method = None
    if assets["rootfs"]:
        unpack_method = unpack_rootfs(assets["rootfs"], rootfs_dir)
    else:
        rootfs_dir.mkdir(parents=True, exist_ok=True)

    init_summary = parse_init_script(rootfs_dir)
    init_rel = init_summary.get("init_path") or "init"
    init_target = rootfs_dir / init_rel
    if init_summary["init_path"]:
        orig_backup = rootfs_dir / ".kenv-init.origin"
        if not orig_backup.exists():
            shutil.copy2(init_target, orig_backup)

    debug_init_text = build_debug_init(rootfs_dir, init_summary, assets["modules"])
    _write_executable(work_dir / "init.debug", debug_init_text, force=args.force or not (work_dir / "init.debug").exists())

    # Apply init.debug into rootfs_debug and create initial rootfs.debug.cpio
    init_target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(work_dir / "init.debug", init_target)
    init_target.chmod(0o755)
    pack_method = pack_rootfs(rootfs_dir, work_dir / "rootfs.debug.cpio")

    _write_executable(work_dir / "start.sh", build_debug_start_sh(work_dir, assets, run_info), force=True)
    _write_executable(work_dir / "pack.sh", build_pack_sh(), force=True)
    _write_executable(work_dir / "gdb.sh", build_gdb_sh(work_dir), force=args.force or not (work_dir / "gdb.sh").exists())

    exp_c = work_dir / "exp.c"
    if not exp_c.exists() or args.force:
        exp_c.write_text(EXP_C_TEMPLATE, encoding="utf-8", newline="\n")
    gdbscript = work_dir / "gdbscript.sh"
    if not gdbscript.exists() or args.force:
        gdbscript.write_text(GDBSCRIPT_TEMPLATE, encoding="utf-8", newline="\n")

    vmlinux_result = None
    if args.extract_vmlinux and assets["kernel"]:
        vmlinux_result = extract_vmlinux(assets["kernel"], work_dir / "vmlinux")

    state = {
        "arch": run_info["arch"],
        "kernel": assets["kernel"].relative_to(work_dir).as_posix() if assets["kernel"] else None,
        "rootfs": assets["rootfs"].relative_to(work_dir).as_posix() if assets["rootfs"] else None,
        "run_script": assets["run_script"].relative_to(work_dir).as_posix() if assets["run_script"] else None,
        "workspace_modules": [m.relative_to(work_dir).as_posix() for m in assets["modules"]],
        "rootfs_modules": init_summary["ko_files"],
        "mitigations": run_info["mitigations"],
        "kvm_available": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "compiler": detect_compiler(run_info["arch"]),
        "unpack_method": unpack_method,
        "pack_method": pack_method,
        "init_summary": init_summary,
        "vmlinux": vmlinux_result,
    }
    (work_dir / ".kenv-state.json").write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(state, indent=2))
    return 0


def cmd_pack(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).resolve()
    state_path = work_dir / ".kenv-state.json"
    state = json.loads(state_path.read_text("utf-8")) if state_path.is_file() else {}
    arch = args.arch or state.get("arch", "x86_64")
    rootfs_dir = work_dir / "rootfs_debug"
    if not rootfs_dir.is_dir():
        print("[kenv] rootfs_debug/ not found; run `python3 kenv.py init` first.", file=sys.stderr)
        return 1

    compiled_info: dict[str, Any] | None = None
    src_path = work_dir / args.src
    out_bin = work_dir / args.out
    if not args.skip_compile:
        if not src_path.is_file():
            print(f"[kenv] source file not found: {src_path}", file=sys.stderr)
            return 1
        cc = detect_compiler(arch, args.cc or os.environ.get("CC"))
        if not cc:
            print(f"[kenv] no C compiler found for arch={arch}", file=sys.stderr)
            return 1
        flag_attempts = [
            ["-O2", "-static", "-no-pie", "-s"],
            ["-O2", "-static", "-s"],
            ["-O2", "-static"],
            ["-O2"],
        ]
        last_err = ""
        used_flags: list[str] | None = None
        extra = shlex.split(args.cflags) if args.cflags else []
        for flags in flag_attempts:
            cmd = [cc, *flags, *extra, str(src_path), "-o", str(out_bin)]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode == 0:
                used_flags = [*flags, *extra]
                break
            last_err = proc.stderr.strip()
        if used_flags is None:
            print(f"[kenv] compilation failed:\n{last_err}", file=sys.stderr)
            return 1

        raw_bytes = out_bin.read_bytes()
        gz_path = work_dir / f"{args.out}.gz"
        gz_bytes = gzip.compress(raw_bytes, compresslevel=9)
        gz_path.write_bytes(gz_bytes)
        compiled_info = {
            "compiler": cc,
            "flags": used_flags,
            "binary": out_bin.name,
            "size": len(raw_bytes),
            "gzip": gz_path.name,
            "gzip_size": len(gz_bytes),
        }

    if out_bin.is_file():
        dst_exp = rootfs_dir / out_bin.name
        shutil.copy2(out_bin, dst_exp)
        dst_exp.chmod(0o755)

    # Select init flavor: debug (default) vs original low-priv init
    init_rel = (state.get("init_summary") or {}).get("init_path") or "init"
    init_target = rootfs_dir / init_rel
    init_target.parent.mkdir(parents=True, exist_ok=True)
    if args.mode == "real" and (rootfs_dir / ".kenv-init.origin").is_file():
        shutil.copy2(rootfs_dir / ".kenv-init.origin", init_target)
        init_target.chmod(0o755)
    elif args.mode == "debug" and (work_dir / "init.debug").is_file():
        shutil.copy2(work_dir / "init.debug", init_target)
        init_target.chmod(0o755)

    out_cpio = work_dir / args.rootfs_out
    method = pack_rootfs(rootfs_dir, out_cpio)
    result = {
        "mode": args.mode,
        "rootfs": out_cpio.name,
        "rootfs_size": out_cpio.stat().st_size,
        "pack_method": method,
        "compiled": compiled_info,
    }
    print(json.dumps(result, indent=2))
    return 0


def parse_sections_dump(text: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    current_name: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        # Format 1: /sys/module/foo/sections/.text:0xffffffffc0000000
        m_grep = re.match(r"^(?:.*/)?(\.[A-Za-z0-9_.\-]+)\s*[:=]\s*(0x[0-9a-fA-F]+)$", line)
        if m_grep:
            sections[m_grep.group(1)] = m_grep.group(2)
            continue
        # Format 2: head -n 1 ==> /sys/module/foo/sections/.text <==
        m_head = re.match(r"^==>\s*(?:.*/)?(\.[A-Za-z0-9_.\-]+)\s*<==$", line)
        if m_head:
            current_name = m_head.group(1)
            continue
        if current_name and re.match(r"^0x[0-9a-fA-F]+$", line):
            sections[current_name] = line
            current_name = None
            continue
        # Format 3: .text 0xffffffffc0000000
        m_pair = re.match(r"^(\.[A-Za-z0-9_.\-]+)\s+(0x[0-9a-fA-F]+)$", line)
        if m_pair:
            sections[m_pair.group(1)] = m_pair.group(2)
    return sections


def cmd_gdb_cmd(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).resolve()
    sections: dict[str, str] = {}
    if args.sections_file:
        raw = sys.stdin.read() if args.sections_file == "-" else Path(args.sections_file).read_text("utf-8", errors="ignore")
        sections.update(parse_sections_dump(raw))
    if args.text:
        sections[".text"] = args.text
    if not sections:
        print("[kenv] provide --text <addr> or --sections-file <dump>", file=sys.stderr)
        return 1

    parts = [f"add-symbol-file {args.module}"]
    if ".text" in sections:
        parts.append(sections[".text"])
    for name in sorted(k for k in sections if k != ".text"):
        parts.append(f"-s {name} {sections[name]}")
    gdb_ex = " ".join(parts)
    (work_dir / ".gdb-module-args").write_text(gdb_ex + "\n", encoding="utf-8")
    _write_executable(work_dir / "gdb.sh", build_gdb_sh(work_dir, port=args.port), force=True)
    print(json.dumps({"gdb_ex": gdb_ex, "sections": sections, "gdb_sh": "gdb.sh"}, indent=2))
    return 0


def cmd_chunk(args: argparse.Namespace) -> int:
    src = Path(args.file)
    if not src.is_file():
        print(f"[kenv] file not found: {src}", file=sys.stderr)
        return 1
    raw = src.read_bytes()
    use_gzip = args.gzip or src.suffix == ".gz"
    payload = raw if src.suffix == ".gz" else (gzip.compress(raw, compresslevel=9) if use_gzip else raw)
    b64 = base64.b64encode(payload).decode("ascii")
    size = max(64, int(args.chunk_size))
    chunks = [b64[i : i + size] for i in range(0, len(b64), size)]
    remote = args.remote_path
    b64_path = f"{remote}.b64"
    commands = [f"rm -f {shlex.quote(remote)} {shlex.quote(b64_path)}"]
    for part in chunks:
        commands.append(f"echo '{part}' >> {shlex.quote(b64_path)}")
    if use_gzip:
        commands.append(
            f"base64 -d {shlex.quote(b64_path)} | gzip -d > {shlex.quote(remote)} && chmod +x {shlex.quote(remote)} && rm -f {shlex.quote(b64_path)}"
        )
    else:
        commands.append(
            f"base64 -d {shlex.quote(b64_path)} > {shlex.quote(remote)} && chmod +x {shlex.quote(remote)} && rm -f {shlex.quote(b64_path)}"
        )

    if args.json:
        print(
            json.dumps(
                {
                    "file": src.name,
                    "gzip": use_gzip,
                    "payload_bytes": len(payload),
                    "chunk_count": len(chunks),
                    "commands": commands,
                },
                indent=2,
            )
        )
    else:
        print("\n".join(commands))
    return 0


def cmd_clean(args: argparse.Namespace) -> int:
    work_dir = Path(args.work_dir).resolve()
    removed: list[str] = []
    for name in ("rootfs_debug", "rootfs.debug.cpio", "vmlinux", "exp.gz", ".gdb-module-args"):
        target = work_dir / name
        if target.is_dir():
            shutil.rmtree(target)
            removed.append(name)
        elif target.exists():
            target.unlink()
            removed.append(name)
    print(json.dumps({"removed": removed}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Minimalist Linux Kernel Pwn helper (kenv.py)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Triage assets, unpack rootfs, and generate debug scripts")
    p_init.add_argument("--work-dir", default=".")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing exp.c/gdbscript.sh/init.debug")
    p_init.add_argument("--extract-vmlinux", action="store_true", help="Extract vmlinux from kernel image")
    p_init.set_defaults(func=cmd_init)

    p_pack = sub.add_parser("pack", help="Compile exp.c and rebuild rootfs.debug.cpio + exp.gz")
    p_pack.add_argument("--work-dir", default=".")
    p_pack.add_argument("--src", default="exp.c")
    p_pack.add_argument("--out", default="exp")
    p_pack.add_argument("--rootfs-out", default="rootfs.debug.cpio")
    p_pack.add_argument("--mode", choices=("debug", "real"), default="debug")
    p_pack.add_argument("--arch", default=None)
    p_pack.add_argument("--cc", default=None)
    p_pack.add_argument("--cflags", default="")
    p_pack.add_argument("--skip-compile", action="store_true")
    p_pack.set_defaults(func=cmd_pack)

    p_gdb = sub.add_parser("gdb-cmd", help="Configure add-symbol-file for a kernel module")
    p_gdb.add_argument("module", help="Path to module .ko file")
    p_gdb.add_argument("--work-dir", default=".")
    p_gdb.add_argument("--text", default=None, help="Module .text base address (e.g. 0xffffffffc0000000)")
    p_gdb.add_argument("--sections-file", default=None, help="File with /sys/module/<mod>/sections/* dump, or '-' for stdin")
    p_gdb.add_argument("--port", type=int, default=1234)
    p_gdb.set_defaults(func=cmd_gdb_cmd)

    p_chunk = sub.add_parser("chunk", help="Emit serial-safe base64 upload commands")
    p_chunk.add_argument("file", help="Local binary or .gz file to upload")
    p_chunk.add_argument("--remote-path", default="/tmp/exp")
    p_chunk.add_argument("--chunk-size", type=int, default=768)
    p_chunk.add_argument("--gzip", action="store_true", help="Gzip before encoding (auto for .gz files)")
    p_chunk.add_argument("--json", action="store_true")
    p_chunk.set_defaults(func=cmd_chunk)

    p_clean = sub.add_parser("clean", help="Remove bulky temporary debug artifacts")
    p_clean.add_argument("--work-dir", default=".")
    p_clean.set_defaults(func=cmd_clean)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
