#!/usr/bin/env python3
"""
Saturn GDB Bridge (runs inside GDB via `gdb -q -nx -ex "source saturn_gdb_bridge.py"`).
Communicates over stdin/stdout using framed JSON-RPC lines prefixed with @@SATURN_GDB_RPC@@.
"""

import base64
import glob
import hashlib
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import time
import traceback

import gdb

RPC_PREFIX = "@@SATURN_GDB_RPC@@"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

# Keep real stdio handles for JSON-RPC even if anything writes elsewhere.
CTRL_IN = sys.stdin
CTRL_OUT = sys.stdout


def strip_ansi(text):
    if not isinstance(text, str):
        return ""
    return ANSI_RE.sub("", text)


def send_rpc(obj):
    line = RPC_PREFIX + json.dumps(obj, ensure_ascii=False) + "\n"
    CTRL_OUT.write(line)
    CTRL_OUT.flush()


def hex_addr(val):
    if val is None:
        return None
    return f"0x{int(val) & 0xffffffffffffffff:x}"


# ---------------------------------------------------------------------------
# Auto libc / ld alignment (auto_patch_libc)
# ---------------------------------------------------------------------------

def _pick_exec_cache_root(binary_path=None):
    """
    Saturn worker containers mount /tmp with noexec, while /workspace is exec-capable.
    Prefer a writable directory under /workspace (or alongside binary_path), falling back to /tmp.
    """
    candidates = []
    if os.path.isdir("/workspace") and os.access("/workspace", os.W_OK):
        candidates.append("/workspace/.saturn-gdb-cache")
    if binary_path:
        bdir = os.path.dirname(os.path.abspath(binary_path))
        if os.path.isdir(bdir) and os.access(bdir, os.W_OK):
            candidates.append(os.path.join(bdir, ".saturn-gdb-cache"))
    candidates.append("/tmp/.saturn-gdb-cache")
    for root in candidates:
        try:
            os.makedirs(root, exist_ok=True)
            return root
        except OSError:
            continue
    return "/tmp/.saturn-gdb-cache"


UBUNTU_VER_RE = re.compile(r"Ubuntu GLIBC ([0-9]+\.[0-9]+-[0-9a-zA-Z.~+]+)")
DEBIAN_VER_RE = re.compile(r"Debian GLIBC ([0-9]+\.[0-9]+-[0-9a-zA-Z.~+]+)")


def detect_elf_arch(path):
    try:
        with open(path, "rb") as f:
            hdr = f.read(20)
        if hdr[:4] != b"\x7fELF":
            return None, None
        ei_class = hdr[4]
        e_machine = struct.unpack("<H", hdr[18:20])[0]
        if e_machine == 62:
            return "amd64", 8
        if e_machine == 3:
            return "i386", 4
        if e_machine == 183:
            return "arm64", 8
        if e_machine == 40:
            return "armhf", 4
        return ("amd64" if ei_class == 2 else "i386"), (8 if ei_class == 2 else 4)
    except Exception:
        return None, None


def find_bundled_libc(binary_path, explicit_libc=None):
    if explicit_libc and os.path.isfile(explicit_libc):
        return os.path.abspath(explicit_libc)
    bdir = os.path.dirname(os.path.abspath(binary_path))
    candidates = [
        os.path.join(bdir, "libc.so.6"),
        os.path.join(bdir, "libc.so"),
    ]
    candidates.extend(sorted(glob.glob(os.path.join(bdir, "libc-*.so*"))))
    candidates.extend(sorted(glob.glob(os.path.join(bdir, "libc.so.*"))))
    for c in candidates:
        if os.path.isfile(c):
            return os.path.abspath(c)
    return None


def find_bundled_ld(bdir):
    patterns = ["ld-linux*.so*", "ld-*.so*", "ld.so*"]
    for pat in patterns:
        for c in sorted(glob.glob(os.path.join(bdir, pat))):
            if os.path.isfile(c):
                return os.path.abspath(c)
    return None


def parse_libc_version(libc_path):
    try:
        with open(libc_path, "rb") as f:
            data = f.read()
        m = UBUNTU_VER_RE.search(data.decode("latin1", errors="ignore"))
        if m:
            return ("ubuntu", m.group(1))
        m = DEBIAN_VER_RE.search(data.decode("latin1", errors="ignore"))
        if m:
            return ("debian", m.group(1))
    except Exception:
        pass
    return (None, None)


def fetch_matching_ld(distro, version, arch, cache_root="/tmp/.saturn-gdb-cache"):
    if not distro or not version or not arch:
        return None, "unable to identify glibc distro/version/arch"
    safe_key = re.sub(r"[^0-9A-Za-z._+-]", "_", f"{distro}_{version}_{arch}")
    cache_dir = os.path.join(cache_root, "glibc", safe_key)
    cached_ld = os.path.join(cache_dir, "ld.so")
    if os.path.isfile(cached_ld) and os.path.getsize(cached_ld) > 0:
        return cached_ld, None

    os.makedirs(cache_dir, exist_ok=True)
    deb_name = f"libc6_{version}_{arch}.deb"
    urls = []
    if distro == "ubuntu":
        urls = [
            f"http://archive.ubuntu.com/ubuntu/pool/main/g/glibc/{deb_name}",
            f"http://security.ubuntu.com/ubuntu/pool/main/g/glibc/{deb_name}",
            f"http://old-releases.ubuntu.com/ubuntu/pool/main/g/glibc/{deb_name}",
            f"https://launchpad.net/ubuntu/+archive/primary/+files/{deb_name}",
        ]
    elif distro == "debian":
        urls = [
            f"http://deb.debian.org/debian/pool/main/g/glibc/{deb_name}",
            f"https://snapshot.debian.org/archive/debian/20240101T000000Z/pool/main/g/glibc/{deb_name}",
        ]

    deb_path = os.path.join(cache_dir, deb_name)
    extract_dir = os.path.join(cache_dir, "extract")
    last_err = "no mirror succeeded"
    for url in urls:
        try:
            res = subprocess.run(
                ["curl", "-fsSL", "--max-time", "25", "-o", deb_path, url],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if res.returncode == 0 and os.path.isfile(deb_path) and os.path.getsize(deb_path) > 10000:
                if os.path.exists(extract_dir):
                    shutil.rmtree(extract_dir, ignore_errors=True)
                os.makedirs(extract_dir, exist_ok=True)
                ext = subprocess.run(
                    ["dpkg-deb", "-x", deb_path, extract_dir],
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                if ext.returncode == 0:
                    # Find ld-*.so* or ld-linux-*.so*
                    found = []
                    for root, _, files in os.walk(extract_dir):
                        for fn in files:
                            if fn.startswith("ld-") and ".so" in fn:
                                fp = os.path.join(root, fn)
                                if not os.path.islink(fp):
                                    found.append(fp)
                    if found:
                        shutil.copy2(found[0], cached_ld)
                        os.chmod(cached_ld, 0o755)
                        shutil.rmtree(extract_dir, ignore_errors=True)
                        try:
                            os.remove(deb_path)
                        except OSError:
                            pass
                        return cached_ld, None
            last_err = f"fetch/extract failed for {url}"
        except Exception as exc:
            last_err = str(exc)
    return None, last_err


def auto_patch_binary(binary_path, explicit_libc=None, explicit_ld=None):
    """
    If a bundled libc.so.6 exists alongside binary_path, align a cached patched copy
    with matching ld.so + rpath using patchelf. Never modifies the original binary.
    """
    abs_bin = os.path.abspath(binary_path)
    info = {
        "attempted": False,
        "patched": False,
        "effective_binary": abs_bin,
        "libc_path": None,
        "ld_path": None,
        "libc_version": None,
        "cached": False,
        "warning": None,
    }
    libc_path = find_bundled_libc(abs_bin, explicit_libc)
    if not libc_path:
        return info

    info["attempted"] = True
    info["libc_path"] = libc_path

    if not shutil.which("patchelf"):
        info["warning"] = "patchelf not found in container"
        return info

    bdir = os.path.dirname(abs_bin)
    distro, version = parse_libc_version(libc_path)
    arch, _ = detect_elf_arch(abs_bin)
    if distro and version:
        info["libc_version"] = f"{distro}:{version}"

    cache_root = _pick_exec_cache_root(abs_bin)

    ld_path = None
    if explicit_ld and os.path.isfile(explicit_ld):
        ld_path = os.path.abspath(explicit_ld)
    else:
        ld_path = find_bundled_ld(bdir)

    if not ld_path:
        ld_path, err = fetch_matching_ld(distro, version, arch, cache_root=cache_root)
        if not ld_path:
            info["warning"] = f"could not obtain matching ld.so ({err}); falling back to original binary"
            return info

    # Content-addressed cache key for (binary, libc, ld)
    h = hashlib.sha256()
    for p in (abs_bin, libc_path, ld_path):
        st = os.stat(p)
        h.update(f"{p}:{st.st_size}:{int(st.st_mtime)}".encode())
    key = h.hexdigest()[:16]
    out_dir = os.path.join(cache_root, "patched", key)
    out_bin = os.path.join(out_dir, os.path.basename(abs_bin) + ".patched")
    out_ld = os.path.join(out_dir, "ld.so")
    out_libc = os.path.join(out_dir, "libc.so.6")

    if os.path.isfile(out_bin) and os.path.isfile(out_ld) and os.path.isfile(out_libc):
        info["patched"] = True
        info["cached"] = True
        info["effective_binary"] = out_bin
        info["ld_path"] = out_ld
        return info

    os.makedirs(out_dir, exist_ok=True)
    shutil.copy2(abs_bin, out_bin)
    shutil.copy2(libc_path, out_libc)
    shutil.copy2(ld_path, out_ld)
    os.chmod(out_bin, 0o755)
    os.chmod(out_libc, 0o755)
    os.chmod(out_ld, 0o755)

    res = subprocess.run(
        ["patchelf", "--set-interpreter", out_ld, "--set-rpath", out_dir, out_bin],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if res.returncode != 0:
        info["warning"] = f"patchelf failed: {res.stderr.strip()}"
        return info

    info["patched"] = True
    info["effective_binary"] = out_bin
    info["ld_path"] = out_ld
    return info


# ---------------------------------------------------------------------------
# GDB Session Controller
# ---------------------------------------------------------------------------

class GdbBridge:
    def __init__(self):
        self.binary = None
        self.effective_binary = None
        self.patch_info = None
        self.master_fd = None
        self.slave_fd = None
        self.slave_name = None
        self.max_output_chars = 12000
        self.bases = {}
        self.maps = []
        self._at_initial_starti = False
        self._logical_breakpoints = []
        self._setup_gdb_defaults()

    def _setup_gdb_defaults(self):
        cmds = [
            "set pagination off",
            "set confirm off",
            "set verbose off",
            "set print pretty off",
            "set disassembly-flavor intel",
            "set disable-randomization off",
            "set follow-fork-mode parent",
            "set detach-on-fork on",
        ]
        for c in cmds:
            try:
                gdb.execute(c, to_string=True)
            except Exception:
                pass

    def _ensure_pty(self):
        if self.master_fd is not None:
            return
        mfd, sfd = pty.openpty()
        # Put PTY into raw mode so binary input/output is not mangled or echoed.
        attrs = termios.tcgetattr(sfd)
        attrs[3] &= ~(termios.ECHO | termios.ICANON | termios.ISIG)
        attrs[0] &= ~(termios.ICRNL | termios.IXON)
        attrs[1] &= ~(termios.OPOST)
        termios.tcsetattr(sfd, termios.TCSANOW, attrs)
        self.master_fd = mfd
        self.slave_fd = sfd
        self.slave_name = os.ttyname(sfd)
        gdb.execute(f"set inferior-tty {self.slave_name}", to_string=True)

    def _drain_pty(self, wait_ms=30, max_bytes=8192):
        if self.master_fd is None:
            return ""
        chunks = []
        total = 0
        deadline = time.time() + (wait_ms / 1000.0)
        while total < max_bytes:
            rem = max(0.0, deadline - time.time())
            r, _, _ = select.select([self.master_fd], [], [], rem if not chunks else 0.005)
            if not r:
                break
            try:
                data = os.read(self.master_fd, min(4096, max_bytes - total))
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
        raw = b"".join(chunks)
        return raw.decode("utf-8", errors="replace")

    def _write_pty(self, data_bytes):
        if not data_bytes:
            return
        self._ensure_pty()
        os.write(self.master_fd, data_bytes)

    def _decode_input(self, params):
        if not params:
            return b""
        if params.get("stdin_b64"):
            return base64.b64decode(params["stdin_b64"])
        if params.get("stdin_hex"):
            return bytes.fromhex(params["stdin_hex"].replace(" ", ""))
        if params.get("stdin") is not None:
            return str(params["stdin"]).encode("utf-8")
        return b""

    def _inferior_pid(self):
        try:
            inf = gdb.selected_inferior()
            if inf and inf.is_valid() and inf.pid > 0:
                return inf.pid
        except Exception:
            pass
        return None

    def _refresh_maps(self):
        pid = self._inferior_pid()
        if not pid:
            return self.maps, self.bases
        maps = []
        bases = {}
        bin_name = os.path.basename(self.effective_binary or self.binary or "")
        bin_real = os.path.realpath(self.effective_binary or self.binary) if (self.effective_binary or self.binary) else ""
        try:
            with open(f"/proc/{pid}/maps", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.strip().split(None, 5)
                    if len(parts) < 5:
                        continue
                    addr_range, perms, offset_hex = parts[0], parts[1], parts[2]
                    path = parts[5].strip() if len(parts) >= 6 else ""
                    s_hex, e_hex = addr_range.split("-")
                    start = int(s_hex, 16)
                    end = int(e_hex, 16)
                    maps.append({
                        "start": hex_addr(start),
                        "end": hex_addr(end),
                        "start_int": start,
                        "end_int": end,
                        "perms": perms,
                        "offset": "0x" + offset_hex,
                        "path": path,
                    })
                    if path == "[heap]" and "heap" not in bases:
                        bases["heap"] = start
                    elif path == "[stack]":
                        bases["stack_start"] = start
                        bases["stack_end"] = end
                    elif path:
                        pbase = os.path.basename(path)
                        if (bin_real and os.path.realpath(path) == bin_real) or (bin_name and pbase == bin_name):
                            if "pie" not in bases or start < bases["pie"]:
                                bases["pie"] = start
                        elif pbase.startswith("libc.so") or pbase.startswith("libc-"):
                            if "libc" not in bases or start < bases["libc"]:
                                bases["libc"] = start
                        elif pbase.startswith("ld-linux") or pbase.startswith("ld-") or pbase == "ld.so":
                            if "ld" not in bases or start < bases["ld"]:
                                bases["ld"] = start
        except Exception:
            pass
        self.maps = maps
        self.bases = bases
        return maps, bases

    def _annotate_addr(self, val):
        for m in self.maps:
            if m["start_int"] <= val < m["end_int"]:
                path = m["path"] or "[anon]"
                pbase = os.path.basename(path) if path.startswith("/") else path
                if "pie" in self.bases and path and os.path.basename(path) == os.path.basename(self.effective_binary or self.binary or ""):
                    return f"pie+0x{val - self.bases['pie']:x}"
                if "libc" in self.bases and (pbase.startswith("libc.so") or pbase.startswith("libc-")):
                    return f"libc+0x{val - self.bases['libc']:x}"
                if "ld" in self.bases and (pbase.startswith("ld-") or pbase == "ld.so"):
                    return f"ld+0x{val - self.bases['ld']:x}"
                if path == "[stack]":
                    return "[stack]"
                if path == "[heap]":
                    return "[heap]"
                return f"{pbase}+0x{val - m['start_int']:x}"
        return None

    def _read_u64(self, addr):
        try:
            inf = gdb.selected_inferior()
            ptr_size = gdb.lookup_type("void").pointer().sizeof
            mem = bytes(inf.read_memory(addr, ptr_size))
            fmt = "<Q" if ptr_size == 8 else "<I"
            return struct.unpack(fmt, mem)[0], ptr_size
        except Exception:
            return None, 8

    def _read_cstr_preview(self, addr, max_len=36):
        try:
            inf = gdb.selected_inferior()
            mem = bytes(inf.read_memory(addr, max_len))
            end = mem.find(b"\x00")
            if end != -1:
                mem = mem[:end]
            if len(mem) >= 3 and all(0x20 <= b <= 0x7e for b in mem[: min(len(mem), 12)]):
                s = "".join(chr(b) if 0x20 <= b <= 0x7e else "." for b in mem)
                return repr(s)
        except Exception:
            pass
        return None

    def _exec_with_timeout(self, cmd, timeout_ms=15000):
        timed_out = {"flag": False}

        def _interrupt():
            timed_out["flag"] = True
            pid = self._inferior_pid()
            if pid:
                try:
                    os.kill(pid, signal.SIGINT)
                except OSError:
                    pass

        timer = threading.Timer(max(0.2, timeout_ms / 1000.0), _interrupt)
        timer.daemon = True
        timer.start()
        try:
            out = gdb.execute(cmd, to_string=True)
        finally:
            timer.cancel()
        return strip_ansi(out), timed_out["flag"]

    def _resolve_bp_spec(self, spec):
        s = str(spec).strip()
        self._refresh_maps()

        # pie+0x... / base+0x... / libc+0x... / ld+0x...
        m = re.match(r"^(pie|base|libc|ld)\s*\+\s*(0x[0-9a-fA-F]+|\d+)$", s, re.IGNORECASE)
        if m:
            kind = m.group(1).lower()
            if kind == "base":
                kind = "pie"
            off = int(m.group(2), 0)
            if kind not in self.bases:
                raise ValueError(f"base '{kind}' not mapped yet (run starti first)")
            return f"*{hex_addr(self.bases[kind] + off)}"

        # Raw hex address
        if re.match(r"^0x[0-9a-fA-F]+$", s):
            return f"*{s}"
        if s.startswith("*0x"):
            return s

        # sym+0x... or bare symbol (handle stripped/no-debuginfo ELFs where `heaplist` or `*main+0xc0` fails with unknown type)
        m2 = re.match(r"^\*?&?([A-Za-z_][A-Za-z0-9_@.]*)(?:\s*\+\s*(0x[0-9a-fA-F]+|\d+))?$", s)
        if m2:
            sym, off_str = m2.group(1), m2.group(2)
            off = int(off_str, 0) if off_str else 0
            try:
                info_out = gdb.execute(f"info address {sym}", to_string=True)
                am = re.search(r"0x[0-9a-fA-F]+", info_out)
                if am:
                    base_sym = int(am.group(0), 16)
                    return f"*{hex_addr(base_sym + off)}"
            except Exception:
                pass
        return s

    def _state_summary(self):
        pid = self._inferior_pid()
        if not pid:
            return {"alive": False, "pid": None, "pc": None, "bases": {}}
        self._refresh_maps()
        pc = None
        pc_sym = None
        try:
            pc = int(gdb.parse_and_eval("$pc"))
            pc_sym = self._annotate_addr(pc)
        except Exception:
            pass
        return {
            "alive": True,
            "pid": pid,
            "pc": hex_addr(pc),
            "pc_loc": pc_sym,
            "bases": {k: hex_addr(v) for k, v in self.bases.items()},
        }

    # --- RPC Handlers ---

    def handle_open(self, params):
        mode = params.get("mode", "launch")
        binary = params.get("binary")
        auto_patch = params.get("auto_patch_libc", True)
        libc_path = params.get("libc_path")
        ld_path = params.get("ld_path")
        args = params.get("args") or []
        env = params.get("env") or {}
        cwd = params.get("cwd")

        if cwd and os.path.isdir(cwd):
            os.chdir(cwd)
            gdb.execute(f"cd {cwd}", to_string=True)

        if binary:
            if not os.path.isfile(binary):
                raise FileNotFoundError(f"binary not found: {binary}")
            self.binary = os.path.abspath(binary)
            if auto_patch and mode == "launch":
                self.patch_info = auto_patch_binary(self.binary, libc_path, ld_path)
                self.effective_binary = self.patch_info["effective_binary"]
            else:
                self.patch_info = {"attempted": False, "patched": False, "effective_binary": self.binary}
                self.effective_binary = self.binary
            gdb.execute(f'file "{self.effective_binary}"', to_string=True)

        for k, v in env.items():
            gdb.execute(f"set environment {k}={v}", to_string=True)

        if args:
            escaped = " ".join(json.dumps(str(a)) for a in args)
            gdb.execute(f"set args {escaped}", to_string=True)

        out = ""
        self._at_initial_starti = False
        self._logical_breakpoints = []
        if mode == "launch":
            self._ensure_pty()
            out, _ = self._exec_with_timeout("starti", timeout_ms=params.get("timeout_ms", 10000))
            self._refresh_maps()
            self._at_initial_starti = True
        elif mode == "attach":
            pid = int(params["pid"])
            out, _ = self._exec_with_timeout(f"attach {pid}", timeout_ms=params.get("timeout_ms", 10000))
            self._refresh_maps()
        elif mode == "core":
            core_path = params["core_path"]
            out = strip_ansi(gdb.execute(f'core-file "{core_path}"', to_string=True))
        elif mode == "remote":
            target = params["remote_target"]
            out, _ = self._exec_with_timeout(f"target remote {target}", timeout_ms=params.get("timeout_ms", 10000))
        else:
            raise ValueError(f"unsupported mode: {mode}")

        resp = {
            "mode": mode,
            "binary": self.binary,
            "effective_binary": self.effective_binary,
            "patch_info": self.patch_info,
            "state": self._state_summary(),
            "gdb_output": out[:2000],
        }
        if mode == "launch":
            resp["next_step_hint"] = (
                "Process is already started and stopped at entry (starti) with live PIE/libc mappings. "
                "Set breakpoints via gdb_break, then call gdb_exec(action='continue') (do NOT call action='run')."
            )
        return resp

    def handle_break(self, params):
        action = params.get("action", "set")
        if action == "list":
            bps = []
            for bp in gdb.breakpoints() or []:
                bps.append({
                    "number": bp.number,
                    "type": bp.type,
                    "location": bp.location,
                    "enabled": bp.enabled,
                    "hit_count": bp.hit_count,
                    "condition": bp.condition,
                })
            return {"breakpoints": bps}

        if action == "delete":
            num = params.get("number")
            if num is None:
                gdb.execute("delete breakpoints", to_string=True)
                self._logical_breakpoints = []
            else:
                target_num = int(num)
                gdb.execute(f"delete {target_num}", to_string=True)
                self._logical_breakpoints = [
                    bp for bp in self._logical_breakpoints if bp.get("number") != target_num
                ]
            return {"deleted": num if num is not None else "all"}

        if action in ("set", "watch"):
            loc = params.get("location")
            if not loc:
                raise ValueError("location is required")
            resolved = self._resolve_bp_spec(loc)
            if action == "watch":
                out = strip_ansi(gdb.execute(f"watch {resolved}", to_string=True))
            else:
                cmd = "tbreak" if params.get("temporary") else "break"
                out = strip_ansi(gdb.execute(f"{cmd} {resolved}", to_string=True))
                if params.get("condition"):
                    bps = gdb.breakpoints() or []
                    if bps:
                        bps[-1].condition = str(params["condition"])
            bps = gdb.breakpoints() or []
            last = bps[-1] if bps else None
            if action == "set" and last is not None:
                self._logical_breakpoints.append({
                    "number": last.number,
                    "location": loc,
                    "temporary": bool(params.get("temporary")),
                    "condition": params.get("condition"),
                })
            return {
                "requested": loc,
                "resolved": resolved,
                "number": last.number if last else None,
                "gdb_output": out[:1000],
            }

        raise ValueError(f"unsupported break action: {action}")

    def handle_exec(self, params):
        action = params.get("action", "continue")
        timeout_ms = int(params.get("timeout_ms", 15000))
        stdin_bytes = self._decode_input(params)

        cmd_map = {
            "run": "run",
            "continue": "continue",
            "stepi": f"stepi {int(params.get('count', 1))}",
            "nexti": f"nexti {int(params.get('count', 1))}",
            "step": f"step {int(params.get('count', 1))}",
            "next": f"next {int(params.get('count', 1))}",
            "finish": "finish",
        }
        if action == "interrupt":
            pid = self._inferior_pid()
            if pid:
                os.kill(pid, signal.SIGINT)
            return {"interrupted": bool(pid), "state": self._state_summary()}

        if action not in cmd_map:
            raise ValueError(f"unsupported exec action: {action}")

        note = None
        effective_action = action
        if action == "run":
            if self._at_initial_starti and self._inferior_pid():
                # Process is already stopped at entry (starti) with PIE/libc breakpoints resolved.
                # Coerce 'run' to 'continue' so ASLR does not invalidate existing absolute breakpoints.
                effective_action = "continue"
                note = "Coerced 'run' to 'continue' because launch mode already stopped at starti (preserving resolved PIE/libc breakpoints)."
            elif self._logical_breakpoints:
                # Re-running under ASLR: clear stale absolute breakpoints, starti to refresh maps, then re-apply logical specs.
                saved = list(self._logical_breakpoints)
                try:
                    gdb.execute("delete breakpoints", to_string=True)
                except Exception:
                    pass
                self._logical_breakpoints = []
                self._ensure_pty()
                self._exec_with_timeout("starti", timeout_ms=min(timeout_ms, 10000))
                self._refresh_maps()
                for bp in saved:
                    try:
                        self.handle_break({
                            "action": "set",
                            "location": bp["location"],
                            "temporary": bp.get("temporary", False),
                            "condition": bp.get("condition"),
                        })
                    except Exception:
                        pass
                effective_action = "continue"
                note = "Restarted via starti and re-resolved logical breakpoints under fresh ASLR mappings before continuing."

        if stdin_bytes:
            self._write_pty(stdin_bytes)

        self._at_initial_starti = False
        out, timed_out = self._exec_with_timeout(cmd_map[effective_action], timeout_ms=timeout_ms)
        target_out = self._drain_pty(wait_ms=40)
        resp = {
            "action": action,
            "effective_action": effective_action,
            "timed_out": timed_out,
            "state": self._state_summary(),
            "gdb_output": out[:3000],
            "target_stdout": target_out[:4000],
        }
        if note:
            resp["note"] = note
        return resp

    def _inspect_regs(self):
        arch = gdb.selected_frame().architecture().name()
        if "x86-64" in arch or "amd64" in arch:
            names = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip", "eflags"]
        elif "i386" in arch:
            names = ["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp", "eip", "eflags"]
        elif "aarch64" in arch:
            names = [f"x{i}" for i in range(16)] + ["x29", "x30", "sp", "pc", "cpsr"]
        else:
            return {"raw": strip_ansi(gdb.execute("info registers", to_string=True))[:3000]}
        regs = {}
        for r in names:
            try:
                val = int(gdb.parse_and_eval(f"${r}")) & 0xffffffffffffffff
                ann = self._annotate_addr(val)
                regs[r] = f"{hex_addr(val)} ({ann})" if ann else hex_addr(val)
            except Exception:
                pass
        return regs

    def _inspect_vmmap(self):
        self._refresh_maps()
        rows = []
        for m in self.maps:
            rows.append(f"{m['start']}-{m['end']} {m['perms']} {m['offset']} {m['path']}")
        return {
            "bases": {k: hex_addr(v) for k, v in self.bases.items()},
            "regions": rows[:64],
            "total_regions": len(rows),
        }

    def _inspect_disasm(self, count=12, addr=None):
        if addr:
            resolved = self._resolve_bp_spec(addr).lstrip("*")
            cmd = f"x/{int(count)}i {resolved}"
        else:
            cmd = f"x/{int(count)}i $pc"
        return strip_ansi(gdb.execute(cmd, to_string=True))[:4000]

    def _inspect_stack(self, count=24):
        self._refresh_maps()
        rsp = int(gdb.parse_and_eval("$rsp")) & 0xffffffffffffffff
        rbp = None
        try:
            rbp = int(gdb.parse_and_eval("$rbp")) & 0xffffffffffffffff
        except Exception:
            pass
        ptr_size = gdb.lookup_type("void").pointer().sizeof
        slots = []
        for i in range(int(count)):
            slot_addr = rsp + i * ptr_size
            val, _ = self._read_u64(slot_addr)
            if val is None:
                break
            ann = self._annotate_addr(val)
            s_prev = self._read_cstr_preview(val) if ann else None
            entry = {
                "idx": i,
                "addr": hex_addr(slot_addr),
                "rsp_off": f"+0x{i * ptr_size:x}",
                "value": hex_addr(val),
            }
            if rbp is not None and slot_addr == rbp:
                entry["marker"] = "saved_rbp"
            elif rbp is not None and slot_addr == rbp + ptr_size:
                entry["marker"] = "saved_ret"
            if ann:
                entry["region"] = ann
            if s_prev:
                entry["str"] = s_prev
            slots.append(entry)
        return slots

    def _inspect_fmt_args(self, count=64):
        """
        x86-64 System V ABI printf() argument map:
          arg1=$rsi, arg2=$rdx, arg3=$rcx, arg4=$r8, arg5=$r9, arg6=[$rsp+0x0], arg7=[$rsp+0x8]...
        Also highlights 1-hop (argN -> argM) and 2-hop (argA -> argB -> argC) stack pointer chains
        for non-stack (BSS/heap) format strings.
        """
        self._refresh_maps()
        arch = gdb.selected_frame().architecture().name()
        rsp = int(gdb.parse_and_eval("$rsp")) & 0xffffffffffffffff
        ptr_size = gdb.lookup_type("void").pointer().sizeof
        args = []
        addr_to_arg = {}

        if "x86-64" in arch or "amd64" in arch:
            reg_args = ["rsi", "rdx", "rcx", "r8", "r9"]
            for idx, r in enumerate(reg_args, start=1):
                val = int(gdb.parse_and_eval(f"${r}")) & 0xffffffffffffffff
                args.append({
                    "arg": idx,
                    "src": f"${r}",
                    "value": hex_addr(val),
                    "val_int": val,
                    "region": self._annotate_addr(val),
                })
            stack_start_arg = 6
        else:
            stack_start_arg = 1

        stack_count = max(0, int(count) - (stack_start_arg - 1))
        for i in range(stack_count):
            arg_num = stack_start_arg + i
            slot_addr = rsp + i * ptr_size
            addr_to_arg[slot_addr] = arg_num
            val, _ = self._read_u64(slot_addr)
            if val is None:
                break
            args.append({
                "arg": arg_num,
                "src": f"[$rsp+0x{i * ptr_size:x}]",
                "slot_addr": hex_addr(slot_addr),
                "value": hex_addr(val),
                "val_int": val,
                "region": self._annotate_addr(val),
            })

        chains = []
        arg_by_num = {a["arg"]: a for a in args}
        for a in args:
            v = a.pop("val_int")
            if v in addr_to_arg:
                target_arg = addr_to_arg[v]
                a["points_to_arg"] = target_arg
                chains.append(f"arg{a['arg']} ({a['src']}) -> arg{target_arg} ({hex_addr(v)})")
            elif a.get("region") == "[stack]":
                # Check if pointing to a stack slot beyond our window or unaligned
                diff = v - rsp
                if 0 <= diff < 0x600 and diff % ptr_size == 0:
                    target_arg = stack_start_arg + (diff // ptr_size)
                    a["points_to_arg"] = target_arg
                    chains.append(f"arg{a['arg']} ({a['src']}) -> arg{target_arg} ({hex_addr(v)})")
            if a.get("region") is None:
                a.pop("region", None)

        two_hop_chains = []
        for a in args:
            mid_num = a.get("points_to_arg")
            if mid_num is None:
                continue
            mid = arg_by_num.get(mid_num)
            if not mid:
                continue
            end_num = mid.get("points_to_arg")
            if end_num is not None and end_num != a["arg"] and end_num != mid_num:
                two_hop_chains.append(
                    f"arg{a['arg']} ({a['src']}) -> arg{mid_num} ({a['value']}) -> arg{end_num} ({mid['value']})"
                )

        return {
            "rsp": hex_addr(rsp),
            "pointer_chains": chains,
            "two_hop_chains": two_hop_chains,
            "args": args,
        }

    def _inspect_telescope(self, addr_spec, count=12, depth=4):
        self._refresh_maps()
        resolved = self._resolve_bp_spec(addr_spec).lstrip("*")
        base = int(gdb.parse_and_eval(resolved)) & 0xffffffffffffffff
        ptr_size = gdb.lookup_type("void").pointer().sizeof
        lines = []
        for i in range(int(count)):
            cur_addr = base + i * ptr_size
            chain = [hex_addr(cur_addr)]
            seen = {cur_addr}
            ptr = cur_addr
            for _ in range(int(depth)):
                val, _ = self._read_u64(ptr)
                if val is None:
                    break
                ann = self._annotate_addr(val)
                s_prev = self._read_cstr_preview(val) if ann else None
                item = hex_addr(val)
                if ann:
                    item += f" ({ann})"
                if s_prev:
                    item += f" {s_prev}"
                chain.append(item)
                if not ann or val in seen:
                    break
                seen.add(val)
                ptr = val
            lines.append(" -> ".join(chain))
        return lines

    def _inspect_memory(self, addr_spec, size=64):
        resolved = self._resolve_bp_spec(addr_spec).lstrip("*")
        addr = int(gdb.parse_and_eval(resolved)) & 0xffffffffffffffff
        size = min(max(1, int(size)), 4096)
        inf = gdb.selected_inferior()
        raw = bytes(inf.read_memory(addr, size))
        lines = []
        for off in range(0, len(raw), 16):
            chunk = raw[off : off + 16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            asc_part = "".join(chr(b) if 0x20 <= b <= 0x7e else "." for b in chunk)
            lines.append(f"{hex_addr(addr + off)}: {hex_part:<47}  |{asc_part}|")
        return {"addr": hex_addr(addr), "size": len(raw), "hexdump": "\n".join(lines)}

    def _inspect_heap(self):
        # Use pwndbg/gef if loaded, otherwise return heap mapping summary.
        for cmd in ("bins", "heap chunks"):
            try:
                out = strip_ansi(gdb.execute(cmd, to_string=True))
                if out and "Undefined command" not in out:
                    return {"backend": "pwndbg", "output": out[:4000]}
            except Exception:
                pass
        self._refresh_maps()
        heap_maps = [m for m in self.maps if m["path"] == "[heap]"]
        return {
            "backend": "proc_maps",
            "heap_base": hex_addr(self.bases.get("heap")),
            "regions": heap_maps,
            "note": "pwndbg not loaded in container; use gdb_inspect(views=['memory'], addr=heap_base) for raw chunk inspection",
        }

    def _is_printf_call_site(self):
        try:
            insn = strip_ansi(gdb.execute("x/1i $pc", to_string=True))
            return bool(re.search(r"\b(?:call|bl|blx)\b[^\n]*(?:printf|fprintf|snprintf|dprintf|vprintf)", insn, re.IGNORECASE))
        except Exception:
            return False

    def handle_inspect(self, params):
        views = list(params.get("views") or ["regs", "disasm", "stack"])
        count = int(params.get("count", 24))
        state = self._state_summary()
        result = {"state": state}
        if not state.get("alive"):
            result["exited"] = True
            result["note"] = "Inferior is not running (process exited before or without hitting breakpoint). Check exec.target_stdout and exec.gdb_output."
            return result
        auto_included = []
        if "fmt_args" not in views and self._is_printf_call_site():
            views.append("fmt_args")
            auto_included.append("fmt_args")
        for v in views:
            try:
                if v == "regs":
                    result["regs"] = self._inspect_regs()
                elif v == "vmmap":
                    result["vmmap"] = self._inspect_vmmap()
                elif v == "disasm":
                    result["disasm"] = self._inspect_disasm(count=params.get("disasm_count", 10), addr=params.get("addr"))
                elif v == "stack":
                    result["stack"] = self._inspect_stack(count=count)
                elif v == "fmt_args":
                    result["fmt_args"] = self._inspect_fmt_args(count=params.get("fmt_count", max(count, 64)))
                elif v == "telescope":
                    result["telescope"] = self._inspect_telescope(params.get("addr", "$rsp"), count=count)
                elif v == "memory":
                    if not params.get("addr"):
                        raise ValueError("memory view requires addr")
                    result["memory"] = self._inspect_memory(params["addr"], size=params.get("size", 64))
                elif v == "heap":
                    result["heap"] = self._inspect_heap()
                else:
                    result[v] = f"unsupported view: {v}"
            except Exception as exc:
                result[v] = {"error": str(exc)}
        if auto_included:
            result["auto_included_views"] = auto_included
        return result

    def handle_eval(self, params):
        cmd = params.get("command")
        expr = params.get("expr")
        if expr is not None:
            val = gdb.parse_and_eval(str(expr))
            return {"expr": str(expr), "value": str(val)}
        if cmd:
            try:
                out, timed_out = self._exec_with_timeout(str(cmd), timeout_ms=int(params.get("timeout_ms", 10000)))
            except Exception as exc:
                msg = str(exc)
                if "has unknown type" in msg:
                    raise RuntimeError(
                        f"{msg} (Hint: stripped/no-debuginfo ELF; use gdb_break(action='set', location='sym+0x...') or 'pie+0x...' instead of raw gdb_eval break.)"
                    ) from exc
                if "Cannot insert breakpoint" in msg or "Cannot access memory" in msg:
                    raise RuntimeError(
                        f"{msg} (Hint: ASLR changed PIE base after restart; use gdb_break + gdb_exec(action='continue') instead of raw run/starti with stale addresses.)"
                    ) from exc
                raise
            return {
                "command": str(cmd),
                "timed_out": timed_out,
                "output": out[: self.max_output_chars],
                "state": self._state_summary(),
            }
        raise ValueError("provide either command or expr")

    def handle_snapshot(self, params):
        open_res = self.handle_open({
            "mode": "launch",
            "binary": params["binary"],
            "auto_patch_libc": params.get("auto_patch_libc", True),
            "libc_path": params.get("libc_path"),
            "ld_path": params.get("ld_path"),
            "args": params.get("args") or [],
            "env": params.get("env") or {},
            "cwd": params.get("cwd"),
            "timeout_ms": params.get("timeout_ms", 10000),
        })

        bp_results = []
        for bp in params.get("breakpoints") or []:
            bp_results.append(self.handle_break({"action": "set", "location": bp}))

        exec_res = None
        if bp_results or params.get("run_to_end"):
            exec_res = self.handle_exec({
                "action": "continue",
                "stdin": params.get("stdin"),
                "stdin_hex": params.get("stdin_hex"),
                "stdin_b64": params.get("stdin_b64"),
                "timeout_ms": params.get("timeout_ms", 15000),
            })

        views = params.get("views") or ["regs", "vmmap", "disasm", "stack"]
        insp = self.handle_inspect({
            "views": views,
            "count": params.get("count", 24),
            "fmt_count": params.get("fmt_count", 64),
            "disasm_count": params.get("disasm_count", 10),
            "addr": params.get("addr"),
            "size": params.get("size", 64),
        })

        return {
            "binary": open_res["binary"],
            "effective_binary": open_res["effective_binary"],
            "patch_info": open_res["patch_info"],
            "breakpoints": bp_results,
            "exec": {
                "timed_out": exec_res["timed_out"],
                "target_stdout": exec_res["target_stdout"],
                "gdb_output": exec_res["gdb_output"][:1000],
            } if exec_res else None,
            "inspect": insp,
        }

    def serve(self):
        send_rpc({"ready": True, "gdb_version": gdb.VERSION})
        for raw_line in CTRL_IN:
            line = raw_line.strip()
            if not line:
                continue
            req_id = None
            try:
                req = json.loads(line)
                req_id = req.get("id")
                method = req.get("method")
                params = req.get("params") or {}
                if method == "ping":
                    res = {"pong": True}
                elif method == "open":
                    res = self.handle_open(params)
                elif method == "break":
                    res = self.handle_break(params)
                elif method == "exec":
                    res = self.handle_exec(params)
                elif method == "inspect":
                    res = self.handle_inspect(params)
                elif method == "eval":
                    res = self.handle_eval(params)
                elif method == "snapshot":
                    res = self.handle_snapshot(params)
                elif method == "quit":
                    send_rpc({"id": req_id, "ok": True, "result": {"closed": True}})
                    break
                else:
                    raise ValueError(f"unknown method: {method}")
                send_rpc({"id": req_id, "ok": True, "result": res})
            except Exception as exc:
                send_rpc({
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "type": type(exc).__name__,
                        "message": str(exc),
                        "trace": traceback.format_exc()[-1000:],
                    },
                })
        try:
            gdb.execute("quit", to_string=True)
        except Exception:
            os._exit(0)


if __name__ == "__main__":
    GdbBridge().serve()
