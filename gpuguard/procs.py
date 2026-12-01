"""Process inspection: miner names, miner-style command lines, known hashes.

Reads Linux /proc directly (no psutil dependency). The /proc root is
configurable so tests can point at a fake tree.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Iterator

from .alerts import Alert
from .signatures import Signatures


@dataclass
class ProcInfo:
    pid: int
    comm: str            # kernel short name (/proc/pid/comm), max 15 chars
    cmdline: str         # argv joined by spaces
    exe: str | None      # resolved binary path, if readable
    uid: int | None = None


def iter_processes(proc_root: str = "/proc") -> Iterator[ProcInfo]:
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        base = os.path.join(proc_root, entry)
        try:
            with open(os.path.join(base, "comm"), encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
            with open(os.path.join(base, "cmdline"), "rb") as fh:
                cmdline = fh.read().replace(b"\x00", b" ").decode("utf-8", "replace").strip()
        except OSError:
            continue  # process exited or no permission
        try:
            exe = os.readlink(os.path.join(base, "exe"))
        except OSError:
            exe = None
        uid = None
        try:
            with open(os.path.join(base, "status"), encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("Uid:"):
                        uid = int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
        yield ProcInfo(int(entry), comm, cmdline, exe, uid)


def sha256_file(path: str, limit: int = 256 * 1024 * 1024) -> str | None:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            read = 0
            while chunk := fh.read(1 << 20):
                h.update(chunk)
                read += len(chunk)
                if read > limit:
                    return None
    except OSError:
        return None
    return h.hexdigest()


def _argv0_base(cmdline: str) -> str:
    first = cmdline.split(" ", 1)[0] if cmdline else ""
    return os.path.basename(first).lower()


class MinerProcessDetector:
    """Matches running processes against miner indicators.

    Three independent checks, so renaming the binary alone doesn't evade it:
      1. name   - comm / argv[0] / exe basename in the known-miner list
      2. cmdline - miner-style flags (stratum URLs, --donate-level, --algo ...)
      3. hash   - sha256 of the executable in the operator's blocklist
    """

    def __init__(self, sigs: Signatures, proc_root: str = "/proc",
                 hash_binaries: bool = True) -> None:
        self.sigs = sigs
        self.proc_root = proc_root
        self.hash_binaries = hash_binaries
        self._hash_cache: dict[str, str | None] = {}

    def scan(self, procs: list[ProcInfo] | None = None) -> Iterator[Alert]:
        own = os.getpid()
        for p in procs if procs is not None else iter_processes(self.proc_root):
            if p.pid == own:
                continue
            yield from self.check(p)

    def check(self, p: ProcInfo) -> Iterator[Alert]:
        base_ev = {"pid": p.pid, "comm": p.comm, "cmdline": p.cmdline[:500],
                   "exe": p.exe, "uid": p.uid}
        names = {p.comm.lower(), _argv0_base(p.cmdline)}
        if p.exe:
            names.add(os.path.basename(p.exe).removesuffix(" (deleted)").lower())
        # scripts: "/bin/sh ./xmrig ..." -> also consider argv[1]
        parts = p.cmdline.split()
        if len(parts) > 1 and os.path.basename(parts[0]) in ("sh", "bash", "dash", "python3", "python"):
            names.add(os.path.basename(parts[1]).lower())
        hit_names = sorted(n for n in names if n and n in self.sigs.process_names)

        hit_patterns = [pat.pattern for pat in self.sigs.cmdline_patterns if pat.search(p.cmdline)]

        hit_hash = None
        if self.hash_binaries and self.sigs.sha256 and p.exe:
            exe_link = f"{self.proc_root}/{p.pid}/exe"
            try:  # cache by file identity, not path, so a swapped binary is re-hashed
                st = os.stat(exe_link)
                ident = f"{st.st_dev}:{st.st_ino}:{st.st_mtime_ns}:{st.st_size}"
            except OSError:
                ident = None
            if ident is None:
                digest = None
            else:
                if ident not in self._hash_cache:
                    if len(self._hash_cache) > 10_000:
                        self._hash_cache.clear()
                    self._hash_cache[ident] = sha256_file(exe_link)
                digest = self._hash_cache[ident]
            if digest and digest in self.sigs.sha256:
                hit_hash = digest

        score = (2 if hit_names else 0) + (2 if hit_patterns else 0) + (3 if hit_hash else 0)
        if score == 0:
            return
        if p.exe and p.exe.endswith(" (deleted)"):
            score += 1  # running from a deleted binary is a classic dropper trait
        severity = "critical" if score >= 4 else "high"
        reasons = []
        if hit_names:
            reasons.append(f"name={','.join(hit_names)}")
        if hit_patterns:
            reasons.append(f"{len(hit_patterns)} miner cmdline pattern(s)")
        if hit_hash:
            reasons.append("known-bad sha256")
        yield Alert(
            detector="proc.miner",
            severity=severity,
            summary=f"Possible miner process pid={p.pid} ({'; '.join(reasons)})",
            evidence={**base_ev, "key": f"{p.pid}|{p.exe}|{p.comm}", "matched_names": hit_names,
                      "matched_patterns": hit_patterns, "matched_sha256": hit_hash},
        )
