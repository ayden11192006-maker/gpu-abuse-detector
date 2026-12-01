"""Persistence change detection: cron, systemd units, SSH authorized_keys.

Takes a baseline snapshot (path -> sha256) of watched locations and reports
files that were added, modified or removed since. Content of new entries is
checked for miner indicators to raise severity.

All paths are relative to a configurable `root` so tests and the demo run
against a throwaway directory tree instead of the real /etc.
"""

from __future__ import annotations

import glob
import hashlib
import json
import os
from typing import Iterator

from .alerts import Alert
from .signatures import Signatures

DEFAULT_WATCH = [
    "etc/crontab",
    "etc/cron.d/*",          # include_hidden: attackers love dotfiles like .sysupdate
    "etc/cron.hourly/*",
    "etc/cron.daily/*",
    "var/spool/cron/*",
    "var/spool/cron/crontabs/*",
    "etc/systemd/system/*.service",
    "etc/systemd/system/*.timer",
    "etc/systemd/system/*/*.service",
    "lib/systemd/system/*.service",
    "usr/lib/systemd/system/*.service",
    "home/*/.config/systemd/user/*.service",
    "root/.ssh/authorized_keys",
    "home/*/.ssh/authorized_keys",
    "etc/rc.local",
    "etc/ld.so.preload",
]

KIND = {
    "cron": "persistence.cron",
    "systemd": "persistence.systemd",
    "authorized_keys": "persistence.ssh_key",
}


def _kind(rel: str) -> str:
    if "authorized_keys" in rel:
        return KIND["authorized_keys"]
    if "systemd" in rel:
        return KIND["systemd"]
    if "cron" in rel:
        return KIND["cron"]
    return "persistence.other"


def _sha(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except OSError:
        return None


def snapshot(root: str = "/", watch: list[str] | None = None) -> dict[str, str]:
    snap: dict[str, str] = {}
    for pattern in watch or DEFAULT_WATCH:
        for path in glob.glob(os.path.join(root, pattern), include_hidden=True):
            if os.path.isfile(path):
                digest = _sha(path)
                if digest:
                    snap[os.path.relpath(path, root)] = digest
    return snap


def save_baseline(snap: dict[str, str], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(snap, fh, indent=2, sort_keys=True)


def load_baseline(path: str) -> dict[str, str] | None:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def _key_count(path: str) -> int:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return sum(1 for ln in fh if ln.strip() and not ln.lstrip().startswith("#"))
    except OSError:
        return 0


class PersistenceDetector:
    def __init__(self, sigs: Signatures, root: str = "/", watch: list[str] | None = None) -> None:
        self.sigs = sigs
        self.root = root
        self.watch = watch

    def diff(self, baseline: dict[str, str], current: dict[str, str] | None = None) -> Iterator[Alert]:
        current = current if current is not None else snapshot(self.root, self.watch)
        for rel in sorted(set(current) | set(baseline)):
            before, after = baseline.get(rel), current.get(rel)
            if before == after:
                continue
            change = "added" if before is None else "removed" if after is None else "modified"
            full = os.path.join(self.root, rel)
            kind = _kind(rel)
            sev = "medium"
            ev: dict = {"path": "/" + rel, "change": change, "sha256": after}
            if after is not None:
                try:
                    with open(full, encoding="utf-8", errors="replace") as fh:
                        content = fh.read(64 * 1024)
                except OSError:
                    content = ""
                miner_hits = [p.pattern for p in self.sigs.cmdline_patterns if p.search(content)]
                miner_hits += [n for n in self.sigs.process_names
                               if len(n) > 4 and n in content.lower()]
                if miner_hits:
                    sev = "critical"
                    ev["miner_indicators"] = miner_hits
                elif kind in (KIND["authorized_keys"], KIND["systemd"]) or rel == "etc/ld.so.preload":
                    sev = "high"
                if kind == KIND["authorized_keys"]:
                    ev["key_count"] = _key_count(full)
                ev["preview"] = content[:300]
            if change == "removed":
                sev = "low"
            yield Alert(
                detector=kind, severity=sev,
                summary=f"Persistence location {change}: /{rel}",
                evidence=ev,
            )
