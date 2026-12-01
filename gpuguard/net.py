"""Outbound connection checks for mining-pool traffic.

Parses /proc/net/tcp{,6} (no root, no packet capture, no active probing)
and flags established connections to well-known stratum ports. Owning
PIDs are resolved best-effort through /proc/<pid>/fd socket inodes.

Domain matching works on hostnames already present on the box (miner
command lines, DNS logs you feed in). The agent never resolves or
connects to anything itself.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from typing import Iterable, Iterator

from .alerts import Alert
from .signatures import Signatures

TCP_ESTABLISHED = "01"
TCP_SYN_SENT = "02"


@dataclass
class Conn:
    local: str
    local_port: int
    remote: str
    remote_port: int
    state: str
    inode: int
    pid: int | None = None


def _hex_to_ip(h: str) -> str:
    raw = bytes.fromhex(h)
    if len(raw) == 4:
        return str(ipaddress.IPv4Address(raw[::-1]))
    # IPv6 in /proc is four little-endian 32-bit words
    words = [raw[i:i + 4][::-1] for i in range(0, 16, 4)]
    return str(ipaddress.IPv6Address(b"".join(words)))


def parse_proc_net_tcp(text: str) -> list[Conn]:
    conns = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        lip, lport = f[1].split(":")
        rip, rport = f[2].split(":")
        conns.append(Conn(_hex_to_ip(lip), int(lport, 16), _hex_to_ip(rip), int(rport, 16),
                          f[3], int(f[9])))
    return conns


def read_connections(proc_root: str = "/proc", attach_pids: bool = True) -> list[Conn]:
    conns: list[Conn] = []
    for name in ("tcp", "tcp6"):
        try:
            with open(os.path.join(proc_root, "net", name), encoding="ascii") as fh:
                conns.extend(parse_proc_net_tcp(fh.read()))
        except OSError:
            pass
    if attach_pids:
        _attach_pids(conns, proc_root)
    return conns


def _attach_pids(conns: list[Conn], proc_root: str) -> None:
    wanted = {c.inode: c for c in conns if c.inode}
    if not wanted:
        return
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        fd_dir = os.path.join(proc_root, entry, "fd")
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(os.path.join(fd_dir, fd))
            except OSError:
                continue
            if target.startswith("socket:["):
                inode = int(target[8:-1])
                if inode in wanted:
                    wanted[inode].pid = int(entry)


STRATUM_URL = re.compile(r"stratum2?\+?(?:tcp|ssl|tls)?://([A-Za-z0-9.\-]+)(?::(\d+))?", re.I)


class PoolConnectionDetector:
    def __init__(self, sigs: Signatures, proc_root: str = "/proc",
                 ignore_loopback: bool = False) -> None:
        self.sigs = sigs
        self.proc_root = proc_root
        self.ignore_loopback = ignore_loopback

    def scan(self, conns: list[Conn] | None = None) -> Iterator[Alert]:
        if conns is None:
            conns = read_connections(self.proc_root, attach_pids=False)
            resolve = True
        else:
            resolve = False
        hits = []
        for c in conns:
            if c.state not in (TCP_ESTABLISHED, TCP_SYN_SENT):
                continue
            if c.remote_port not in self.sigs.pool_ports:
                continue
            ip = ipaddress.ip_address(c.remote)
            mapped = getattr(ip, "ipv4_mapped", None)  # ::ffff:127.0.0.1 on tcp6 sockets
            if self.ignore_loopback and (ip.is_loopback or (mapped and mapped.is_loopback)):
                continue
            hits.append(c)
        if resolve and hits:  # walking every /proc/*/fd is costly; only do it when needed
            _attach_pids(hits, self.proc_root)
        for c in hits:
            yield Alert(
                detector="net.pool_port",
                severity="high",
                summary=f"Outbound TCP to mining-pool port {c.remote}:{c.remote_port}"
                        + (f" from pid {c.pid}" if c.pid else ""),
                evidence={"key": f"{c.remote}:{c.remote_port}|{c.local_port}|{c.pid}",
                          "remote": f"{c.remote}:{c.remote_port}", "local": f"{c.local}:{c.local_port}",
                          "pid": c.pid, "state": "ESTABLISHED" if c.state == TCP_ESTABLISHED else "SYN_SENT"},
            )

    def scan_text(self, texts: Iterable[tuple[str, str]]) -> Iterator[Alert]:
        """Look for pool hostnames/URLs in (source, text) pairs, e.g. process
        command lines or DNS query logs the operator already collects."""
        for source, text in texts:
            for m in STRATUM_URL.finditer(text):
                host, port = m.group(1), m.group(2)
                yield Alert(
                    detector="net.stratum_url", severity="high",
                    summary=f"Stratum pool URL {host}:{port or '?'} seen in {source}",
                    evidence={"key": f"{source}|{host}", "host": host, "port": port, "source": source},
                )
            for host in {h for h in HOSTNAME.findall(text.lower())
                         if h.rsplit(".", 1)[-1] not in NOT_TLDS}:
                if any(host == b or host.endswith("." + b) for b in self.sigs.benign_domain_suffixes):
                    continue
                if any(kw in host for kw in self.sigs.pool_domain_keywords):
                    yield Alert(
                        detector="net.pool_domain", severity="medium",
                        summary=f"Mining-pool-like domain {host} seen in {source}",
                        evidence={"key": f"{source}|{host}", "domain": host, "source": source},
                    )


HOSTNAME = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,12})\b")
# File extensions that look like TLDs; skip them to avoid "threadpool.cpp" noise.
NOT_TLDS = {"py", "so", "sh", "cpp", "hpp", "json", "txt", "log", "conf", "service",
            "timer", "yaml", "yml", "toml", "js", "ts", "md", "cfg", "ini", "pid", "sock"}
