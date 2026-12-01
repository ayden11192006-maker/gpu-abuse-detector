#!/usr/bin/env python3
"""End-to-end replay of a simulated GPU compute-hijack.

Everything here is simulated and local to this machine:
  * the "miner" is a 3-line shell script that only sleeps;
  * the "mining pool" is a socket listener on 127.0.0.1;
  * persistence files are written to a throwaway temp directory, not /etc;
  * GPU telemetry comes from the mock source;
  * the webhook receiver is a tiny HTTP server on 127.0.0.1;
  * the auth log is synthetic (RFC 5737 documentation IPs, private ASNs).

Run:  python3 scripts/demo_hijack.py
"""

from __future__ import annotations

import http.server
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gpuguard.agent import Agent, AgentConfig  # noqa: E402
from gpuguard.alerts import AlertSink  # noqa: E402
from gpuguard.gpu import GpuThresholds, MockGpuSource, StaticSession  # noqa: E402
from gpuguard.login.detectors import analyze  # noqa: E402
from gpuguard.login.generator import generate  # noqa: E402

DUMMY_MINER = """#!/bin/sh
# HARMLESS DUMMY used by the gpuguard demo. It does not mine, download or
# connect to anything. It only sleeps so the detectors have a process to see.
sleep "${1:-60}"; :
"""

C = {"crit": "\033[1;41;97m", "high": "\033[1;31m", "med": "\033[33m", "dim": "\033[2m",
     "ok": "\033[32m", "b": "\033[1m", "x": "\033[0m"}
if not sys.stdout.isatty():
    C = {k: "" for k in C}
SEV = {"critical": C["crit"], "high": C["high"], "medium": C["med"], "low": C["dim"], "info": C["dim"]}


def banner(t: str) -> None:
    print(f"\n{C['b']}== {t} {'=' * max(0, 66 - len(t))}{C['x']}")


def show(alerts, t0: float) -> None:
    for a in alerts:
        print(f"  {SEV[a.severity]}[{a.severity.upper():8}]{C['x']} +{a.ts - t0:5.1f}s "
              f"{a.detector:28} {a.summary}")


class Hook(http.server.BaseHTTPRequestHandler):
    received: list[dict] = []

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length", 0))
        Hook.received.append(json.loads(self.rfile.read(n)))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *a):  # silence
        pass


def free_pool_port() -> tuple[socket.socket, int]:
    for port in (3333, 4444, 5555, 14444):
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
            s.listen(1)
            return s, port
        except OSError:
            s.close()
    raise SystemExit("no free stratum-style port on 127.0.0.1 for the fake pool")


def main() -> int:
    work = tempfile.mkdtemp(prefix="gpuguard-demo-")
    fake_root = os.path.join(work, "root")
    for d in ("etc/cron.d", "etc/systemd/system", "home/player/.ssh"):
        os.makedirs(os.path.join(fake_root, d))
    with open(os.path.join(fake_root, "etc/cron.d/logrotate"), "w") as fh:
        fh.write("0 3 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n")
    with open(os.path.join(fake_root, "home/player/.ssh/authorized_keys"), "w") as fh:
        fh.write("ssh-ed25519 AAAAC3NzaDEMOKEYplayer player@laptop\n")

    hook_srv = http.server.HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=hook_srv.serve_forever, daemon=True).start()
    hook_url = f"http://127.0.0.1:{hook_srv.server_address[1]}/alerts"

    gpu = MockGpuSource("gaming")
    session = StaticSession(active=True, idle_seconds=5)
    cfg = AgentConfig(gpu_source="mock", persist_root=fake_root,
                      baseline_path=os.path.join(work, "baseline.json"),
                      thresholds=GpuThresholds(window=6, idle_after_s=900))
    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "demo-output")
    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, "alerts.jsonl")
    open(out_path, "w").close()
    sink = AlertSink(stream=io.StringIO(), path=out_path, webhook_url=hook_url)
    agent = Agent(cfg, sink, gpu=gpu, session=session)

    miner = pool_srv = client = server_side = None
    t0 = time.time()
    first_seen: dict[str, float] = {}

    def tick(label: str, n: int = 1) -> None:
        for _ in range(n):
            new = agent.tick()
            for a in new:
                first_seen.setdefault(a.detector, a.ts - t0)
            show(new, t0)
            time.sleep(0.25)
        if label:
            print(f"  {C['dim']}{label}{C['x']}")

    try:
        banner("Phase 0: account takeover in the auth logs (synthetic)")
        events, truth = generate(seed=11, users=150)
        login_alerts = analyze(events)
        by = {}
        for a in login_alerts:
            by.setdefault(a.detector, []).append(a)
        for det, items in sorted(by.items()):
            print(f"  {SEV[items[0].severity]}{det:34}{C['x']} x{len(items):<3} e.g. {items[0].summary}")
        print(f"  {C['dim']}ground truth: stuffing IPs={truth['stuffing_ips']}, "
              f"compromised={truth['stuffing_compromised'] or 'none'}{C['x']}")

        banner("Phase 1: legitimate player gaming (expect: quiet)")
        tick("6 polls, bursty GPU load, session active: no alerts", 6)

        banner("Phase 2: player disconnects; GPU goes idle (expect: quiet)")
        session.state.active = False
        gpu.set_profile("idle")
        tick("3 polls idle: no alerts", 3)

        banner("Phase 3: attacker lands on the VM using a stolen account")
        with open(os.path.join(fake_root, "home/player/.ssh/authorized_keys"), "a") as fh:
            fh.write("ssh-ed25519 AAAAC3NzaDEMOKEYattacker op@vps\n")
        with open(os.path.join(fake_root, "etc/cron.d/.sysupdate"), "w") as fh:
            fh.write("*/5 * * * * root /tmp/.x/xmrig --donate-level 1 -o stratum+tcp://pool.example.invalid:3333\n")
        with open(os.path.join(fake_root, "etc/systemd/system/gpu-helper.service"), "w") as fh:
            fh.write("[Service]\nExecStart=/opt/.cache/t-rex -a kawpow -o stratum+tcp://pool.example.invalid:3333\n"
                     "Restart=always\n[Install]\nWantedBy=multi-user.target\n")
        print("  wrote (inside the sandbox dir only): authorized_keys line, cron.d/.sysupdate, gpu-helper.service")
        tick("")

        banner("Phase 4: dummy 'miner' starts and dials the fake pool")
        bin_dir = os.path.join(work, "bin")
        os.makedirs(bin_dir)
        miner_path = os.path.join(bin_dir, "xmrig")
        with open(miner_path, "w") as fh:
            fh.write(DUMMY_MINER)
        os.chmod(miner_path, 0o755)
        pool_srv, port = free_pool_port()
        miner = subprocess.Popen(
            [miner_path, "120", "-o", f"stratum+tcp://pool.example.invalid:{port}",
             "-u", "DUMMYWALLETDUMMYWALLETDUMMYWALLET00", "--donate-level", "1"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        client = socket.create_connection(("127.0.0.1", port))  # stands in for the pool session
        server_side, _ = pool_srv.accept()  # keep it open so the session stays ESTABLISHED
        print(f"  started harmless dummy pid={miner.pid}; local fake pool on 127.0.0.1:{port}")
        gpu.set_profile("miner")
        tick("")

        banner("Phase 5: GPU pinned with nobody home")
        tick("", cfg.thresholds.window)

        banner("Summary")
        print(f"  {'detector':30} first alert (s after start)")
        for det, s in sorted(first_seen.items(), key=lambda kv: kv[1]):
            print(f"  {det:30} {s:6.1f}")
        print(f"\n  host alerts: {len(sink.sent)}   webhook deliveries received: {len(Hook.received)}")
        print(f"  login alerts: {len(login_alerts)}")
        print(f"  JSON alerts written to: {out_path}")
        expected = {"proc.miner", "net.pool_port", "net.stratum_url", "gpu.idle_saturation",
                    "persistence.ssh_key", "persistence.cron", "persistence.systemd"}
        missing = expected - set(first_seen)
        if missing:
            print(f"  {C['high']}MISSING detections: {sorted(missing)}{C['x']}")
            return 1
        print(f"  {C['ok']}all expected detectors fired; no alerts during legitimate play{C['x']}")
        return 0
    finally:
        if miner:
            try:
                os.killpg(miner.pid, signal.SIGTERM)  # the script and its sleep child
            except ProcessLookupError:
                pass
            miner.wait(timeout=5)
        for s in (client, server_side, pool_srv):
            if s:
                s.close()
        hook_srv.shutdown()
        if os.environ.get("GPUGUARD_KEEP_DEMO"):
            print(f"  kept {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
