import io
import os
import socket
import subprocess
import time

import pytest

from gpuguard.alerts import Alert, AlertSink
from gpuguard.gpu import (GpuIdleSaturationDetector, GpuThresholds, MockGpuSource,
                          NvidiaSmiSource, SessionState)
from gpuguard.net import PoolConnectionDetector, parse_proc_net_tcp, read_connections
from gpuguard.persistence import PersistenceDetector, snapshot
from gpuguard.procs import MinerProcessDetector, ProcInfo
from gpuguard.signatures import Signatures


@pytest.fixture(scope="module")
def sigs():
    return Signatures.load()


# ---------------------------------------------------------------- GPU ----

def run_gpu(profile, session, ticks=12, window=6):
    det = GpuIdleSaturationDetector(GpuThresholds(window=window))
    src = MockGpuSource(profile)
    out = []
    for _ in range(ticks):
        out += det.observe(src.read(), session)
    return out


def test_miner_profile_with_no_session_alerts_high():
    alerts = run_gpu("miner", SessionState(active=False, idle_seconds=0))
    assert alerts and alerts[0].severity == "high"
    assert alerts[0].evidence["flat_profile"] is True


def test_miner_profile_with_active_user_is_quiet():
    assert run_gpu("miner", SessionState(active=True, idle_seconds=10)) == []


def test_session_idle_long_enough_counts_as_nobody_home():
    assert run_gpu("miner", SessionState(active=True, idle_seconds=3600))


def test_gaming_and_idle_profiles_are_quiet_without_session():
    assert run_gpu("gaming", SessionState(False, 0)) == []
    assert run_gpu("idle", SessionState(False, 0)) == []


def test_window_must_fill_before_alerting():
    assert run_gpu("miner", SessionState(False, 0), ticks=5, window=6) == []


def test_session_returning_mid_window_resets():
    det = GpuIdleSaturationDetector(GpuThresholds(window=4))
    src = MockGpuSource("miner")
    states = [False, False, True, False, False, False]
    out = []
    for active in states:
        out += det.observe(src.read(), SessionState(active, 0))
    assert out == []  # the active sample is still inside the 4-sample window


def test_nvidia_smi_parse():
    text = "0, NVIDIA GeForce RTX 4080, 98, 301.5, 320.00, 14000, 16376\n1, NVIDIA X, [N/A], 20, 0, 1, 2\n"
    s = NvidiaSmiSource.parse(text)
    assert s[0].util_pct == 98 and round(s[0].power_pct) == 94
    assert s[1].util_pct == 0 and s[1].power_pct == 0  # N/A and zero limit handled


# ---------------------------------------------------------- processes ----

def test_process_name_and_cmdline(sigs):
    det = MinerProcessDetector(sigs)
    p = ProcInfo(42, "xmrig", "./xmrig -o stratum+tcp://pool.example.invalid:3333 --donate-level 1",
                 "/tmp/xmrig")
    [a] = det.check(p)
    assert a.severity == "critical"
    assert "xmrig" in a.evidence["matched_names"]


def test_renamed_binary_still_caught_by_cmdline(sigs):
    det = MinerProcessDetector(sigs)
    p = ProcInfo(43, "kworker-helper", "/usr/bin/kworker-helper -a kawpow -o stratum+ssl://x.invalid:4444",
                 "/usr/bin/kworker-helper")
    [a] = det.check(p)
    assert a.evidence["matched_names"] == [] and a.evidence["matched_patterns"]


def test_deleted_binary_raises_score(sigs):
    det = MinerProcessDetector(sigs)
    [a] = det.check(ProcInfo(44, "t-rex", "t-rex", "/tmp/t-rex (deleted)"))
    assert a.severity == "high"  # name (2) + deleted (1)


def test_benign_processes_quiet(sigs):
    det = MinerProcessDetector(sigs)
    benign = [
        ProcInfo(1, "systemd", "/sbin/init", "/usr/lib/systemd/systemd"),
        ProcInfo(2, "steam", "/home/u/.steam/steam -silent", "/home/u/.steam/steam"),
        ProcInfo(3, "python3", "python3 train.py --epochs 10 --gpus 0,1", "/usr/bin/python3"),
        ProcInfo(4, "Xorg", "/usr/lib/xorg/Xorg :0", "/usr/lib/xorg/Xorg"),
    ]
    assert [a for p in benign for a in det.check(p)] == []


def test_hash_match(tmp_path, sigs):
    # A harmless file whose hash we register as "known bad".
    fake_proc = tmp_path / "proc" / "77"
    fake_proc.mkdir(parents=True)
    blob = tmp_path / "blob"
    blob.write_bytes(b"HARMLESS DUMMY SAMPLE - NOT A MINER")
    (fake_proc / "exe").symlink_to(blob)
    import hashlib
    s = Signatures(process_names=set(), cmdline_patterns=[], pool_ports=set(),
                   pool_domain_keywords=[], sha256={hashlib.sha256(blob.read_bytes()).hexdigest()})
    det = MinerProcessDetector(s, proc_root=str(tmp_path / "proc"))
    [a] = det.check(ProcInfo(77, "innocent", "innocent", str(blob)))
    assert a.evidence["matched_sha256"]


def test_live_dummy_process_detected(tmp_path, sigs):
    script = tmp_path / "lolMiner"
    script.write_text('#!/bin/sh\nsleep "$1"; :\n')
    script.chmod(0o755)
    proc = subprocess.Popen([str(script), "30", "--algo=etchash"], start_new_session=True,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.3)
        alerts = [a for a in MinerProcessDetector(sigs).scan() if a.evidence["pid"] == proc.pid]
        assert alerts and "lolminer" in alerts[0].evidence["matched_names"]
    finally:
        os.killpg(proc.pid, 15)
        proc.wait()


# ---------------------------------------------------------------- net ----

PROC_NET_TCP = """  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0F02000A:C350 0A7100CB:0D05 01 00000000:00000000 00:00000000 00000000  1000        0 111 1
   1: 0F02000A:C351 0A7100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 112 1
   2: 0F02000A:0D05 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 113 1
"""


def test_parse_and_flag_pool_port(sigs):
    conns = parse_proc_net_tcp(PROC_NET_TCP)
    assert conns[0].remote == "203.0.113.10" and conns[0].remote_port == 3333
    alerts = list(PoolConnectionDetector(sigs).scan(conns))
    assert len(alerts) == 1  # 443 ignored, LISTEN on 3333 ignored
    assert alerts[0].evidence["remote"] == "203.0.113.10:3333"


def test_live_loopback_connection_with_pid(sigs):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for port in (5555, 14444, 7777):
        try:
            srv.bind(("127.0.0.1", port))
            break
        except OSError:
            continue
    srv.listen(1)
    cli = socket.create_connection(("127.0.0.1", port))
    peer, _ = srv.accept()
    try:
        alerts = list(PoolConnectionDetector(sigs).scan(read_connections()))
        mine = [a for a in alerts if a.evidence["remote"] == f"127.0.0.1:{port}"]
        assert mine and mine[0].evidence["pid"] == os.getpid()
        assert not [a for a in PoolConnectionDetector(sigs, ignore_loopback=True).scan(read_connections())
                    if a.evidence["remote"] == f"127.0.0.1:{port}"]
    finally:
        for s in (cli, peer, srv):
            s.close()


def test_stratum_and_domain_in_text(sigs):
    det = PoolConnectionDetector(sigs)
    alerts = list(det.scan_text([("cmd", "miner -o stratum+tcp://eu1.nanopool.example:14444")]))
    kinds = {a.detector for a in alerts}
    assert kinds == {"net.stratum_url", "net.pool_domain"}


def test_domain_keyword_ignores_filenames(sigs):
    det = PoolConnectionDetector(sigs)
    assert list(det.scan_text([("cmd", "python3 threadpool.py --config pool.yaml")])) == []


# -------------------------------------------------------- persistence ----

def test_persistence_diff(tmp_path, sigs):
    root = tmp_path
    (root / "etc/cron.d").mkdir(parents=True)
    (root / "etc/systemd/system").mkdir(parents=True)
    (root / "home/a/.ssh").mkdir(parents=True)
    (root / "etc/cron.d/backup").write_text("0 1 * * * root /usr/bin/backup\n")
    (root / "home/a/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA a@x\n")
    base = snapshot(str(root))
    assert set(base) == {"etc/cron.d/backup", "home/a/.ssh/authorized_keys"}

    (root / "etc/cron.d/.hidden").write_text("* * * * * root /tmp/x --donate-level 1\n")
    (root / "etc/systemd/system/foo.service").write_text("[Service]\nExecStart=/usr/bin/foo\n")
    (root / "home/a/.ssh/authorized_keys").write_text("ssh-ed25519 AAAA a@x\nssh-rsa BBBB evil\n")
    (root / "etc/cron.d/backup").unlink()

    alerts = {a.evidence["path"]: a for a in PersistenceDetector(sigs, str(root)).diff(base)}
    assert alerts["/etc/cron.d/.hidden"].severity == "critical"
    assert alerts["/etc/systemd/system/foo.service"].severity == "high"
    ak = alerts["/home/a/.ssh/authorized_keys"]
    assert ak.detector == "persistence.ssh_key" and ak.evidence["key_count"] == 2
    assert alerts["/etc/cron.d/backup"].evidence["change"] == "removed"


def test_no_changes_no_alerts(tmp_path, sigs):
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    (tmp_path / "etc/cron.d/x").write_text("x")
    base = snapshot(str(tmp_path))
    assert list(PersistenceDetector(sigs, str(tmp_path)).diff(base)) == []


# ------------------------------------------------------------- alerts ----

def test_sink_dedupes_and_filters():
    buf = io.StringIO()
    sink = AlertSink(stream=buf, min_severity="medium")
    a = Alert("x", "high", "s", {"pid": 1})
    assert sink.emit(a, "k") and not sink.emit(a, "k")
    assert not sink.emit(Alert("x", "low", "s"))
    assert buf.getvalue().count("\n") == 1


def test_bad_severity_rejected():
    with pytest.raises(ValueError):
        Alert("x", "urgent", "s")
