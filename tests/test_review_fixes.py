"""Regression tests for issues found in the code review."""

import io
import json
import os
import socket
import subprocess
import sys

from gpuguard.agent import Agent, AgentConfig, make_gpu_source
from gpuguard.alerts import Alert, AlertSink, _chat_escape, _default_key
from gpuguard.gpu import (GpuIdleSaturationDetector, GpuSample, GpuThresholds, MockGpuSource,
                          NoGpuSource, SessionState, StaticSession)
from gpuguard.login.detectors import AuthEvent, credential_stuffing
from gpuguard.net import Conn, PoolConnectionDetector
from gpuguard.persistence import PersistenceDetector, snapshot
from gpuguard.signatures import Signatures

SIGS = Signatures.load()
NOBODY = SessionState(False, 0)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _sink():
    return AlertSink(stream=io.StringIO())


# --- GPU: a second hijack after the first must alert again --------------------

def test_gpu_realerts_on_new_episode_through_sink():
    det, sink = GpuIdleSaturationDetector(GpuThresholds(window=3)), _sink()
    src = MockGpuSource("miner")
    for profile, n in (("miner", 5), ("idle", 3), ("miner", 5)):
        src.set_profile(profile)
        for _ in range(n):
            for a in det.observe(src.read(), NOBODY):
                sink.emit(a, _default_key(a))
    assert len(sink.sent) == 2


def test_gpu_fires_once_per_episode_not_every_poll():
    det = GpuIdleSaturationDetector(GpuThresholds(window=3))
    src = MockGpuSource("miner")
    assert sum(len(list(det.observe(src.read(), NOBODY))) for _ in range(20)) == 1


def test_gpu_with_na_power_and_memory_still_detects():
    det = GpuIdleSaturationDetector(GpuThresholds(window=3))
    s = GpuSample(0, util_pct=99, power_w=0, power_limit_w=0, mem_used_mb=0, mem_total_mb=0)
    alerts = [a for _ in range(3) for a in det.observe([s], NOBODY)]
    assert len(alerts) == 1 and alerts[0].evidence["power_pct"] is None


def test_auto_without_nvidia_smi_is_not_silently_mocked(monkeypatch, capsys):
    monkeypatch.setenv("PATH", "/nonexistent")
    src = make_gpu_source(AgentConfig(gpu_source="auto", mock_profile="miner"))
    assert isinstance(src, NoGpuSource)
    assert "GPU checks disabled" in capsys.readouterr().err


# --- agent: one broken detector must not kill the others ----------------------

class Boom:
    def read(self):
        raise TimeoutError("nvidia-smi hung")


def test_agent_survives_failing_gpu_source(tmp_path):
    cfg = AgentConfig(gpu_source="mock", persist_root=str(tmp_path),
                      baseline_path=str(tmp_path / "b.json"))
    agent = Agent(cfg, _sink(), gpu=Boom(), session=StaticSession())
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    (tmp_path / "etc/cron.d/new").write_text("* * * * * root /bin/true\n")
    dets = {a.detector for a in agent.tick()}
    assert "agent.detector_error" in dets and "persistence.cron" in dets
    assert agent.tick() == []  # the same error is not repeated every poll


# --- persistence --------------------------------------------------------------

def test_second_modification_of_same_file_alerts_again(tmp_path):
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    f = tmp_path / "etc/cron.d/job"
    f.write_text("a\n")
    base, sink = snapshot(str(tmp_path)), _sink()
    det = PersistenceDetector(SIGS, str(tmp_path))
    for content in ("b\n", "b\n", "c\n"):
        f.write_text(content)
        for a in det.diff(base):
            sink.emit(a, _default_key(a))
    assert len(sink.sent) == 2


def test_word_containing_miner_name_is_not_critical(tmp_path):
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    base = snapshot(str(tmp_path))
    (tmp_path / "etc/cron.d/report").write_text("0 6 * * * root /opt/examiner/run --trexample\n")
    [a] = PersistenceDetector(SIGS, str(tmp_path)).diff(base)
    assert a.severity == "medium"


def test_oversized_planted_file_is_still_tracked(tmp_path):
    (tmp_path / "etc/cron.d").mkdir(parents=True)
    base = snapshot(str(tmp_path))
    big = tmp_path / "etc/cron.d/big"
    with open(big, "wb") as fh:
        fh.truncate(20 * 1024 * 1024)  # sparse, larger than the hash cap
    snap = snapshot(str(tmp_path))
    assert snap["etc/cron.d/big"].startswith("oversize:")
    assert [a.evidence["path"] for a in PersistenceDetector(SIGS, str(tmp_path)).diff(base)] \
        == ["/etc/cron.d/big"]


def test_baseline_cli_creates_missing_directory(tmp_path):
    target = tmp_path / "deep" / "dir" / "baseline.json"
    env = {**os.environ, "PYTHONPATH": ROOT}
    subprocess.run([sys.executable, "-m", "gpuguard", "baseline", "--persist-root", str(tmp_path),
                    "--baseline", str(target)], check=True, env=env, capture_output=True)
    assert json.loads(target.read_text()) == {}


# --- network ------------------------------------------------------------------

def test_pidless_connections_to_different_pools_are_not_merged():
    conns = [Conn("10.0.0.2", 50000, "203.0.113.10", 3333, "01", 0),
             Conn("10.0.0.2", 50001, "198.51.100.7", 4444, "01", 0)]
    sink = _sink()
    for a in PoolConnectionDetector(SIGS).scan(conns):
        sink.emit(a, _default_key(a))
    assert len(sink.sent) == 2


def test_ignore_loopback_covers_ipv4_mapped_ipv6():
    conns = [Conn("::ffff:127.0.0.1", 50000, "::ffff:127.0.0.1", 3333, "01", 0)]
    assert list(PoolConnectionDetector(SIGS, ignore_loopback=True).scan(conns)) == []


def test_ntp_pool_is_not_a_mining_pool():
    det = PoolConnectionDetector(SIGS)
    assert list(det.scan_text([("cmd", "chronyd -f /etc/chrony.conf server 0.pool.ntp.org")])) == []


def test_generic_miner_name_not_flagged():
    from gpuguard.procs import MinerProcessDetector, ProcInfo
    assert list(MinerProcessDetector(SIGS).check(ProcInfo(9, "miner", "miner --help", None))) == []


# --- alerts / webhook ---------------------------------------------------------

def test_webhook_text_cannot_ping_a_channel():
    assert _chat_escape("cron.d/<!channel> <http://x|y>") == "cron.d/&lt;!channel&gt; &lt;http://x|y&gt;"


def test_dead_webhook_backs_off_instead_of_stalling():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()  # nothing listening -> connection refused
    sink = AlertSink(stream=io.StringIO(), webhook_url=f"http://127.0.0.1:{port}/", timeout=1)
    for i in range(5):
        sink.emit(Alert("x", "high", f"a{i}"))
    assert len(sink.sent) == 5 and sink._webhook_down_until > 0


# --- login --------------------------------------------------------------------

def test_stuffing_ip_success_long_after_attack_is_not_flagged():
    T = 1_796_083_200.0
    ev = [AuthEvent(T + i * 5, f"u{i}", "203.0.113.66", success=False) for i in range(30)]
    ev.append(AuthEvent(T + 2 * 86400, "new-tenant", "203.0.113.66", success=True))
    assert [a.detector for a in credential_stuffing(ev)] == ["login.credential_stuffing"]


def test_login_alert_timestamps_are_event_times():
    T = 1_796_083_200.0
    ev = [AuthEvent(T + i * 5, f"u{i}", "203.0.113.66", success=False) for i in range(30)]
    [a] = credential_stuffing(ev)
    assert T <= a.ts <= T + 150
