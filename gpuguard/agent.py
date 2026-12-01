"""The host agent: ties the detectors together and runs a poll loop."""

from __future__ import annotations

import os
import sys
import time
from typing import Callable, Iterable
from dataclasses import dataclass, field

from .alerts import Alert, AlertSink, _default_key
from .gpu import (FileSession, GpuIdleSaturationDetector, GpuSource, GpuThresholds,
                  MockGpuSource, NoGpuSource, NvidiaSmiSource, SessionSource, StaticSession,
                  WhoSession)
from .net import PoolConnectionDetector
from .persistence import PersistenceDetector, load_baseline, save_baseline, snapshot
from .procs import MinerProcessDetector, iter_processes
from .signatures import Signatures


@dataclass
class AgentConfig:
    gpu_source: str = "auto"            # auto | nvidia | mock
    mock_profile: str = "idle"
    session_file: str | None = None     # JSON {"active":bool,"idle_seconds":n}
    proc_root: str = "/proc"
    persist_root: str = "/"
    baseline_path: str = "/var/lib/gpuguard/baseline.json"
    signatures_path: str | None = None
    interval_s: float = 30.0
    thresholds: GpuThresholds = field(default_factory=GpuThresholds)
    ignore_loopback: bool = False
    heartbeat_s: float = 0.0            # >0: emit agent.heartbeat this often (detect a killed agent)


def make_gpu_source(cfg: AgentConfig) -> GpuSource:
    if cfg.gpu_source == "mock":
        return MockGpuSource(cfg.mock_profile)
    if cfg.gpu_source == "nvidia" or NvidiaSmiSource.available():
        return NvidiaSmiSource()
    # Never fall back to simulated data on a real host: that would look healthy
    # while actually being blind. Say so loudly instead.
    sys.stderr.write("gpuguard: WARNING nvidia-smi not found; GPU checks disabled "
                     "(other detectors still run). Use --gpu-source mock to simulate.\n")
    return NoGpuSource()


def make_session_source(cfg: AgentConfig) -> SessionSource:
    if cfg.session_file:
        return FileSession(cfg.session_file)
    if cfg.gpu_source == "mock":
        return StaticSession(active=False)
    return WhoSession()


class Agent:
    def __init__(self, cfg: AgentConfig, sink: AlertSink,
                 gpu: GpuSource | None = None, session: SessionSource | None = None) -> None:
        self.cfg = cfg
        self.sink = sink
        self.sigs = Signatures.load(cfg.signatures_path)
        self.gpu = gpu or make_gpu_source(cfg)
        self.session = session or make_session_source(cfg)
        self.gpu_det = GpuIdleSaturationDetector(cfg.thresholds)
        self.proc_det = MinerProcessDetector(self.sigs, cfg.proc_root)
        self.net_det = PoolConnectionDetector(self.sigs, cfg.proc_root, cfg.ignore_loopback)
        self.persist_det = PersistenceDetector(self.sigs, cfg.persist_root)
        self.baseline = load_baseline(cfg.baseline_path)
        if self.baseline is None:
            self.baseline = snapshot(cfg.persist_root)
            try:
                os.makedirs(os.path.dirname(cfg.baseline_path) or ".", exist_ok=True)
                save_baseline(self.baseline, cfg.baseline_path)
            except OSError:
                pass  # keep the in-memory baseline

    def tick(self) -> list[Alert]:
        """One poll. Each detector is isolated: a failure in one (nvidia-smi
        hanging, a /proc race) is reported and the others still run."""
        alerts: list[Alert] = []
        procs: list = []

        def guarded(name: str, fn: Callable[[], Iterable[Alert]]) -> None:
            try:
                alerts.extend(fn())
            except Exception as exc:  # noqa: BLE001 - keep the agent alive
                alerts.append(Alert("agent.detector_error", "medium",
                                    f"Detector {name} failed: {type(exc).__name__}: {exc}",
                                    {"key": f"{name}|{type(exc).__name__}", "detector": name}))

        guarded("gpu", lambda: self.gpu_det.observe(self.gpu.read(), self.session.read()))
        guarded("procs", lambda: procs.extend(iter_processes(self.cfg.proc_root)) or [])
        guarded("proc.miner", lambda: self.proc_det.scan(procs))
        guarded("net.pool_port", lambda: self.net_det.scan())
        guarded("net.text", lambda: self.net_det.scan_text(
            (f"pid {p.pid} cmdline", p.cmdline) for p in procs if p.pid != os.getpid()))
        guarded("persistence", lambda: self.persist_det.diff(self.baseline))
        return [a for a in alerts if self.sink.emit(a, dedupe_key=_default_key(a))]

    def heartbeat(self) -> None:
        self.sink.emit(Alert("agent.heartbeat", "info", "gpuguard agent alive",
                             {"gpu_source": type(self.gpu).__name__,
                              "session_source": type(self.session).__name__}), force=True)

    def run(self, iterations: int | None = None) -> None:
        n = 0
        last_beat = 0.0
        while iterations is None or n < iterations:
            if self.cfg.heartbeat_s > 0 and time.time() - last_beat >= self.cfg.heartbeat_s:
                self.heartbeat()
                last_beat = time.time()
            self.tick()
            n += 1
            if iterations is None or n < iterations:
                time.sleep(self.cfg.interval_s)

