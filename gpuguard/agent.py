"""The host agent: ties the detectors together and runs a poll loop."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field

from .alerts import Alert, AlertSink
from .gpu import (FileSession, GpuIdleSaturationDetector, GpuSource, GpuThresholds,
                  MockGpuSource, NvidiaSmiSource, SessionSource, StaticSession, WhoSession)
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


def make_gpu_source(cfg: AgentConfig) -> GpuSource:
    if cfg.gpu_source == "nvidia" or (cfg.gpu_source == "auto" and NvidiaSmiSource.available()):
        return NvidiaSmiSource()
    return MockGpuSource(cfg.mock_profile)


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
        alerts: list[Alert] = []
        alerts += self.gpu_det.observe(self.gpu.read(), self.session.read())
        procs = list(iter_processes(self.cfg.proc_root))
        alerts += self.proc_det.scan(procs)
        alerts += self.net_det.scan()
        alerts += self.net_det.scan_text((f"pid {p.pid} cmdline", p.cmdline)
                                         for p in procs if p.pid != os.getpid())
        alerts += self.persist_det.diff(self.baseline)
        emitted = [a for a in alerts if self.sink.emit(a, dedupe_key=_key(a))]
        return emitted

    def run(self, iterations: int | None = None) -> None:
        n = 0
        while iterations is None or n < iterations:
            self.tick()
            n += 1
            if iterations is None or n < iterations:
                time.sleep(self.cfg.interval_s)


def _key(a: Alert) -> str:
    from .alerts import _default_key
    return _default_key(a)
