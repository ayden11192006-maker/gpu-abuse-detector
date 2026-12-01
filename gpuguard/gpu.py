"""GPU telemetry sources and the "busy GPU, nobody home" detector.

The core signal for compute theft on a cloud-gaming / rental VM is simple:
the GPU is pinned (utilization, power, memory) for a sustained period while
no legitimate user session is active, or the session has been idle.
"""

from __future__ import annotations

import shutil
import subprocess
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable, Iterator, Protocol

from .alerts import Alert


@dataclass
class GpuSample:
    index: int
    util_pct: float        # 0-100
    power_w: float
    power_limit_w: float
    mem_used_mb: float
    mem_total_mb: float
    name: str = "gpu"

    @property
    def power_known(self) -> bool:
        return self.power_limit_w > 0  # many vGPU / some consumer SKUs report [N/A]

    @property
    def mem_known(self) -> bool:
        return self.mem_total_mb > 0

    @property
    def power_pct(self) -> float:
        return 100.0 * self.power_w / self.power_limit_w if self.power_known else 0.0

    @property
    def mem_pct(self) -> float:
        return 100.0 * self.mem_used_mb / self.mem_total_mb if self.mem_known else 0.0


class GpuSource(Protocol):
    def read(self) -> list[GpuSample]: ...


class NvidiaSmiSource:
    """Reads live telemetry from `nvidia-smi` (ships with the NVIDIA driver)."""

    QUERY = "index,name,utilization.gpu,power.draw,power.limit,memory.used,memory.total"

    def __init__(self, binary: str = "nvidia-smi") -> None:
        self.binary = binary

    @staticmethod
    def available(binary: str = "nvidia-smi") -> bool:
        return shutil.which(binary) is not None

    def read(self) -> list[GpuSample]:
        out = subprocess.run(
            [self.binary, f"--query-gpu={self.QUERY}", "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=10, check=True,
        ).stdout
        return self.parse(out)

    @staticmethod
    def parse(text: str) -> list[GpuSample]:
        samples = []
        for line in text.strip().splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) != 7:
                continue

            def num(s: str) -> float:
                try:
                    return float(s)
                except ValueError:  # "[N/A]" on some SKUs
                    return 0.0

            samples.append(GpuSample(
                index=int(parts[0]), name=parts[1], util_pct=num(parts[2]),
                power_w=num(parts[3]), power_limit_w=num(parts[4]),
                mem_used_mb=num(parts[5]), mem_total_mb=num(parts[6]),
            ))
        return samples


class NoGpuSource:
    """Used when no GPU telemetry is available; reports nothing (and the agent
    warns at startup) rather than pretending with simulated data."""

    def read(self) -> list[GpuSample]:
        return []


class MockGpuSource:
    """Deterministic simulated GPU for demos and tests (no hardware needed).

    `profile` is a function tick -> (util%, power%, mem%), or use a preset:
      "idle", "gaming" (bursty), "miner" (flat and pinned).
    """

    PRESETS: dict[str, Callable[[int], tuple[float, float, float]]] = {
        "idle":   lambda t: (2 + (t % 3), 12.0, 6.0),
        "gaming": lambda t: (55 + 35 * ((t * 7) % 10) / 10, 60 + (t % 5) * 6, 45 + (t % 4)),
        "miner":  lambda t: (99.0 + (t % 2) * 0.5, 96.0, 88.0),
    }

    def __init__(self, profile: str | Callable[[int], tuple[float, float, float]] = "idle",
                 gpus: int = 1, power_limit_w: float = 320.0, mem_total_mb: float = 16384.0) -> None:
        self.profile = self.PRESETS[profile] if isinstance(profile, str) else profile
        self.gpus = gpus
        self.power_limit_w = power_limit_w
        self.mem_total_mb = mem_total_mb
        self.tick = 0

    def set_profile(self, profile: str) -> None:
        self.profile = self.PRESETS[profile]

    def read(self) -> list[GpuSample]:
        u, p, m = self.profile(self.tick)
        self.tick += 1
        return [GpuSample(index=i, name="Simulated RTX", util_pct=u,
                          power_w=self.power_limit_w * p / 100, power_limit_w=self.power_limit_w,
                          mem_used_mb=self.mem_total_mb * m / 100, mem_total_mb=self.mem_total_mb)
                for i in range(self.gpus)]


# --------------------------------------------------------------------------
# Session state: is a real person using this VM?
# --------------------------------------------------------------------------

@dataclass
class SessionState:
    active: bool          # a streaming/interactive session is connected
    idle_seconds: float   # seconds since last user input (0 if unknown)


class SessionSource(Protocol):
    def read(self) -> SessionState: ...


class StaticSession:
    """Mock session source; mutate .state from a demo or test."""

    def __init__(self, active: bool = False, idle_seconds: float = 0.0) -> None:
        self.state = SessionState(active, idle_seconds)

    def read(self) -> SessionState:
        return self.state


class FileSession:
    """Reads session state from a small JSON file, e.g. written by the
    platform's streaming broker: {"active": true, "idle_seconds": 12}.

    This keeps the agent generic: every platform knows whether a client is
    connected; the agent just needs to be told.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    def read(self) -> SessionState:
        import json
        try:
            with open(self.path, encoding="utf-8") as fh:
                d = json.load(fh)
            return SessionState(bool(d.get("active")), float(d.get("idle_seconds", 0)))
        except (OSError, ValueError):
            return SessionState(False, 0.0)  # fail "no session": more alerts, not fewer


class WhoSession:
    """Fallback: treats any logged-in TTY/X session from `who` as active."""

    def read(self) -> SessionState:
        try:
            out = subprocess.run(["who"], capture_output=True, text=True, timeout=5).stdout
        except (OSError, subprocess.SubprocessError):
            return SessionState(False, 0.0)
        return SessionState(bool(out.strip()), 0.0)


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------

@dataclass
class GpuThresholds:
    util_pct: float = 90.0
    power_pct: float = 80.0
    mem_pct: float = 50.0
    window: int = 10                 # consecutive samples that must all be "hot"
    idle_after_s: float = 900.0      # a session idle this long counts as "nobody home"
    flatness_stdev: float = 3.0      # miners are flat; games are bursty


class GpuIdleSaturationDetector:
    """Flags GPUs that stay saturated across a full window with nobody home.

    Also adds a "flatness" hint: a miner's utilization barely moves, while
    games and renders fluctuate. Flatness raises severity; it's not required.
    """

    name = "gpu.idle_saturation"

    def __init__(self, thresholds: GpuThresholds | None = None) -> None:
        self.t = thresholds or GpuThresholds()
        self.hist: dict[int, deque[GpuSample]] = defaultdict(lambda: deque(maxlen=self.t.window))
        self.unattended: deque[bool] = deque(maxlen=self.t.window)
        self.firing: set[int] = set()            # GPUs currently in an alerted episode
        self.episodes: dict[int, int] = defaultdict(int)

    def _hot(self, x: GpuSample) -> bool:
        # A metric the card doesn't report ([N/A]) must not make the check
        # impossible to satisfy; that would be a silent blind spot.
        return (x.util_pct >= self.t.util_pct
                and (not x.power_known or x.power_pct >= self.t.power_pct)
                and (not x.mem_known or x.mem_pct >= self.t.mem_pct))

    def observe(self, samples: list[GpuSample], session: SessionState) -> Iterator[Alert]:
        nobody_home = (not session.active) or session.idle_seconds >= self.t.idle_after_s
        self.unattended.append(nobody_home)
        for s in samples:
            h = self.hist[s.index]
            h.append(s)
            if not (self.unattended[-1] and self._hot(s)):
                self.firing.discard(s.index)  # episode over; the next one alerts again
                continue
            if (len(h) < self.t.window or not all(self.unattended)
                    or not all(self._hot(x) for x in h) or s.index in self.firing):
                continue
            self.firing.add(s.index)
            self.episodes[s.index] += 1
            utils = [x.util_pct for x in h]
            mean = sum(utils) / len(utils)
            stdev = (sum((u - mean) ** 2 for u in utils) / len(utils)) ** 0.5
            flat = stdev <= self.t.flatness_stdev
            yield Alert(
                detector=self.name,
                severity="high" if flat else "medium",
                summary=(f"GPU {s.index} saturated for {len(h)} samples (util~{mean:.0f}%"
                         + (f", power~{s.power_pct:.0f}%" if s.power_known else ", power n/a")
                         + ") with no active user session"),
                evidence={
                    "key": f"gpu{s.index}#episode{self.episodes[s.index]}",
                    "gpu_index": s.index, "gpu_name": s.name,
                    "util_mean": round(mean, 1), "util_stdev": round(stdev, 2),
                    "power_pct": round(s.power_pct, 1) if s.power_known else None,
                    "mem_pct": round(s.mem_pct, 1) if s.mem_known else None,
                    "session_active": session.active, "idle_seconds": session.idle_seconds,
                    "flat_profile": flat,
                },
            )
