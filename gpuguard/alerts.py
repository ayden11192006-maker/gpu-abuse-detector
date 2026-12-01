"""Alert model and sinks (stdout JSON lines, file, optional webhook)."""

from __future__ import annotations

import json
import socket
import sys
import time
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import IO, Any, Iterable

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass
class Alert:
    detector: str          # e.g. "gpu.idle_saturation", "proc.miner_name"
    severity: str          # one of SEVERITIES
    summary: str           # one human-readable line
    evidence: dict[str, Any] = field(default_factory=dict)
    host: str = field(default_factory=socket.gethostname)
    ts: float = field(default_factory=time.time)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"bad severity {self.severity!r}")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, default=str)


def severity_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


class AlertSink:
    """Writes alerts as JSON lines and optionally POSTs them to a webhook.

    The webhook is the only network egress in the agent, and it only goes
    to a URL the operator configures (e.g. a Slack/Teams/SIEM endpoint).
    """

    def __init__(
        self,
        stream: IO[str] | None = None,
        path: str | None = None,
        webhook_url: str | None = None,
        min_severity: str = "low",
        timeout: float = 5.0,
    ) -> None:
        self.stream = stream if stream is not None else sys.stdout
        self.path = path
        self.webhook_url = webhook_url
        self.min_rank = severity_rank(min_severity)
        self.timeout = timeout
        self.sent: list[Alert] = []
        self._seen: set[tuple[str, str]] = set()

    def emit(self, alert: Alert, dedupe_key: str | None = None) -> bool:
        if severity_rank(alert.severity) < self.min_rank:
            return False
        if dedupe_key is not None:
            k = (alert.detector, dedupe_key)
            if k in self._seen:
                return False
            self._seen.add(k)
        line = alert.to_json()
        self.stream.write(line + "\n")
        self.stream.flush()
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        if self.webhook_url:
            self._post(alert)
        self.sent.append(alert)
        return True

    def emit_all(self, alerts: Iterable[Alert]) -> int:
        return sum(1 for a in alerts if self.emit(a, dedupe_key=_default_key(a)))

    def _post(self, alert: Alert) -> None:
        body = json.dumps({"text": f"[{alert.severity.upper()}] {alert.summary}",
                           "alert": alert.to_dict()}, default=str).encode()
        req = urllib.request.Request(
            self.webhook_url, data=body, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "gpuguard/0.1"},
        )
        try:
            urllib.request.urlopen(req, timeout=self.timeout).close()
        except Exception as exc:  # never let alert delivery crash the agent
            sys.stderr.write(f"gpuguard: webhook delivery failed: {exc}\n")


def _default_key(a: Alert) -> str:
    """Stable key so the same finding isn't re-alerted every poll."""
    ev = a.evidence
    for k in ("pid", "path", "remote", "gpu_index", "key"):
        if k in ev:
            return f"{k}={ev[k]}"
    return a.summary
