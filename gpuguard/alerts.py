"""Alert model and sinks (stdout JSON lines, file, optional webhook)."""

from __future__ import annotations

import json
import socket
from collections import OrderedDict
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
        self._seen: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._webhook_down_until = 0.0

    def emit(self, alert: Alert, dedupe_key: str | None = None, force: bool = False) -> bool:
        if not force and severity_rank(alert.severity) < self.min_rank:
            return False
        if dedupe_key is not None:
            k = (alert.detector, dedupe_key)
            if k in self._seen:
                return False
            self._seen[k] = None
            if len(self._seen) > MAX_DEDUPE_KEYS:  # bound memory on long-running agents
                self._seen.popitem(last=False)
        line = alert.to_json()
        self.stream.write(line + "\n")
        self.stream.flush()
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        if self.webhook_url:
            self._post(alert)
        if len(self.sent) < MAX_KEPT:
            self.sent.append(alert)
        return True

    def emit_all(self, alerts: Iterable[Alert]) -> int:
        return sum(1 for a in alerts if self.emit(a, dedupe_key=_default_key(a)))

    def _post(self, alert: Alert) -> None:
        # Circuit breaker: a dead webhook must not stall detection (5 s timeout x N alerts).
        if time.time() < self._webhook_down_until:
            return
        body = json.dumps({"text": f"[{alert.severity.upper()}] {_chat_escape(alert.summary)}",
                           "alert": alert.to_dict()}, default=str).encode()
        req = urllib.request.Request(
            self.webhook_url, data=body, method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "gpuguard/0.1"},
        )
        try:
            urllib.request.urlopen(req, timeout=self.timeout).close()
        except Exception as exc:  # never let alert delivery crash the agent
            self._webhook_down_until = time.time() + WEBHOOK_BACKOFF_S
            sys.stderr.write(f"gpuguard: webhook delivery failed ({exc}); "
                             f"pausing webhook for {WEBHOOK_BACKOFF_S:.0f}s, alerts still go to stdout/file\n")


MAX_DEDUPE_KEYS = 50_000
MAX_KEPT = 10_000
WEBHOOK_BACKOFF_S = 60.0


def _chat_escape(text: str) -> str:
    """Neutralise chat markup in attacker-influenced text (file names, hostnames).

    Slack/Teams treat <...> as links and mentions (e.g. <!channel>), so a file
    named "<!channel>" in cron.d must not be able to ping a whole channel.
    """
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _default_key(a: Alert) -> str:
    """Stable key so the same finding isn't re-alerted every poll.

    Detectors set evidence["key"] to say exactly what "the same finding" means
    (e.g. same file *and* same content hash). The fallback is the summary text.
    """
    return str(a.evidence.get("key", a.summary))
