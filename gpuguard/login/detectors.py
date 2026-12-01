"""Account-abuse detectors.

Compute theft usually starts with accounts: either stolen ones (credential
stuffing), fresh ones made in bulk (signup bursts), or a stolen session used
from somewhere the real user can't be (impossible travel). These detectors
run over plain auth-log records so they can sit next to any IdP or app log.

Input schema (JSON lines or CSV with a header). Required: ts, user, ip, event,
success. Optional: lat, lon, country, asn, device_fp.
  ts        ISO-8601 or epoch seconds
  event     "login" | "signup"
  success   true/false (CSV: 1/0/true/false)
"""

from __future__ import annotations

import csv
import json
import math
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, Iterator

from ..alerts import Alert


@dataclass
class AuthEvent:
    ts: float
    user: str
    ip: str
    event: str = "login"
    success: bool = True
    lat: float | None = None
    lon: float | None = None
    country: str | None = None
    asn: int | None = None
    device_fp: str | None = None


def _ts(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip()
    try:
        return float(s)
    except ValueError:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()


def _bool(v) -> bool:
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "y", "ok", "success")


def _opt_float(v) -> float | None:
    return None if v in (None, "") else float(v)


def _opt_int(v) -> int | None:
    if v in (None, ""):
        return None
    s = str(v).upper().removeprefix("AS")
    return int(s)


def _from_dict(d: dict) -> AuthEvent:
    return AuthEvent(
        ts=_ts(d["ts"]), user=str(d["user"]), ip=str(d["ip"]),
        event=str(d.get("event") or "login").lower(), success=_bool(d.get("success", True)),
        lat=_opt_float(d.get("lat")), lon=_opt_float(d.get("lon")),
        country=d.get("country") or None, asn=_opt_int(d.get("asn")),
        device_fp=d.get("device_fp") or None,
    )


def load_events(path: str) -> list[AuthEvent]:
    with open(path, encoding="utf-8", newline="") as fh:
        if path.endswith(".csv"):
            rows = list(csv.DictReader(fh))
        else:
            text = fh.read().strip()
            rows = json.loads(text) if text.startswith("[") else \
                [json.loads(ln) for ln in text.splitlines() if ln.strip()]
    events = [_from_dict(r) for r in rows]
    events.sort(key=lambda e: e.ts)
    return events


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


# --------------------------------------------------------------------------

def impossible_travel(events: Iterable[AuthEvent], max_kmh: float = 1000.0,
                      min_km: float = 500.0) -> Iterator[Alert]:
    """Successive successful logins for one user that imply faster-than-jet travel.

    min_km ignores small hops where IP geolocation error dominates.
    """
    last: dict[str, AuthEvent] = {}
    for e in events:
        if e.event != "login" or not e.success or e.lat is None or e.lon is None:
            continue
        prev = last.get(e.user)
        last[e.user] = e
        if prev is None or prev.ip == e.ip:
            continue
        km = haversine_km(prev.lat, prev.lon, e.lat, e.lon)
        if km < min_km:
            continue
        hours = max((e.ts - prev.ts) / 3600.0, 1 / 60)  # floor at 1 minute
        speed = km / hours
        if speed > max_kmh:
            yield Alert(
                detector="login.impossible_travel", ts=e.ts,
                severity="high" if speed > 3 * max_kmh else "medium",
                summary=(f"User {e.user}: {prev.country or '?'} -> {e.country or '?'} "
                         f"{km:.0f} km in {hours * 60:.0f} min (~{speed:,.0f} km/h)"),
                evidence={"key": f"{e.user}@{e.ts}", "user": e.user,
                          "from": {"ip": prev.ip, "ts": _iso(prev.ts), "country": prev.country},
                          "to": {"ip": e.ip, "ts": _iso(e.ts), "country": e.country},
                          "km": round(km), "kmh": round(speed)},
            )


def signup_bursts(events: Iterable[AuthEvent], window_s: float = 600.0,
                  threshold: int = 8) -> Iterator[Alert]:
    """Many new accounts from one ASN or one device fingerprint in a short window.

    Fires once per burst (re-arms after the window drains below threshold).
    """
    windows: dict[tuple[str, str], deque[AuthEvent]] = defaultdict(deque)
    firing: set[tuple[str, str]] = set()
    for e in events:
        if e.event != "signup":
            continue
        keys = []
        if e.asn is not None:
            keys.append(("asn", f"AS{e.asn}"))
        if e.device_fp:
            keys.append(("device_fp", e.device_fp))
        for k in keys:
            w = windows[k]
            w.append(e)
            while w and e.ts - w[0].ts > window_s:
                w.popleft()
            if len(w) >= threshold and k not in firing:
                firing.add(k)
                users = sorted({x.user for x in w})
                yield Alert(
                    detector=f"login.signup_burst.{k[0]}", ts=e.ts,
                    severity="high" if k[0] == "device_fp" else "medium",
                    summary=f"{len(w)}+ signups from {k[0]}={k[1]} within {window_s / 60:.0f} min",
                    evidence={"key": f"{k[1]}@{w[0].ts}", k[0]: k[1], "count": len(w),
                              "first": _iso(w[0].ts), "last": _iso(e.ts),
                              "sample_users": users[:10], "distinct_ips": len({x.ip for x in w})},
                )
            elif len(w) < threshold:
                firing.discard(k)


def credential_stuffing(events: Iterable[AuthEvent], window_s: float = 900.0,
                        min_failures: int = 20, min_users: int = 10,
                        min_fail_ratio: float = 0.8) -> Iterator[Alert]:
    """Few IPs, many accounts, mostly failures.

    Per source IP over a sliding window: lots of failed logins spread across
    many *different* usernames. That spread separates stuffing (one IP, many
    accounts) from a user who forgot their password (one account, a few tries).
    Any success inside such a window is reported as a likely compromised account.
    """
    windows: dict[str, deque[AuthEvent]] = defaultdict(deque)
    fired: set[str] = set()
    last_hot: dict[str, float] = {}  # last time the IP met the stuffing criteria
    for e in events:
        if e.event != "login":
            continue
        w = windows[e.ip]
        w.append(e)
        while w and e.ts - w[0].ts > window_s:
            w.popleft()
        fails = [x for x in w if not x.success]
        users = {x.user for x in w}
        ratio = len(fails) / len(w)
        hot = len(fails) >= min_failures and len(users) >= min_users and ratio >= min_fail_ratio
        if hot:
            last_hot[e.ip] = e.ts
            if e.ip not in fired:
                fired.add(e.ip)
                yield Alert(
                    detector="login.credential_stuffing", severity="high", ts=e.ts,
                    summary=(f"IP {e.ip}: {len(fails)} failed logins across {len(users)} "
                             f"accounts in {window_s / 60:.0f} min ({ratio:.0%} failure)"),
                    evidence={"key": e.ip, "ip": e.ip, "asn": e.asn, "failures": len(fails),
                              "distinct_users": len(users), "fail_ratio": round(ratio, 3),
                              "first": _iso(w[0].ts), "last": _iso(e.ts)},
                )
                # look back: successes earlier in this window, before the threshold tripped
                for x in w:
                    if x.success and x is not e:
                        yield Alert(
                            detector="login.stuffing_success", severity="critical", ts=x.ts,
                            summary=f"Successful login for {x.user} from stuffing source {x.ip}",
                            evidence={"key": f"{x.ip}|{x.user}", "ip": x.ip, "user": x.user,
                                      "ts": _iso(x.ts)},
                        )
        # A success counts as "from a stuffing source" only while that IP was hot
        # recently; IPs get reassigned, so it shouldn't stay tainted forever.
        if e.success and e.ip in last_hot and e.ts - last_hot[e.ip] <= window_s:
            yield Alert(
                detector="login.stuffing_success", severity="critical", ts=e.ts,
                summary=f"Successful login for {e.user} from stuffing source {e.ip}",
                evidence={"key": f"{e.ip}|{e.user}", "ip": e.ip, "user": e.user, "ts": _iso(e.ts)},
            )


def analyze(events: list[AuthEvent], **kw) -> list[Alert]:
    alerts: list[Alert] = []
    alerts += impossible_travel(events, **{k: v for k, v in kw.items() if k in ("max_kmh", "min_km")})
    alerts += signup_bursts(events)
    alerts += credential_stuffing(events)
    return alerts
