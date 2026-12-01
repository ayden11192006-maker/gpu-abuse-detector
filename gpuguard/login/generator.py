"""Synthetic auth-log generator with labelled attack injections.

All identities are fake. IPs come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and ASNs from the RFC 6996
private range (64512-65534), so no generated record points at a real network.
"""

from __future__ import annotations

import csv
import json
import random
from dataclasses import asdict

from .detectors import AuthEvent

CITIES = [  # (country, lat, lon) - approximate city centres
    ("CA", 43.65, -79.38), ("CA", 45.50, -73.57), ("CA", 49.28, -123.12),
    ("US", 40.71, -74.01), ("US", 37.77, -122.42), ("US", 41.88, -87.63),
    ("FR", 48.86, 2.35), ("DE", 50.11, 8.68), ("GB", 51.51, -0.13),
    ("JP", 35.68, 139.69), ("BR", -23.55, -46.63), ("AU", -33.87, 151.21),
]
DOC_NETS = ["192.0.2.", "198.51.100.", "203.0.113."]


def _ip(rng: random.Random) -> str:
    return rng.choice(DOC_NETS) + str(rng.randint(1, 199))  # .200+ reserved for attackers


def generate(seed: int = 7, users: int = 200, hours: float = 24.0,
             start_ts: float = 1_796_083_200.0,  # 2026-12-01T00:00:00Z
             inject: bool = True) -> tuple[list[AuthEvent], dict[str, list]]:
    """Return (events sorted by time, ground-truth labels)."""
    rng = random.Random(seed)
    span = hours * 3600
    events: list[AuthEvent] = []
    truth: dict[str, list] = {"impossible_travel_users": [], "signup_burst_asn": [],
                              "signup_burst_device": [], "stuffing_ips": [], "stuffing_compromised": []}

    # --- benign population ---------------------------------------------------
    profiles = []
    for i in range(users):
        country, lat, lon = rng.choice(CITIES)
        profiles.append({
            "user": f"user{i:04d}", "country": country, "lat": lat, "lon": lon,
            "ip": _ip(rng), "asn": rng.randint(64512, 64600), "fp": f"fp-{rng.getrandbits(40):010x}",
        })
    for p in profiles:
        for _ in range(rng.randint(1, 6)):
            t = start_ts + rng.uniform(0, span)
            if rng.random() < 0.08:  # occasional typo before success
                events.append(AuthEvent(t - 20, p["user"], p["ip"], "login", False,
                                        p["lat"], p["lon"], p["country"], p["asn"], p["fp"]))
            events.append(AuthEvent(t, p["user"], p["ip"], "login", True,
                                    p["lat"] + rng.uniform(-0.2, 0.2), p["lon"] + rng.uniform(-0.2, 0.2),
                                    p["country"], p["asn"], p["fp"]))
    # organic signups, spread out
    for j in range(25):
        country, lat, lon = rng.choice(CITIES)
        events.append(AuthEvent(start_ts + rng.uniform(0, span), f"new{j:04d}", _ip(rng), "signup", True,
                                lat, lon, country, rng.randint(64512, 64600), f"fp-{rng.getrandbits(40):010x}"))

    if inject:
        # --- impossible travel: same account, far city, minutes later -------
        for p in rng.sample(profiles, 3):
            t = start_ts + rng.uniform(0.2, 0.8) * span
            far = max(CITIES, key=lambda c: abs(c[2] - p["lon"]) + abs(c[1] - p["lat"]))
            events.append(AuthEvent(t, p["user"], p["ip"], "login", True,
                                    p["lat"], p["lon"], p["country"], p["asn"], p["fp"]))
            events.append(AuthEvent(t + rng.uniform(300, 1500), p["user"], _ip(rng), "login", True,
                                    far[1], far[2], far[0], 65001, "fp-attacker01"))
            truth["impossible_travel_users"].append(p["user"])

        # --- signup burst from one hosting ASN, rotating IPs -----------------
        t0 = start_ts + 0.4 * span
        for k in range(15):
            events.append(AuthEvent(t0 + k * rng.uniform(10, 30), f"gpu-farm-{k:03d}", _ip(rng), "signup",
                                    True, 50.11, 8.68, "DE", 65010, f"fp-{rng.getrandbits(40):010x}"))
        truth["signup_burst_asn"].append(65010)

        # --- signup burst from one device fingerprint, rotating ASNs ---------
        t0 = start_ts + 0.6 * span
        for k in range(10):
            events.append(AuthEvent(t0 + k * rng.uniform(20, 50), f"trial-{k:03d}", _ip(rng), "signup",
                                    True, None, None, None, rng.randint(65100, 65200), "fp-headless-77"))
        truth["signup_burst_device"].append("fp-headless-77")

        # --- credential stuffing: 3 IPs, many real + fake usernames ----------
        t0 = start_ts + 0.7 * span
        attackers = ["203.0.113.210", "203.0.113.211", "198.51.100.220"]
        targets = [p["user"] for p in rng.sample(profiles, min(60, len(profiles)))] + [f"ghost{n:04d}" for n in range(60)]
        for ip in attackers:
            picks = rng.sample(targets, 45)
            # guarantee one hit late in the run (a real reused password)
            if ip == attackers[0]:
                picks[40] = targets[0]
            for n, u in enumerate(picks):
                ok = (ip == attackers[0] and n == 40) or (u.startswith("user") and rng.random() < 0.02)
                events.append(AuthEvent(t0 + n * rng.uniform(3, 12), u, ip, "login", ok,
                                        None, None, None, 65020, None))
                if ok:
                    truth["stuffing_compromised"].append(u)
            truth["stuffing_ips"].append(ip)

    events.sort(key=lambda e: e.ts)
    return events, truth


def write(events: list[AuthEvent], path: str) -> None:
    rows = [asdict(e) for e in events]
    if path.endswith(".csv"):
        with open(path, "w", encoding="utf-8", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            for r in rows:
                w.writerow({k: ("" if v is None else v) for k, v in r.items()})
    else:
        with open(path, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
