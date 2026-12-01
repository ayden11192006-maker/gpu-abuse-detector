import json

from gpuguard.login.detectors import (AuthEvent, analyze, credential_stuffing, haversine_km,
                                      impossible_travel, load_events, signup_bursts)
from gpuguard.login.generator import generate, write

T = 1_796_083_200.0


def test_haversine_toronto_paris():
    assert 5900 < haversine_km(43.65, -79.38, 48.86, 2.35) < 6100


def test_impossible_travel_basic():
    ev = [AuthEvent(T, "a", "192.0.2.1", lat=43.65, lon=-79.38, country="CA"),
          AuthEvent(T + 1800, "a", "203.0.113.9", lat=35.68, lon=139.69, country="JP")]
    [a] = impossible_travel(ev)
    assert a.evidence["user"] == "a" and a.evidence["kmh"] > 10000


def test_plausible_travel_quiet():
    # Toronto -> Paris in 9 hours is a normal flight.
    ev = [AuthEvent(T, "a", "192.0.2.1", lat=43.65, lon=-79.38),
          AuthEvent(T + 9 * 3600, "a", "192.0.2.2", lat=48.86, lon=2.35)]
    assert list(impossible_travel(ev)) == []


def test_short_hops_and_failures_ignored():
    ev = [AuthEvent(T, "a", "192.0.2.1", lat=43.65, lon=-79.38),
          AuthEvent(T + 60, "a", "192.0.2.2", lat=45.42, lon=-75.70),   # Ottawa, under 500km floor
          AuthEvent(T + 120, "a", "192.0.2.3", success=False, lat=35.68, lon=139.69)]
    assert list(impossible_travel(ev)) == []


def test_signup_burst_by_asn_and_device():
    ev = [AuthEvent(T + i * 30, f"n{i}", f"192.0.2.{i}", event="signup", asn=65010,
                    device_fp="fp-same" if i % 2 else f"fp-{i}") for i in range(20)]
    dets = {a.detector for a in signup_bursts(ev, threshold=8)}
    assert dets == {"login.signup_burst.asn", "login.signup_burst.device_fp"}


def test_signups_spread_out_quiet():
    ev = [AuthEvent(T + i * 3600, f"n{i}", "192.0.2.1", event="signup", asn=65010) for i in range(20)]
    assert list(signup_bursts(ev)) == []


def test_credential_stuffing_and_success():
    ev = [AuthEvent(T + i * 5, f"u{i}", "203.0.113.66", success=False) for i in range(30)]
    ev.append(AuthEvent(T + 160, "victim", "203.0.113.66", success=True))
    alerts = list(credential_stuffing(ev))
    assert [a.detector for a in alerts] == ["login.credential_stuffing", "login.stuffing_success"]


def test_forgetful_user_is_not_stuffing():
    ev = [AuthEvent(T + i * 5, "same-user", "192.0.2.5", success=False) for i in range(40)]
    assert list(credential_stuffing(ev)) == []


def test_nat_office_mostly_success_is_quiet():
    # 50 people behind one office NAT, a few typos
    ev = [AuthEvent(T + i * 5, f"emp{i}", "198.51.100.1", success=(i % 10 != 0)) for i in range(50)]
    assert list(credential_stuffing(ev)) == []


def test_generator_ground_truth_recall_and_precision():
    events, truth = generate(seed=3, users=300)
    alerts = analyze(events)
    travel_users = {a.evidence["user"] for a in alerts if a.detector == "login.impossible_travel"}
    stuff_ips = {a.evidence["ip"] for a in alerts if a.detector == "login.credential_stuffing"}
    asns = {a.evidence.get("asn") for a in alerts if a.detector == "login.signup_burst.asn"}
    fps = {a.evidence.get("device_fp") for a in alerts if a.detector == "login.signup_burst.device_fp"}
    compromised = {a.evidence["user"] for a in alerts if a.detector == "login.stuffing_success"}

    assert travel_users == set(truth["impossible_travel_users"])  # no benign user flagged
    assert stuff_ips == set(truth["stuffing_ips"])
    assert asns == {f"AS{x}" for x in truth["signup_burst_asn"]}
    assert fps == set(truth["signup_burst_device"])
    assert compromised == set(truth["stuffing_compromised"]) and compromised


def test_benign_only_log_has_no_alerts():
    events, _ = generate(seed=5, users=300, inject=False)
    assert analyze(events) == []


def test_roundtrip_jsonl_and_csv(tmp_path):
    events, _ = generate(seed=1, users=40)
    for name in ("log.jsonl", "log.csv"):
        p = str(tmp_path / name)
        write(events, p)
        back = load_events(p)
        assert len(back) == len(events)
        assert {e.user for e in back} == {e.user for e in events}
        assert len(analyze(back)) == len(analyze(events))


def test_iso_timestamps_and_as_prefix(tmp_path):
    p = tmp_path / "x.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in [
        {"ts": "2026-12-01T10:00:00Z", "user": "a", "ip": "192.0.2.1", "event": "login",
         "success": "true", "lat": 43.65, "lon": -79.38, "asn": "AS64512"},
        {"ts": "2026-12-01T10:20:00Z", "user": "a", "ip": "192.0.2.9", "event": "login",
         "success": "1", "lat": 35.68, "lon": 139.69, "asn": "64513"},
    ]))
    ev = load_events(str(p))
    assert ev[0].asn == 64512 and ev[1].success is True
    assert len(list(impossible_travel(ev))) == 1
