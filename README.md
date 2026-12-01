# gpu-abuse-detector (`gpuguard`)

[![tests](https://github.com/ayden11192006-maker/gpu-abuse-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/ayden11192006-maker/gpu-abuse-detector/actions/workflows/tests.yml)

**An open-source detector for GPU compute theft on cloud-gaming and GPU-rental hosts.**

It has two parts:

* **A host agent.** It runs on each GPU VM and notices when the GPU is doing work nobody asked for.
* **A login-anomaly analyser.** It reads auth logs and catches the account abuse that usually comes first.

Everything is pure Python standard library, so it runs on any VM image with Python 3.11+. Every detector can be tested without a GPU.

```
$ python3 scripts/demo_hijack.py
== Phase 1: legitimate player gaming (expect: quiet) =================
  6 polls, bursty GPU load, session active: no alerts
== Phase 3: attacker lands on the VM using a stolen account ==========
  [CRITICAL] +2.3s persistence.cron      Persistence location added: /etc/cron.d/.sysupdate
  [CRITICAL] +2.3s persistence.systemd   Persistence location added: /etc/systemd/system/gpu-helper.service
  [HIGH    ] +2.3s persistence.ssh_key   Persistence location modified: /home/player/.ssh/authorized_keys
== Phase 4: dummy 'miner' starts and dials the fake pool =============
  [CRITICAL] +2.6s proc.miner            Possible miner process pid=374 (name=xmrig; 2 miner cmdline pattern(s))
  [HIGH    ] +2.6s net.pool_port         Outbound TCP to mining-pool port 127.0.0.1:3333 from pid 369
== Phase 5: GPU pinned with nobody home ==============================
  [HIGH    ] +3.9s gpu.idle_saturation   GPU 0 saturated for 6 samples (util~99%, power~96%) with no active user session
```

> **Why this exists.** GPU platforms rent out the one resource attackers most want to steal. On 29–30 Nov 2026, the cloud-gaming provider Shadow suspended service across its data centres. It said it was responding to large-scale, AI-assisted attempts to access its GPU servers. Shadow has not published technical details, and this project makes no claims about its systems. See [WRITEUP.md](WRITEUP.md) for what is public and what a platform can learn from it.

---

## Quick start

```bash
git clone https://github.com/ayden11192006-maker/gpu-abuse-detector && cd gpu-abuse-detector
python3 scripts/demo_hijack.py            # 5-second end-to-end replay, all simulated
python3 -m pip install pytest && python3 -m pytest -q   # 54 tests

# host agent, one pass, simulated GPU, sandboxed persistence root
python3 -m gpuguard agent --once --gpu-source mock --persist-root /tmp/fake-root --baseline /tmp/b.json

# login analysis
python3 -m gpuguard login-generate auth.csv --truth truth.json
python3 -m gpuguard login-analyze auth.csv --min-severity medium
```

Alerts are one JSON object per line:

```json
{"detector": "proc.miner", "severity": "critical", "host": "gpu-vm-0142", "ts": 1796140800.1,
 "summary": "Possible miner process pid=374 (name=xmrig; 2 miner cmdline pattern(s))",
 "evidence": {"key": "374|/usr/bin/dash|xmrig", "pid": 374, "comm": "xmrig", "cmdline": "/bin/sh ./xmrig 120 -o stratum+tcp://...",
              "matched_names": ["xmrig"], "matched_patterns": ["stratum\\+(tcp|ssl|tls)://", "--donate-level"]}}
```

Add `--webhook https://your-endpoint` to POST each alert, for example to Slack, a SIEM or an incident bot. Add `--out alerts.jsonl` to also append alerts to a file. Add `--heartbeat 300` to send an `agent.heartbeat` every 5 minutes, so your collector can alert when an agent goes silent.

How alert delivery behaves:

* **Each finding is reported once.** A finding counts as "the same" if it has the same process, the same file content, the same connection, or the same GPU episode. A file that changes again, or a second hijack after the GPU went quiet, alerts again.
* **A dead webhook never stalls detection.** After a failed delivery, the webhook pauses for 60 s, and alerts still go to stdout and the file.
* **Chat markup is escaped.** A file named `<!channel>` can't ping your Slack channel.
* **Alerts include process command lines.** If your workloads pass secrets on the command line, treat the alert stream as sensitive.
* **One failing detector doesn't stop the rest.** For example, if `nvidia-smi` hangs, you get an `agent.detector_error` alert and the other detectors keep running.

---

## Threat model

**Asset:** GPU time. On a cloud-gaming or GPU-rental platform, GPU time *is* the product, and a stolen hour is worth real money. Customer data matters too, but this tool focuses on compute.

**Attacker goals.** In the MITRE ATT&CK framework this is [Resource Hijacking, T1496](https://attack.mitre.org/techniques/T1496/). The usual goals are:

* run cryptocurrency miners on someone else's GPUs;
* resell or reuse the compute, for example AI training or inference ("LLMjacking"-style abuse);
* use the hosts as a launch point for more attacks.

**How they get in.** These are the entry routes this tool can see evidence of:

| Stage | Example | Detector |
|---|---|---|
| Account access | Credential stuffing with leaked passwords | `login.credential_stuffing`, `login.stuffing_success` |
| Account access | Bulk free-trial / new-account farming | `login.signup_burst.asn`, `login.signup_burst.device_fp` |
| Account access | Stolen session or token used from far away | `login.impossible_travel` |
| Persistence | Cron job, systemd unit, extra SSH key | `persistence.cron`, `persistence.systemd`, `persistence.ssh_key` |
| Execution | Miner binary (named, renamed, or known hash) | `proc.miner` |
| Command & control | Stratum connection to a mining pool | `net.pool_port`, `net.stratum_url`, `net.pool_domain` |
| Impact | GPU pinned with no player connected | `gpu.idle_saturation` |

**Out of scope:**

* hypervisor or host escapes;
* firmware or driver-level implants;
* attackers who already have root and actively tamper with the agent;
* data-theft detection.

The *Limits* section below covers these.

**Why layer it?** Any single signal is easy to dodge: rename the binary, tunnel the pool over 443, throttle the GPU to 70%. The point is that dodging *all* of them at once is expensive. An attacker who throttles to avoid the GPU check also earns less, which is a win in itself.

---

## How detection works

### 1. GPU saturation with nobody home (`gpuguard/gpu.py`)

The agent samples `nvidia-smi --query-gpu=utilization.gpu,power.draw,power.limit,memory.used,...` each poll. A `MockGpuSource` provides idle, gaming and miner profiles, so this runs without hardware. Mock data is only used with `--gpu-source mock`. On a host with no `nvidia-smi`, the agent warns at startup and skips GPU checks, rather than quietly reporting simulated "all clear" data.

An alert fires when **every** sample in a sliding window (default: 10 polls) meets all of these:

* utilization ≥ 90%;
* power ≥ 80% of the limit (skipped when the card reports `[N/A]`, as many vGPU profiles do);
* memory ≥ 50% (also skipped when not reported);
* **and** the session is "nobody home": no session is connected, or input has been idle for ≥ 15 minutes.

Severity goes up to `high` when the utilization trace is **flat** (stdev ≤ 3 points). Miners run at a constant load; games and renders are bursty. It alerts **once per episode**: when the GPU cools down or a user reconnects, the next saturation episode alerts again.

The "is a person connected?" signal comes from a `SessionSource`:

* `FileSession` reads a small JSON file (`{"active": true, "idle_seconds": 12}`). The platform's streaming broker should write it, because the broker knows when a client is connected.
* `WhoSession` is a generic fallback that checks for logged-in users. On headless VMs, where streaming sessions don't show up in `who`, it always reports "nobody home". Use `FileSession` in production.

### 2. Miner processes (`gpuguard/procs.py`)

The agent reads `/proc` directly: `comm`, `cmdline`, `exe` and `status`. There are three independent checks, so renaming the binary alone does not evade it:

1. **Name.** `comm`, `argv[0]`, the exe basename, or the script name matches a known miner (xmrig, t-rex, lolMiner, nbminer, …).
2. **Command line.** Miner-style flags appear, such as `stratum+tcp://`, `--donate-level`, `--algo rx/…`, `-a kawpow`, or long wallet strings.
3. **Hash.** The SHA-256 of `/proc/<pid>/exe` is on an operator-supplied blocklist.

Running from a deleted binary (`(deleted)`) adds to the score. The indicator lists live in [`gpuguard/data/miners.json`](gpuguard/data/miners.json) and can be extended.

### 3. Pool connections (`gpuguard/net.py`)

The agent parses `/proc/net/tcp` and `tcp6`. There is no packet capture and no active probing. It flags ESTABLISHED or SYN_SENT connections to common stratum ports (3333, 4444, 5555, 7777, 14444, …). For flagged connections only, it resolves the owning PID through socket inodes. Seeing other users' PIDs needs root or `CAP_SYS_PTRACE`.

It also scans process command lines for `stratum+tcp://host:port` URLs and pool-like hostnames. Known-benign names such as `pool.ntp.org` are allow-listed. The same `scan_text()` API accepts DNS or proxy log lines, though there's no CLI for that yet.

**The agent never resolves or connects to anything itself.** The only egress is the webhook you configure.

### 4. Persistence (`gpuguard/persistence.py`)

On first run, the agent takes a SHA-256 baseline of these locations:

* cron (`/etc/crontab`, `cron.d`, spools);
* systemd units (system and user);
* `authorized_keys`;
* `rc.local`;
* `ld.so.preload`.

Each poll, it diffs against that baseline. Hidden files are included, since attackers like names such as `cron.d/.sysupdate`. A new or changed file that contains miner indicators is `critical`. SSH keys, systemd units and `ld.so.preload` changes are `high`.

### 5. Login anomalies (`gpuguard/login/`)

These detectors work on JSON lines or CSV, with fields `ts, user, ip, event, success[, lat, lon, country, asn, device_fp]`:

* **Impossible travel.** Two successful logins by the same user from different IPs that imply more than 1000 km/h, ignoring hops under 500 km where geo-IP error dominates.
* **Signup bursts.** At least 8 signups from one ASN, or from one device fingerprint, within 10 minutes. A fingerprint burst is rated higher, because rotating IPs is cheap and rotating real devices isn't.
* **Credential stuffing.** One IP, within 15 minutes, with ≥ 20 failures across ≥ 10 distinct usernames and an ≥ 80% failure rate. The *spread across accounts* is what separates stuffing from a user who forgot their password. Any successful login from that IP is reported as a **likely compromised account** (`critical`), including successes earlier in the window, before the threshold tripped.

`login-generate` writes a synthetic log with labelled injections. The test suite checks exact precision and recall against those labels, and checks that a benign-only log produces zero alerts. All generated IPs are RFC 5737 documentation addresses and all ASNs are RFC 6996 private, so no synthetic record points at a real network.

---

## Limits and false positives

Read this section before deploying.

| Detector | Will false-positive on | Will miss |
|---|---|---|
| `gpu.idle_saturation` | Long AI-training or render jobs a customer leaves running overnight, which is *legitimate* on rental platforms. Use per-product thresholds or allow-list job IDs. A broken session signal (missing file = "nobody home") also causes alerts, which is deliberate: it fails loud. | Throttled miners (for example a 60% cap). Mining *during* a live session. Non-NVIDIA GPUs (the agent only has an NVML/nvidia-smi source). |
| `proc.miner` | Users who legitimately mine on their own rented GPU, if your terms allow it. (The generic name `miner` is deliberately not on the list.) | Custom-compiled miners with new names, no telltale flags and an unknown hash. Miners hidden inside containers whose `/proc` the agent can't see (run it on the host or with `--pid=host`). |
| `net.pool_port` | Anything else that happens to use ports 3333/4444/5555, such as some dev servers. Local proxies (use `--ignore-loopback`). | Pools on 443/80, TLS-wrapped stratum, or traffic through a proxy or Tor. Pair it with your egress flow logs. |
| `net.pool_domain` | Hostnames that merely contain "pool" or "mining". It is rated `medium` for this reason. | Fresh or obscure pool domains. |
| `persistence.*` | Config management (Ansible, Chef), package upgrades and image rebuilds. Re-baseline after planned changes. | In-memory-only implants. Persistence in locations outside the watch list (shell rc files, `/etc/profile.d`, container entrypoints). |
| `login.impossible_travel` | VPN users, mobile carriers that route through distant gateways, and bad geo-IP data. | Attackers using residential proxies near the victim. |
| `login.signup_burst` | Launch days, promotions, school or LAN-party sign-ups behind one NAT. | Slow-drip account farming below the threshold. |
| `login.credential_stuffing` | Large corporate or university NATs with many typos. Security scanners you run yourself. | Attacks spread across thousands of residential proxy IPs at 1–2 attempts each. That needs cross-IP aggregation by ASN or fingerprint, which is a natural next step. |

**General limits:**

* The agent is **detective, not preventive**. It doesn't kill processes. Response is a policy decision for the platform.
* **An attacker with root can kill or blind the agent.** Ship alerts off-box (webhook or SIEM), alert on a missing heartbeat, and ideally collect GPU telemetry **from the hypervisor or BMC**, where the tenant can't tamper with it.
* Thresholds are starting points, not tuned values. They are tuned only against synthetic data.

---

## Deploying it

**Per GPU VM or host**, as a systemd service:

```bash
sudo python3 -m venv /opt/gpuguard               # a venv avoids "externally-managed-environment" on modern distros
sudo /opt/gpuguard/bin/pip install .
sudo /opt/gpuguard/bin/gpuguard baseline        # snapshot persistence after the image is built
sudo cp deploy/gpuguard.service /etc/systemd/system/
sudo systemctl enable --now gpuguard
```

See [`deploy/gpuguard.service`](deploy/gpuguard.service). It runs every 30 s, posts to your webhook, and is hardened with `ProtectSystem=strict` and `NoNewPrivileges`.

**Recommended architecture at fleet scale:**

1. **Bake the baseline into the golden image.** Run `gpuguard baseline` at image-build time, not on first boot, so the attacker can't plant persistence before the baseline is taken.
2. **Wire the session signal.** Have the streaming broker or orchestrator write `/run/gpuguard/session.json` on connect, disconnect and idle. This one integration removes most GPU false positives.
3. **Collect centrally.** Send the webhook to a collector (Vector or Fluent Bit into your SIEM) and alert on missing heartbeats.
4. **Correlate.** A `login.stuffing_success` for user X, followed by `proc.miner` on X's VM within the hour, is a near-certain incident. Fleet-wide, many VMs going `gpu.idle_saturation` at the same moment is a campaign.
5. **Respond.** Suspend the VM (snapshot first for forensics), rotate the account's credentials and sessions, and block the pool IPs at egress.

**Login analysis** runs offline over exported auth logs (`gpuguard login-analyze export.jsonl`) or as a scheduled batch job. The detector functions are plain generators, so you can also wrap them in a stream consumer.

---

## Project layout

```
gpuguard/
  agent.py          poll loop that wires the detectors together
  gpu.py            nvidia-smi + mock sources, session sources, idle-saturation detector
  procs.py          /proc reader, miner name/cmdline/hash matching
  net.py            /proc/net/tcp parser, pool port / stratum URL / domain checks
  persistence.py    cron/systemd/authorized_keys baseline + diff
  alerts.py         Alert model, JSON-lines sink, webhook, dedupe
  login/            impossible travel, signup bursts, credential stuffing, generator
  data/miners.json  indicator lists (names, cmdline regexes, ports, domains, hashes)
scripts/demo_hijack.py   end-to-end simulated scenario
tests/                   54 tests (unit, live /proc, end-to-end demo, review regressions)
deploy/                  systemd unit
WRITEUP.md               the write-up
```

## Safety

This is a defensive project:

* The "miner" in the demo and tests is a three-line shell script that sleeps.
* The "pool" is a socket on `127.0.0.1`.
* Persistence is written to a temp directory.
* No code in this repo scans, probes or contacts third-party systems.

## License

MIT. See [LICENSE](LICENSE).
