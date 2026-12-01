# Catching GPU compute theft early: lessons for cloud gaming and GPU rental platforms

*December 2026. Written alongside the open-source [`gpuguard`](README.md) detector. Public sources only; see the list at the end.*

## 1. What happened at Shadow, and what we actually know

Over the weekend of 29–30 November 2026, Shadow, the French cloud-PC and cloud-gaming provider, took its service offline. Shadow told its community that attackers had used AI to orchestrate attempts to access its GPU servers at very large scale [1][2]. In a service update on 1 December, posted on X and on its status page, Shadow said its teams had "strengthened security across thousands of servers", that it was "still seeing intermittent attack attempts", and that it planned to reopen a first data centre only "if all conditions are met" [3]. Press reports list six data centres in scope, in France, Germany, Canada and the US [1][2].

On customer data, Shadow's position as reported is that personal data is held on separate, additionally protected servers, and that it had detected no unauthorised access to that data so far [1][2].

**What Shadow has *not* said** matters just as much:

* It has not named the attackers' tools.
* It has not described the entry vector.
* It has not said whether any server was successfully exploited.
* It has not said what the attackers wanted. Some coverage infers that the target was computing power rather than data, and notes that Shadow had recently started renting its gaming GPUs out for AI workloads [1][4]. That is reasonable speculation, but it is journalists' inference, not a company statement.

This write-up does not guess at Shadow's internal architecture. It asks a narrower question that applies to every GPU platform: **if someone is trying to steal your GPU time, what are the earliest signals you can catch, and how cheaply?**

## 2. Why GPU platforms are a special target

Most breaches are about data. GPU platforms have a second, more liquid asset: **compute you can turn straight into money**. MITRE ATT&CK tracks this as *Resource Hijacking* (T1496) [5]. For years it has been one of the most common outcomes of a cloud compromise. In Google Cloud's November 2021 *Threat Horizons* report, 86% of 50 recently compromised Google Cloud instances were used for cryptocurrency mining, sometimes within 22 seconds of compromise [6]. Sysdig estimated that cryptojacking costs victims about $53 in cloud spend for every $1 the attacker earns [7]. In other words, the victim pays for the attack many times over.

Three trends make this more urgent for gaming and rental platforms specifically:

1. **The GPUs are consumer-grade but numerous.** Cloud-gaming fleets are built from thousands of RTX-class cards. Those are good at mining and increasingly useful for AI inference, so they are attractive to resell.
2. **AI workloads blur "normal".** Once a gaming platform also rents GPUs for AI (as Shadow announced in October 2026 [4]), a GPU pinned at 100% overnight is no longer suspicious by itself. Detection has to use *context*: who is connected, what launched the job, and where its traffic goes.
3. **Attackers are automating with AI.** In November 2025, Anthropic reported disrupting what it described as the first reported AI-orchestrated cyber-espionage campaign, where an AI agent carried out most steps of the intrusion [8]. The same month, researchers reported "ShadowRay 2.0", a self-propagating campaign that hijacked exposed Ray AI clusters to mine cryptocurrency on their GPUs [9]. (Despite the name, it is unrelated to Shadow the company.) Whatever happened at Shadow, platforms should now assume high-volume, adaptive, machine-speed attempts against login pages, APIs and exposed services.

## 3. The kill chain, and where to look

Compute theft follows a predictable path. Each step leaves a signal that is cheap to collect.

| Step | What the attacker needs | Earliest cheap signal |
|---|---|---|
| **1. Get an account** | Stolen credentials (credential stuffing [10]), fake trial accounts, or a hijacked session | Auth logs: many failures across many accounts from few IPs; signup bursts from one ASN or device; impossible travel |
| **2. Get code running** | A shell on the VM, or a scheduled job via the platform API | Process table: miner names, `stratum+tcp://` and `--donate-level` in command lines, binaries running from deleted files |
| **3. Stay there** | Survive reboots and password resets | New cron entries, systemd units and SSH keys (ATT&CK T1053.003, T1543.002, T1098.004 [11]) |
| **4. Talk to a pool** | Outbound connection for work units and payouts | TCP to stratum ports (3333/4444/5555/14444…), pool-like hostnames |
| **5. Burn the GPU** | Sustained high utilization | GPU pinned, flat load profile, **with no player or customer connected** |

**Step 1 is the cheapest place to win**, and it is the step nobody connects to GPU security. Attempts to access GPU servers at scale imply something is generating those attempts. Stuffing and fake-account farming show up in auth logs well before any GPU work starts. A login detector that flags "one IP, 45 usernames, 100% failures, then one success" names the account that is about to be abused.

**Step 5 is the most universal signal.** An attacker can rename a binary, tunnel over 443 and hide persistence somewhere new. They can't make a GPU do mining work without the GPU being busy. The only question is whether *someone legitimate* should be making it busy right now. That is why the most valuable integration in `gpuguard` isn't a detector. It is the one-line **session signal** from the streaming broker: "is a client connected, and when did they last touch the keyboard?"

## 4. Design lessons

**4.1 Layer cheap signals; don't hunt for one perfect one.** Every individual check in `gpuguard` is easy to evade. Together they put attackers in a bind: throttling the GPU to dodge the saturation check cuts their profit, renaming the binary doesn't hide the stratum flags, and wrapping the traffic in TLS doesn't hide the cron entry. The goal isn't to be unbeatable. It is to make your platform more expensive than the next one.

**4.2 Context beats thresholds.** "GPU at 99%" is meaningless on a platform that rents GPUs for AI training. "GPU at 99% with a flat profile, no session for 15 minutes, a process with `-a kawpow` in its arguments, and an established connection to port 4444" is unambiguous. Design alerts that combine context, and give each signal its own severity, so a single weak hit stays low priority.

**4.3 Correlate identity with infrastructure.** The highest-confidence alert spans both halves: *a stuffing success for account X, followed by a miner process on account X's VM*. Most platforms keep those two data streams in different teams' tools. Join them.

**4.4 Don't trust the tenant's view of its own VM.** An in-guest agent is useful and cheap, but an attacker with root can kill it. Ship alerts off-box immediately, alert on missing heartbeats, and where possible read GPU power and utilization from the **host or hypervisor side** (NVML on the host, BMC power telemetry), which the tenant can't touch.

**4.5 Baseline at build time.** Persistence detection only works if the baseline is clean. Take it when the golden image is built, not at first boot.

**4.6 Plan for machine-speed attackers.** If attempts are automated and adaptive, then:

* rate limits must apply per account, per ASN and per device fingerprint, not just per IP;
* bot friction should be tied to risk scores;
* response should be automated at the first step: suspend the session, force credential rotation, snapshot the VM for forensics. A human should confirm, not initiate.

**4.7 Fail loud.** If the session signal is missing, `gpuguard` treats the VM as unattended. That means more alerts, not fewer. A silent detector is worse than a noisy one you can tune.

## 5. What the prototype shows, and what it doesn't

`scripts/demo_hijack.py` replays a simulated hijack in about five seconds:

* stuffing in the auth log;
* an attacker SSH key, a hidden cron job and a fake systemd unit (written to a sandbox directory);
* a harmless dummy process named `xmrig`;
* a loopback "pool" connection;
* a mock GPU that goes flat-out with nobody connected.

All eight host detectors fire. There are zero alerts during the legitimate gaming phase. On synthetic auth logs, the login detectors recover exactly the injected attacks, with no benign users flagged, across 12 random seeds.

That is a **functional** result, not an accuracy claim. Synthetic data is cleaner than reality. Real deployments will need tuning against:

* overnight AI jobs;
* VPN users;
* launch-day signup spikes;
* corporate NATs.

The README's *Limits and false positives* table lists these failure modes honestly. Natural next steps:

* host-side NVML collection;
* cross-IP stuffing aggregation by ASN and fingerprint;
* eBPF-based exec and connect tracing instead of polling;
* a small correlation service that joins login and host alerts by account ID.

## 6. Takeaways for GPU platform teams

1. **Treat GPU time as a crown-jewel asset**, with its own detection, not just as infrastructure cost.
2. **Watch the front door.** Credential stuffing and account farming are the leading indicators of compute theft.
3. **Wire up the session signal.** "Busy GPU, nobody home" is the single best compute-theft detector, and it costs one integration.
4. **Layer cheap host signals**: process, network and persistence. Make evasion expensive.
5. **Keep telemetry and alerts out of the tenant's reach.**
6. **Assume automated, adaptive attackers**, and automate the first response step.

---

## Sources

All accessed 1 December 2026. Items [1]–[4] are recent coverage of an ongoing incident and may be updated. Item [3] is Shadow's own statement. Its status page and official channels are the primary sources and should be checked for the latest statements.

1. Cyberattaque.org, "Shadow : une cyberattaque orchestrée par l'IA paralyse ses serveurs", 1 Dec 2026. https://www.cyberattaque.org/shadow-des-hackers-utilisent-lia-pour-sattaquer-a-des-milliers-de-serveurs/
2. Cybersixt, "Shadow PC down: AI-driven attacks on GPU servers halt service", Dec 2026. https://cybersixt.com/originals/shadow-pc-security-incident
3. Shadow, service update, 1 Dec 2026. Published on X by @Shadow_Official: https://x.com/Shadow_Official/status/2127716846602182746. The same wording appears on Shadow's status page: https://status.shadow.tech/. Full text of the X post: "⚠️ Service update Last night, our teams strengthened security across thousands of servers. We are still seeing intermittent attack attempts. Our next goal: reopening the first data center tonight, but only if all conditions are met." Quoted as indexed by web search on 1 Dec 2026, from both copies. X requires login to view posts, and the status page is a live page that will change as the incident develops.
4. InformatiqueNews, "Avec Blade, Shadow veut faire tourner l'IA quand ses joueurs dorment", Oct 2026. https://www.informatiquenews.fr/shadow-blade-gpu-cloud-gaming-ia-251009
5. MITRE ATT&CK, T1496 Resource Hijacking. https://attack.mitre.org/techniques/T1496/
6. Google Cloud, "Coin mining, ransomware, APTs target cloud: GCAT report" (Threat Horizons, Nov 2021). https://cloud.google.com/blog/products/identity-security/coin-mining-ransomware-apts-target-cloud-gcat-report
7. Sysdig, "Sysdig Threat Report Reveals Victims Lose $53 for every $1 Cryptojackers Gain", 28 Sep 2022 (2022 Cloud-Native Threat Report). https://sysdig.com/press-releases/sysdig-threat-report-reveals-victims-lose-53-for-every-1-cryptojackers-gain
8. Anthropic, "Disrupting the first reported AI-orchestrated cyber espionage campaign", Nov 2025. https://www.anthropic.com/news/disrupting-AI-espionage
9. The Register, coverage of the ShadowRay 2.0 self-replicating botnet on Ray clusters, 18 Nov 2025. https://www.theregister.com/2025/11/18/selfreplicating_botnet_ray_clusters/
10. OWASP, Credential stuffing. https://owasp.org/www-community/attacks/Credential_stuffing
11. MITRE ATT&CK, T1053.003 Cron; T1543.002 Systemd Service; T1098.004 SSH Authorized Keys. https://attack.mitre.org/techniques/T1053/003/, https://attack.mitre.org/techniques/T1543/002/, https://attack.mitre.org/techniques/T1098/004/
