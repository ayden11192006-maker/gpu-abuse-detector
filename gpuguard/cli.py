"""Command line entry point: `python -m gpuguard <command>`."""

from __future__ import annotations

import argparse
import json
import sys

from .alerts import AlertSink
from .gpu import GpuThresholds


def _sink(args) -> AlertSink:
    return AlertSink(path=args.out, webhook_url=args.webhook, min_severity=args.min_severity)


def cmd_agent(args) -> int:
    from .agent import Agent, AgentConfig
    cfg = AgentConfig(
        gpu_source=args.gpu_source, mock_profile=args.mock_profile, session_file=args.session_file,
        proc_root=args.proc_root, persist_root=args.persist_root, baseline_path=args.baseline,
        signatures_path=args.signatures, interval_s=args.interval, ignore_loopback=args.ignore_loopback,
        thresholds=GpuThresholds(window=args.window, idle_after_s=args.idle_after),
        heartbeat_s=args.heartbeat,
    )
    Agent(cfg, _sink(args)).run(iterations=1 if args.once else args.iterations)
    return 0


def cmd_baseline(args) -> int:
    import os
    from .persistence import save_baseline, snapshot
    snap = snapshot(args.persist_root)
    os.makedirs(os.path.dirname(os.path.abspath(args.baseline)), exist_ok=True)
    save_baseline(snap, args.baseline)
    print(f"baseline: {len(snap)} files -> {args.baseline}", file=sys.stderr)
    return 0


def cmd_login_analyze(args) -> int:
    from .login.detectors import analyze, load_events
    events = load_events(args.path)
    sink = _sink(args)
    n = sink.emit_all(analyze(events, max_kmh=args.max_kmh))
    print(f"{len(events)} events analysed, {n} alerts", file=sys.stderr)
    return 0


def cmd_login_generate(args) -> int:
    from .login.generator import generate, write
    events, truth = generate(seed=args.seed, users=args.users, inject=not args.benign_only)
    write(events, args.path)
    if args.truth:
        with open(args.truth, "w", encoding="utf-8") as fh:
            json.dump(truth, fh, indent=2)
    print(f"wrote {len(events)} events -> {args.path}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="gpuguard", description="GPU compute-theft and login-abuse detector")
    sub = p.add_subparsers(dest="cmd", required=True)

    def outputs(sp):
        sp.add_argument("--out", help="also append JSON alerts to this file")
        sp.add_argument("--webhook", help="POST each alert as JSON to this URL (you control it)")
        sp.add_argument("--min-severity", default="low",
                        choices=["info", "low", "medium", "high", "critical"])

    a = sub.add_parser("agent", help="run the host agent")
    a.add_argument("--gpu-source", default="auto", choices=["auto", "nvidia", "mock"])
    a.add_argument("--mock-profile", default="idle", choices=["idle", "gaming", "miner"])
    a.add_argument("--session-file", help='JSON file: {"active": bool, "idle_seconds": n}')
    a.add_argument("--proc-root", default="/proc")
    a.add_argument("--persist-root", default="/")
    a.add_argument("--baseline", default="/var/lib/gpuguard/baseline.json")
    a.add_argument("--signatures", help="path to miners.json (default: bundled)")
    a.add_argument("--interval", type=float, default=30.0)
    a.add_argument("--window", type=int, default=10, help="samples a GPU must stay hot")
    a.add_argument("--idle-after", type=float, default=900.0, help="seconds of idle = nobody home")
    a.add_argument("--ignore-loopback", action="store_true")
    a.add_argument("--heartbeat", type=float, default=0.0,
                   help="emit an agent.heartbeat alert every N seconds (always sent, any --min-severity)")
    g = a.add_mutually_exclusive_group()
    g.add_argument("--once", action="store_true")
    g.add_argument("--iterations", type=int)
    outputs(a)
    a.set_defaults(fn=cmd_agent)

    b = sub.add_parser("baseline", help="snapshot persistence locations")
    b.add_argument("--persist-root", default="/")
    b.add_argument("--baseline", default="/var/lib/gpuguard/baseline.json")
    b.set_defaults(fn=cmd_baseline)

    la = sub.add_parser("login-analyze", help="analyse an auth log (.jsonl/.json/.csv)")
    la.add_argument("path")
    la.add_argument("--max-kmh", type=float, default=1000.0)
    outputs(la)
    la.set_defaults(fn=cmd_login_analyze)

    lg = sub.add_parser("login-generate", help="write a synthetic auth log")
    lg.add_argument("path")
    lg.add_argument("--seed", type=int, default=7)
    lg.add_argument("--users", type=int, default=200)
    lg.add_argument("--truth", help="write ground-truth labels here")
    lg.add_argument("--benign-only", action="store_true")
    lg.set_defaults(fn=cmd_login_generate)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
