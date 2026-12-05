#!/usr/bin/env python3
"""Run the deterministic fake-upstream IPv4 fallback benchmark matrix.

Example (Windows PowerShell):
  py scripts/benchmark_resolver_packetloss.py --exe build-win/tests/benchmark_resolver_packetloss.exe --output report/packet-loss-fake-upstream-results.csv

The executable simulates a lost exchange with a configurable sleep. This script
uses no external DNS, network impairment, or production service configuration.
"""

from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterable


def parse_int_list(value: str, *, name: str, minimum: int, maximum: int) -> list[int]:
    try:
        result = [int(part.strip()) for part in value.split(",") if part.strip()]
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"{name} must be comma-separated integers") from exc
    if not result or any(number < minimum or number > maximum for number in result):
        raise argparse.ArgumentTypeError(f"{name} values must be in [{minimum}, {maximum}]")
    return result


def git_revision() -> str:
    try:
        return subprocess.run(
            ["git", "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def run_case(executable: Path, *, iterations: int, upstreams: int, loss_aaaa: int,
             delay_ms: int, seed: int, cache: str, policy: str) -> dict[str, object]:
    command = [
        str(executable),
        "--iterations", str(iterations),
        "--upstreams", str(upstreams),
        "--loss-a", "0",
        "--loss-aaaa", str(loss_aaaa),
        "--delay-ms", str(delay_ms),
        "--seed", str(seed),
        "--cache", cache,
        "--policy", policy,
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError(f"benchmark returned no JSON row: {' '.join(command)}")
    try:
        row = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"invalid benchmark JSON {lines[-1]!r}") from exc
    row["return_code"] = completed.returncode
    return row


def run_matrix(args: argparse.Namespace) -> Iterable[dict[str, object]]:
    executable = args.exe.expanduser().resolve()
    if not executable.is_file():
        raise FileNotFoundError(f"benchmark executable not found: {executable}")

    revision = git_revision()
    total = len(args.losses) * len(args.upstreams) * len(args.caches) * len(args.seeds) * 2
    completed_cases = 0
    for seed in args.seeds:
        for loss in args.losses:
            for upstream_count in args.upstreams:
                for cache in args.caches:
                    for policy in ("legacy", "current"):
                        started = time.perf_counter()
                        row = run_case(
                            executable,
                            iterations=args.iterations,
                            upstreams=upstream_count,
                            loss_aaaa=loss,
                            delay_ms=args.delay_ms,
                            seed=seed,
                            cache=cache,
                            policy=policy,
                        )
                        row["git_revision"] = revision
                        row["wall_seconds"] = round(time.perf_counter() - started, 6)
                        completed_cases += 1
                        print(
                            f"[{completed_cases}/{total}] seed={seed} loss_aaaa={loss}% "
                            f"upstreams={upstream_count} cache={cache} policy={policy}",
                            file=sys.stderr,
                            flush=True,
                        )
                        yield row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path,
                        help="path to benchmark_resolver_packetloss(.exe)")
    parser.add_argument("--output", type=Path,
                        default=Path("report/packet-loss-fake-upstream-results.csv"),
                        help="CSV output path (default: report/packet-loss-fake-upstream-results.csv)")
    parser.add_argument("--iterations", type=int, default=30,
                        help="resolution iterations per executable invocation (default: 30)")
    parser.add_argument("--delay-ms", type=int, default=20,
                        help="simulated exchange wait for each dropped attempt (default: 20)")
    parser.add_argument("--losses", default="0,50,100",
                        help="AAAA loss percentages, comma-separated (default: 0,50,100)")
    parser.add_argument("--upstreams", default="1,3",
                        help="pool sizes, comma-separated (default: 1,3)")
    parser.add_argument("--caches", default="cold,warm",
                        help="cache modes to run (default: cold,warm)")
    parser.add_argument("--seeds", default="1,2,3",
                        help="deterministic loss seeds, comma-separated (default: 1,2,3)")
    args = parser.parse_args()

    if args.iterations <= 0:
        parser.error("--iterations must be positive")
    if args.delay_ms < 0 or args.delay_ms > 60000:
        parser.error("--delay-ms must be between 0 and 60000")
    try:
        args.losses = parse_int_list(args.losses, name="--losses", minimum=0, maximum=100)
        args.upstreams = parse_int_list(args.upstreams, name="--upstreams", minimum=1, maximum=32)
        args.seeds = parse_int_list(args.seeds, name="--seeds", minimum=0, maximum=2**32 - 1)
    except argparse.ArgumentTypeError as exc:
        parser.error(str(exc))
    args.caches = [item.strip() for item in args.caches.split(",") if item.strip()]
    if not args.caches or any(item not in {"cold", "warm"} for item in args.caches):
        parser.error("--caches must contain cold and/or warm")

    try:
        rows = list(run_matrix(args))
        output = args.output.expanduser().resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        fieldnames = list(rows[0].keys())
        with output.open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
    except (OSError, RuntimeError, subprocess.CalledProcessError, FileNotFoundError) as exc:
        print(f"benchmark failed: {exc}", file=sys.stderr)
        return 2

    print(f"Wrote {len(rows)} benchmark rows to {output}")
    print("Legacy mode models only the old post-resolution disposition; it uses the current resolver's DNS path.")
    print("The delay is synthetic and is not a measured Winsock/UDP timeout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
