#!/usr/bin/env python3
"""Replay one 22,400-block Simpa database on release builds of Simpa.

Example: python3 simpa/ibd-bench.py ./fixture ./simpa-baseline ./simpa-candidate
Use --generate once to create a randomized fixture with fresh signing keys.
Every build validates fresh copies of that same fixture for at least 60 timed seconds by default.
To compare CPU and optional CUDA builds, pass both candidate executables after the baseline.
"""

import argparse
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import tempfile

BLOCKS = 22_400
ARGS = ["--testnet11", "--bps=10", "--delay=0.2", "--miners=1", "--tpb=8",
        f"--target-blocks={BLOCKS}", "--loglevel=info"]
TIMER = re.compile(r"Total validation time: ([\d.]+)(ms|s), (header|block) processing rate:")


def replay(database, binary, devices=None, worker_args=()):
    with tempfile.TemporaryDirectory(dir=database.parent) as temp:
        source = Path(temp) / "source"
        shutil.copytree(database, source)
        result = subprocess.run(
            [binary, *ARGS, *worker_args, "--headers-first", "--input-dir", source],
            env={**os.environ, "TMPDIR": temp}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
    timers = {phase: float(value) / (1000 if unit == "ms" else 1) for value, unit, phase in TIMER.findall(result.stdout)}
    workload = re.search(r"Validating (\d+) blocks with (\d+) transactions overall", result.stdout)
    if (result.returncode or timers.keys() != {"header", "block"} or not workload
            or int(workload[1]) != BLOCKS or int(workload[2]) <= BLOCKS or "is disqualified from virtual chain" in result.stdout):
        raise RuntimeError(f"{binary} failed to validate the fixture\n{result.stdout}")
    if devices is not None:
        device = re.search(r"Initialized CUDA Schnorr verifier on ([^\r\n]+)", result.stdout)
        used_device = device and "CUDA Schnorr verifier completed its first batch" in result.stdout
        devices.add(device[1] if used_device else "CPU")
    return timers["header"], timers["block"], int(workload[2])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path, nargs="*")
    parser.add_argument("--generate", action="store_true", help="create the database before replay (destination must be new)")
    parser.add_argument("--fixture-tool", type=Path, help="fresh-key-capable Simpa for generation and fixture checks (defaults to the last binary)")
    parser.add_argument("--seconds", type=float, default=60, help="minimum timed validation per build (0 for one replay)")
    parser.add_argument("--processors-threads", type=int, help="use this header/body worker count for every measured build")
    parser.add_argument("--virtual-threads", type=int, help="use this virtual worker count for every measured build")
    args = parser.parse_args()
    if not math.isfinite(args.seconds) or args.seconds < 0:
        parser.error("--seconds must be finite and nonnegative")
    worker_args = []
    for name, count in [("processors-threads", args.processors_threads), ("virtual-threads", args.virtual_threads)]:
        if count is not None:
            if count < 1:
                parser.error(f"--{name} must be positive")
            worker_args.append(f"--{name}={count}")
    if worker_args:
        print(f"Replay worker settings for all builds: {' '.join(worker_args)}", flush=True)
    database = args.database.resolve()
    binaries = [path.resolve() for path in [args.baseline, *args.candidate]]
    fixture_tool = args.fixture_tool.resolve() if args.fixture_tool else binaries[-1]
    if args.generate:
        if database.exists():
            parser.error(f"database path already exists: {database}")
        database.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=database.parent) as temp:
            source = Path(temp) / "source"
            subprocess.run([fixture_tool, *ARGS, "--fresh-keys", "--check-fresh-keys", "--processors-threads=2", "--virtual-threads=2", "--output-dir", source],
                           env={**os.environ, "TMPDIR": temp, "RAYON_NUM_THREADS": "2"}, check=True)
            source.rename(database)
    if not (database / "CURRENT").is_file():
        parser.error(f"missing RocksDB fixture at {database}")

    if not args.generate:
        with tempfile.TemporaryDirectory(dir=database.parent) as temp:
            source = Path(temp) / "source"
            shutil.copytree(database, source)
            subprocess.run([fixture_tool, *ARGS, "--check-fresh-keys", "--input-dir", source],
                           env={**os.environ, "TMPDIR": temp}, check=True)

    runs = [[] for _ in binaries]
    devices = [set() for _ in binaries]
    tx_count = None
    cycle = 0
    while cycle == 0 or min(map(sum, runs)) < args.seconds:
        # Rotate the starting build between pairs and reverse alternate cycles.
        start = (cycle // 2) % len(binaries) if len(binaries) > 2 else 0
        order = [(start + i) % len(binaries) for i in range(len(binaries))]
        if cycle % 2:
            order.reverse()
        for i in order:
            header, body, transactions = replay(database, binaries[i], devices[i], worker_args)
            if tx_count is not None and transactions != tx_count:
                raise RuntimeError("Transaction count changed between replays")
            tx_count = transactions
            runs[i].append(header + body)
            print(f"{binaries[i].name} run {cycle + 1}: headers {header:.6f}s, bodies {body:.6f}s, "
                  f"total {header + body:.6f}s ({BLOCKS} blocks, {tx_count} transactions)", flush=True)
        cycle += 1

    medians = [statistics.median(times) for times in runs]
    for binary, median, times, used in zip(binaries, medians, runs, devices):
        print(f"{binary.name}: median {median:.6f}s, {BLOCKS / median:.1f} blocks/s, cumulative {sum(times):.3f}s, Schnorr verifier: {', '.join(sorted(used))}")
    for candidate, median in zip(binaries[1:], medians[1:]):
        ratio = medians[0] / median
        print(f"Candidate {candidate.name}: {ratio:.3f}x throughput ({ratio - 1:+.1%}), {1 - 1 / ratio:.1%} lower elapsed time")


if __name__ == "__main__":
    main()
