#!/usr/bin/env python3
"""Replay one 22,400-block Simpa database on one or two release builds.

Example: python3 simpa/ibd-bench.py ./fixture ./simpa-baseline ./simpa-candidate
Use --generate once to create a fresh, randomized fixture with the first binary.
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


def replay(database, binary):
    with tempfile.TemporaryDirectory(dir=database.parent) as temp:
        source = Path(temp) / "source"
        shutil.copytree(database, source)
        result = subprocess.run(
            [binary, *ARGS, "--headers-first", "--input-dir", source],
            env={**os.environ, "TMPDIR": temp}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
    timers = {phase: float(value) / (1000 if unit == "ms" else 1) for value, unit, phase in TIMER.findall(result.stdout)}
    workload = re.search(r"Validating (\d+) blocks with (\d+) transactions overall", result.stdout)
    if (result.returncode or timers.keys() != {"header", "block"} or not workload
            or int(workload[1]) != BLOCKS or "is disqualified from virtual chain" in result.stdout):
        raise RuntimeError(f"{binary} failed to validate the fixture\n{result.stdout}")
    return timers["header"], timers["block"], int(workload[2])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--generate", action="store_true", help="create the database before replay (destination must be new)")
    parser.add_argument("--seconds", type=float, default=60, help="minimum timed validation per build (0 for one replay)")
    args = parser.parse_args()
    if not math.isfinite(args.seconds) or args.seconds < 0:
        parser.error("--seconds must be finite and nonnegative")
    database = args.database.resolve()
    binaries = [args.baseline.resolve()] + ([args.candidate.resolve()] if args.candidate else [])
    if args.generate:
        if database.exists():
            parser.error(f"database path already exists: {database}")
        database.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=database.parent) as temp:
            source = Path(temp) / "source"
            subprocess.run([binaries[0], *ARGS, "--processors-threads=2", "--virtual-threads=2", "--output-dir", source],
                           env={**os.environ, "TMPDIR": temp, "RAYON_NUM_THREADS": "2"}, check=True)
            source.rename(database)
    if not (database / "CURRENT").is_file():
        parser.error(f"missing RocksDB fixture at {database}")

    runs = [[] for _ in binaries]
    tx_count = None
    cycle = 0
    while cycle == 0 or min(map(sum, runs)) < args.seconds:
        order = range(len(binaries)) if cycle % 2 == 0 else reversed(range(len(binaries)))
        for i in order:
            header, body, transactions = replay(database, binaries[i])
            if tx_count is not None and transactions != tx_count:
                raise RuntimeError("Transaction count changed between replays")
            tx_count = transactions
            runs[i].append(header + body)
            print(f"{binaries[i].name} run {cycle + 1}: headers {header:.6f}s, bodies {body:.6f}s, "
                  f"total {header + body:.6f}s ({BLOCKS} blocks, {tx_count} transactions)", flush=True)
        cycle += 1

    medians = [statistics.median(times) for times in runs]
    for binary, median, times in zip(binaries, medians, runs):
        print(f"{binary.name}: median {median:.6f}s, {BLOCKS / median:.1f} blocks/s, cumulative {sum(times):.3f}s")
    if len(medians) == 2:
        ratio = medians[0] / medians[1]
        print(f"Candidate: {ratio:.3f}x throughput ({ratio - 1:+.1%}), {1 - 1 / ratio:.1%} lower elapsed time")


if __name__ == "__main__":
    main()
