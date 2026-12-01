#!/usr/bin/env python3
"""Build a profile-guided release of Simpa using two replays of a separate 22,400-block training database.

Example:
  python3 simpa/ibd-pgo.py ./training-db ./pgo-output --features cuda-schnorr

The training database may reuse signing keys. Each replay validates a private copy using the
IBD benchmark's normal header and body processing. Use a different database for scoring.
The output executable is OUTPUT/simpa. The build honors the ordinary Cargo environment,
including RUSTFLAGS (for example, -Ctarget-cpu=native). Install llvm-tools-preview for the
Rust toolchain or supply a matching llvm-profdata with --llvm-profdata.
"""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def find_profdata(command):
    if command:
        return shutil.which(command)
    rustc = os.environ.get("RUSTC", "rustc")
    libdir = subprocess.check_output([rustc, "--print", "target-libdir"], cwd=ROOT, text=True).strip()
    version = subprocess.check_output([rustc, "-vV"], cwd=ROOT, text=True)
    major = re.search(r"^LLVM version: (\d+)", version, re.MULTILINE)
    bundled = Path(libdir).parent / "bin" / "llvm-profdata"
    return (shutil.which(str(bundled)) or (major and shutil.which(f"llvm-profdata-{major[1]}"))
            or shutil.which("llvm-profdata"))


def build(work, mode, profile, features):
    # Cargo includes the workspace wrapper path in artifact hashes. Different paths for each
    # invocation and stage prevent stale instrumented artifacts while reusing external crates.
    wrapper = work / f"rustc-{mode}"
    shutil.copy2(HERE / "ibd-pgo-rustc.py", wrapper)
    command = ["cargo", "build", "--locked", "--release", "-p", "simpa", "--bin", "simpa",
               "--target-dir", str(work / "target"), "--message-format=json-render-diagnostics"]
    if features:
        command.extend(["--features", features])
    env = dict(os.environ, RUSTC_WORKSPACE_WRAPPER=str(wrapper), SIMPA_PGO_CODEGEN=f"profile-{mode}={profile}")
    executable = None
    with subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, text=True) as cargo:
        for line in cargo.stdout:
            item = json.loads(line)
            if item["reason"] == "compiler-artifact" and item["target"]["name"] == "simpa" and item.get("executable"):
                executable = Path(item["executable"])
        if cargo.wait():
            raise subprocess.CalledProcessError(cargo.returncode, command)
    if executable is None:
        raise RuntimeError("Cargo did not report a Simpa executable")
    return executable


def train(database, executable, raw):
    replay = runpy.run_path(str(HERE / "ibd-bench.py"))["replay"]
    samples = []
    previous = os.environ.get("LLVM_PROFILE_FILE")
    try:
        for number in (1, 2):
            prefix = f"replay-{number}-"
            os.environ["LLVM_PROFILE_FILE"] = str(raw / (prefix + "%p-%m.profraw"))
            devices = set()
            _, _, transactions = replay(database, executable, devices)
            paths = sorted(raw.glob(prefix + "*.profraw"))
            if not paths:
                raise RuntimeError(f"Training replay {number} did not produce an LLVM profile")
            samples.extend(paths)
            print(f"Training replay {number} validated {transactions} transactions ({', '.join(sorted(devices))})", flush=True)
    finally:
        if previous is None:
            os.environ.pop("LLVM_PROFILE_FILE", None)
        else:
            os.environ["LLVM_PROFILE_FILE"] = previous
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("database", type=Path, help="independent training database")
    parser.add_argument("output", type=Path, help="directory for the optimized Simpa executable")
    parser.add_argument("--features", help="Cargo features to enable in both builds, e.g. cuda-schnorr")
    parser.add_argument("--llvm-profdata", metavar="PATH", help="executable to merge rustc's LLVM profiles")
    parser.add_argument("--keep-build", action="store_true", help="keep the temporary Cargo target, raw samples and merged profile")
    args = parser.parse_args()
    database, output = args.database.resolve(), args.output.resolve()
    if not (database / "CURRENT").is_file():
        parser.error(f"missing RocksDB training database at {database}")
    if output == database or database in output.parents:
        parser.error("the build output must be outside the training database")
    profdata = find_profdata(args.llvm_profdata)
    if not profdata:
        parser.error("could not find llvm-profdata for rustc; install llvm-tools-preview or use --llvm-profdata")

    output.mkdir(parents=True, exist_ok=True)
    if args.keep_build:
        directory = nullcontext(tempfile.mkdtemp(prefix="ibd-pgo-", dir=output))
    else:
        directory = tempfile.TemporaryDirectory(prefix="ibd-pgo-", dir=output)
    with directory as directory_name:
        work = Path(directory_name)
        if args.keep_build:
            print(f"Keeping build products in {work}", flush=True)
        raw = work / "raw"
        raw.mkdir()
        instrumented = build(work, "generate", raw, args.features)
        samples = train(database, instrumented, raw)
        merged = work / "simpa.profdata"
        subprocess.run([profdata, "merge", "-o", merged, *samples], check=True)
        optimized = build(work, "use", merged, args.features)
        # Publish the finished executable atomically, including when replacing an earlier build.
        artifact = work / "simpa"
        shutil.copy2(optimized, artifact)
        artifact.replace(output / "simpa")
    print(f"Built {output / 'simpa'}")


if __name__ == "__main__":
    main()
