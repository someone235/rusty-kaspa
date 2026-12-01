#!/usr/bin/env python3
"""Rebuild kernel.ptx.gz from the secp256k1-sys 0.10.1 package and LLVM 22.1.8.

Run python3 generate.py /path/to/secp256k1-sys-0.10.1.crate. Cargo's registry
cache contains this package after cargo fetch --locked. The driver JIT targets
compute capability 7.5 and later. Building txscript uses the packaged PTX.
"""
import argparse
import gzip
import hashlib
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile

SOURCE = Path(__file__).resolve().parent
PACKAGE = "secp256k1-sys-0.10.1"
CHECKSUM = "d4387882333d3aa8cb20530a17c69a3752e97837832f34f6dccc760e715001d9"
PTX_CHECKSUM = "4041d2ab6852a3672f84b2ab033474103dbdf44431c0f84d8c86fd6b05061b51"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    args = parser.parse_args()
    if hashlib.sha256(args.crate.read_bytes()).hexdigest() != CHECKSUM:
        parser.error("the crate does not match the secp256k1-sys checksum in Cargo.lock")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        with tarfile.open(args.crate) as archive:
            archive.extractall(tmp, filter="data")
        lib = tmp / PACKAGE / "depend" / "secp256k1"
        inc = Path(subprocess.check_output(["clang-22", "-print-resource-dir"], text=True).strip()) / "include"
        ir, ptx = tmp / "kernel.ll", tmp / "kernel.ptx"
        subprocess.run(["clang-22", "-target", "nvptx64-nvidia-cuda", "-march=sm_75",
                        "-Xclang", "-target-feature", "-Xclang", "+ptx70", "-Wno-unused-function",
                        "-Wno-undefined-internal", "-O3", "-ffreestanding", "-nostdinc",
                        "-Iinclude", f"-I{inc}", f"-I{lib / 'src'}", f"-I{lib / 'include'}",
                        "-S", "-emit-llvm", "kernel.c", "-o", ir], cwd=SOURCE, check=True)
        # The freestanding C frontend emits a function. Set the NVPTX kernel
        # calling convention on the sole externally visible entry point.
        text, count = re.subn(r"^define ([^@\n]*)void @verify", r"define \1ptx_kernel void @verify", ir.read_text(), flags=re.M)
        if count != 1:
            raise RuntimeError("expected one LLVM verify entry point")
        ir.write_text(text)
        subprocess.run(["llc-22", "-O3", "-mcpu=sm_75", "-mattr=+ptx70", ir, "-o", ptx], check=True)
        data = ptx.read_bytes()
        if hashlib.sha256(data).hexdigest() != PTX_CHECKSUM:
            raise RuntimeError("generated PTX differs from the reviewed LLVM 22.1.8 output")
        with (SOURCE / "kernel.ptx.gz").open("wb") as dest, gzip.GzipFile(
            filename="", fileobj=dest, mode="wb", mtime=0
        ) as compressed:
            compressed.write(data)


if __name__ == "__main__":
    main()
