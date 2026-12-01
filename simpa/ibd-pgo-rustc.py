#!/usr/bin/env python3
"""Cargo workspace rustc wrapper used by ibd-pgo.py for the two PGO builds."""

import os
import sys

CRATES = {
    "kaspa_consensus", "kaspa_consensus_core", "kaspa_consensusmanager", "kaspa_core",
    "kaspa_database", "kaspa_hashes", "kaspa_math", "kaspa_merkle", "kaspa_muhash",
    "kaspa_pow", "kaspa_txscript", "kaspa_utils", "simpa",
}


def main():
    argv = sys.argv[1:]  # compiler, followed by the arguments Cargo would normally pass
    if ("--crate-name" in argv and "--crate-type" in argv
            and not any(arg.startswith("--print") for arg in argv)):
        name = argv[argv.index("--crate-name") + 1]
        kind = argv[argv.index("--crate-type") + 1]
        if name in CRATES and kind in {"lib", "rlib", "bin"}:
            argv.extend(["-C", os.environ["SIMPA_PGO_CODEGEN"]])
    os.execvp(argv[0], argv)


if __name__ == "__main__":
    main()
