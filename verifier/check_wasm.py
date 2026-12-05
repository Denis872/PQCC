#!/usr/bin/env python3
"""Check that a compiled contract is a plausible Stylus module.

`cargo stylus check` is the authoritative tool, but it does not run on Windows and
needs a Linux toolchain in CI. This script covers the part that catches real
mistakes without any external binary: the module must export `memory` and
`user_entrypoint`, which is what the Stylus VM calls. A contract that builds but
exports something else fails at deployment, not at build time, so the check
belongs in the pipeline.

Usage:
    python verifier/check_wasm.py verifier/target/wasm32-unknown-unknown/release/*.wasm
"""

import argparse
import glob
import os
import sys

REQUIRED_EXPORTS = {"memory", "user_entrypoint"}
MAGIC = b"\x00asm"
VERSION = b"\x01\x00\x00\x00"

# Stylus host functions this project expects to import. An unexpected import is
# reported, not rejected: the allowlist follows stylus-sdk 0.10 and a newer SDK
# may legitimately add one.
KNOWN_IMPORTS = {
    "read_args",
    "write_result",
    "storage_load_bytes32",
    "storage_store_bytes32",
    "storage_flush_cache",
    "pay_for_memory_grow",
    "msg_reentrant",
    "msg_value",
    "msg_sender",
    "block_timestamp",
    "evm_gas_left",
    "contract_address",
    "call_contract",
    "static_call_contract",
    "delegate_call_contract",
    "create1",
    "create2",
    "emit_log",
    "return_data_size",
    "read_return_data",
    "keccak",
    "native_keccak256",
}


def read_uleb(data, offset):
    value = 0
    shift = 0
    while True:
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, offset
        shift += 7


def parse_sections(data):
    exports = []
    imports = []
    offset = 8
    while offset < len(data):
        section_id = data[offset]
        offset += 1
        size, offset = read_uleb(data, offset)
        end = offset + size

        if section_id == 2:
            count, cursor = read_uleb(data, offset)
            for _ in range(count):
                length, cursor = read_uleb(data, cursor)
                module = data[cursor : cursor + length].decode("utf-8", "replace")
                cursor += length
                length, cursor = read_uleb(data, cursor)
                field = data[cursor : cursor + length].decode("utf-8", "replace")
                cursor += length
                kind = data[cursor]
                cursor += 1
                _, cursor = read_uleb(data, cursor)
                imports.append((module, field, kind))

        if section_id == 7:
            count, cursor = read_uleb(data, offset)
            for _ in range(count):
                length, cursor = read_uleb(data, cursor)
                name = data[cursor : cursor + length].decode("utf-8", "replace")
                cursor += length
                kind = data[cursor]
                cursor += 1
                _, cursor = read_uleb(data, cursor)
                exports.append((name, kind))

        offset = end
    return exports, imports


def check(path):
    with open(path, "rb") as handle:
        data = handle.read()

    if not data.startswith(MAGIC) or data[4:8] != VERSION:
        return False, "not a WebAssembly module"

    exports, imports = parse_sections(data)
    names = {name for name, _ in exports}
    missing = REQUIRED_EXPORTS - names
    if missing:
        return False, "missing exports: %s (found: %s)" % (
            ", ".join(sorted(missing)),
            ", ".join(name for name, _ in exports) or "none",
        )

    unknown = sorted(
        field for _, field, _ in imports if field not in KNOWN_IMPORTS
    )
    note = ""
    if unknown:
        note = " (unexpected imports: %s)" % ", ".join(unknown)
    return True, "%d exports, %d imports%s" % (len(exports), len(imports), note)


def display(path):
    """Relative path when possible: artifacts from another drive have no relative form."""
    try:
        return os.path.relpath(path)
    except ValueError:
        return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help=".wasm files, or a directory to scan")
    args = parser.parse_args()

    paths = []
    for entry in args.files:
        if os.path.isdir(entry):
            paths.extend(sorted(glob.glob(os.path.join(entry, "*.wasm"))))
        else:
            paths.append(entry)

    if not paths:
        print("no wasm artifacts found; Stylus module check skipped")
        return 0

    failures = 0
    for path in paths:
        ok, detail = check(path)
        print("%-60s %-4s %s" % (display(path), "ok" if ok else "FAIL", detail))
        if not ok:
            failures += 1

    if failures:
        print("\n%d artifact(s) are not valid Stylus modules" % failures)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
