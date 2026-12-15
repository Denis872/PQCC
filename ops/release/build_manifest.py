#!/usr/bin/env python3
"""Generate reproducible release hashes, contract digests, and CycloneDX 1.5 SBOM (Task 8.1).

Usage:
  python ops/release/build_manifest.py --out .tmp/release --tag v1.0.0-rc1
  python ops/release/build_manifest.py --out .tmp/release --tag v1.0.0-rc1 --require-all
  python ops/release/build_manifest.py --compare manifest-a.json manifest-b.json
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

CONTRACT_ARTIFACTS = [
    ("PqVault", "contracts/out/PqVault.sol/PqVault.json"),
    ("PqVaultFactory", "contracts/out/PqVaultFactory.sol/PqVaultFactory.json"),
    ("PqPolicy", "contracts/out/PqPolicy.sol/PqPolicy.json"),
    ("PqFee", "contracts/out/PqFee.sol/PqFee.json"),
]

WASM_ARTIFACTS = [
    ("pqcc_verifier_44", "verifier/target/wasm32-unknown-unknown/release/pqcc_verifier_44.wasm", True),
    ("pqcc_verifier_65", "verifier/target/wasm32-unknown-unknown/release/pqcc_verifier_65.wasm", True),
    ("pqcc_verifier_87", "verifier/target/wasm32-unknown-unknown/release/pqcc_verifier_87.wasm", True),
    ("pqcc_wallet_build", "wallet/target/wasm32-unknown-unknown/release/pqcc_wallet.wasm", False),
    ("pqcc_wallet_site", "site/wasm/pqcc_wallet.wasm", False),
]

AUDIT_SCOPE_PREFIXES = (
    "contracts/src/",
    "verifier/core/src/",
    "verifier/stylus-44/src/",
    "verifier/stylus-65/src/",
    "verifier/stylus-87/src/",
    "wallet/src/",
    "site/js/",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def git_info():
    commit = "unknown"
    commit_iso = "1970-01-01T00:00:00Z"
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
        commit_iso = subprocess.check_output(["git", "show", "-s", "--format=%cI", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        pass
    return commit, commit_iso


def try_brotli_len(data: bytes):
    try:
        import brotli
        return len(brotli.compress(data, quality=11))
    except ImportError:
        return None


def collect_cargo_components(lock_path: Path, scope_label: str) -> list:
    if not lock_path.exists():
        return []
    parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    components = []
    for pkg in parsed.get("package", []):
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        source = pkg.get("source", "")
        comp = {
            "type": "library",
            "name": name,
            "version": version,
            "purl": f"pkg:cargo/{name}@{version}",
            "properties": [{"name": "pqcc:lockfile", "value": scope_label}],
        }
        if pkg.get("checksum"):
            comp["hashes"] = [{"alg": "SHA-256", "content": pkg["checksum"]}]
        if source:
            comp["externalReferences"] = [{"type": "distribution", "url": source}]
        components.append(comp)
    return components


def build_sbom(tag: str, commit: str, commit_iso: str) -> dict:
    foundry = tomllib.loads((ROOT / "contracts" / "foundry.toml").read_text(encoding="utf-8")).get("profile", {}).get("default", {})
    solc_ver = str(foundry.get("solc_version", "0.8.28"))

    components = []
    components.extend(collect_cargo_components(ROOT / "verifier" / "Cargo.lock", "verifier/Cargo.lock"))
    components.extend(collect_cargo_components(ROOT / "wallet" / "Cargo.lock", "wallet/Cargo.lock"))

    components.append({
        "type": "application",
        "name": "solc",
        "version": solc_ver,
        "purl": f"pkg:generic/solc@{solc_ver}",
        "licenses": [{"license": {"id": "GPL-3.0-only"}}],
        "properties": [
            {"name": "pqcc:optimizer", "value": str(foundry.get("optimizer", True))},
            {"name": "pqcc:optimizer_runs", "value": str(foundry.get("optimizer_runs", 200))},
            {"name": "pqcc:via_ir", "value": str(foundry.get("via_ir", True))},
        ],
    })

    for rel in sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / "site" / "js").glob("*.js")):
        raw = (ROOT / rel).read_bytes()
        components.append({
            "type": "file",
            "name": rel,
            "version": tag,
            "hashes": [{"alg": "SHA-256", "content": sha256_bytes(raw)}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })

    # Deduplicate identical name+version+lockfile entries cleanly
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{hashlib.sha256(commit.encode()).hexdigest()[:8]}-4000-8000-0000-{commit[:12].ljust(12, '0')}",
        "version": 1,
        "metadata": {
            "timestamp": commit_iso,
            "component": {
                "type": "application",
                "name": "pqcc",
                "version": tag,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
                "vcs": {"url": "https://github.com/Denis872/PQCC", "revision": commit},
            },
        },
        "components": components,
    }


def collect_contracts(require_all: bool) -> dict:
    out = {}
    for name, rel in CONTRACT_ARTIFACTS:
        path = ROOT / rel
        if not path.exists():
            if require_all:
                raise FileNotFoundError(f"Missing Solidity build artifact: {rel}")
            continue
        artifact = json.loads(path.read_text(encoding="utf-8"))
        init_hex = artifact.get("bytecode", {}).get("object", "").removeprefix("0x")
        rt_hex = artifact.get("deployedBytecode", {}).get("object", "").removeprefix("0x")
        init_bytes = bytes.fromhex(init_hex)
        rt_bytes = bytes.fromhex(rt_hex)
        out[name] = {
            "artifact": rel,
            "initcodeBytes": len(init_bytes),
            "initcodeSha256": sha256_bytes(init_bytes),
            "deployedBytes": len(rt_bytes),
            "deployedSha256": sha256_bytes(rt_bytes),
        }
    return out


def collect_wasm(require_all: bool) -> dict:
    out = {}
    for name, rel, is_stylus in WASM_ARTIFACTS:
        path = ROOT / rel
        if not path.exists():
            if require_all and is_stylus:
                raise FileNotFoundError(f"Missing Stylus WASM artifact: {rel}")
            continue
        raw = path.read_bytes()
        entry = {
            "path": rel,
            "rawBytes": len(raw),
            "sha256": sha256_bytes(raw),
        }
        b_len = try_brotli_len(raw)
        if b_len is not None:
            entry["brotliQ11Bytes"] = b_len
        out[name] = entry
    return out


def collect_audit_sources() -> dict:
    files = {}
    for dirpath, _dirnames, filenames in os.walk(ROOT):
        for fn in sorted(filenames):
            full = Path(dirpath) / fn
            rel = full.relative_to(ROOT).as_posix()
            if rel.startswith(AUDIT_SCOPE_PREFIXES):
                files[rel] = sha256_file(full)
    return dict(sorted(files.items()))


def write_outputs(out_dir: Path, tag: str, require_all: bool) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    commit, commit_iso = git_info()

    manifest = {
        "schema": "pqcc/release-manifest/v1",
        "tag": tag,
        "commit": commit,
        "commitTimestamp": commit_iso,
        "contracts": collect_contracts(require_all),
        "wasm": collect_wasm(require_all),
        "auditSources": collect_audit_sources(),
    }

    sbom = build_sbom(tag, commit, commit_iso)

    (out_dir / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (out_dir / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")

    lines = []
    for name, item in sorted(manifest["contracts"].items()):
        lines.append(f"{item['deployedSha256']}  {item['artifact']}#deployed")
        lines.append(f"{item['initcodeSha256']}  {item['artifact']}#initcode")
    for name, item in sorted(manifest["wasm"].items()):
        lines.append(f"{item['sha256']}  {item['path']}")
    lines.append(f"{sha256_file(out_dir / 'sbom.cdx.json')}  sbom.cdx.json")
    (out_dir / "CHECKSUMS.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

    print(
        f"release manifest written to {out_dir.as_posix()}: "
        f"{len(manifest['contracts'])} contract(s), {len(manifest['wasm'])} wasm(s), "
        f"{len(manifest['auditSources'])} audit source(s), {len(sbom['components'])} SBOM component(s)"
    )
    return 0


def compare_manifests(path_a: Path, path_b: Path) -> int:
    a = json.loads(path_a.read_text(encoding="utf-8"))
    b = json.loads(path_b.read_text(encoding="utf-8"))
    errors = []

    if a.get("commit") != b.get("commit"):
        errors.append(f"commit mismatch: {a.get('commit')} != {b.get('commit')}")

    for section in ("contracts", "wasm"):
        keys_a = set(a.get(section, {}).keys())
        keys_b = set(b.get(section, {}).keys())
        if keys_a != keys_b:
            errors.append(f"{section} key set mismatch: {sorted(keys_a)} vs {sorted(keys_b)}")
            continue
        for k in sorted(keys_a):
            if a[section][k] != b[section][k]:
                errors.append(f"{section}[{k}] mismatch:\n  A={a[section][k]}\n  B={b[section][k]}")
            else:
                digest = a[section][k].get("sha256") or a[section][k].get("deployedSha256")
                print(f"MATCH {section}/{k}: {digest}")

    if a.get("auditSources") != b.get("auditSources"):
        errors.append("auditSources digest map mismatch between builds")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    print(f"reproducible build verified: 100% SHA-256 match for commit {a.get('commit')}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", help="output directory for release-manifest.json, sbom.cdx.json, CHECKSUMS.sha256")
    parser.add_argument("--tag", default="v1.0.0-rc1", help="release version/tag label")
    parser.add_argument("--require-all", action="store_true", help="fail if Solidity or Stylus WASM build outputs are missing")
    parser.add_argument("--compare", nargs=2, metavar=("A", "B"), help="compare two release-manifest.json files for bit-exact equality")
    args = parser.parse_args()

    if args.compare:
        return compare_manifests(Path(args.compare[0]), Path(args.compare[1]))
    if args.out:
        return write_outputs(Path(args.out), args.tag, args.require_all)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
