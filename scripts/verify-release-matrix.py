#!/usr/bin/env python3
"""Verify MAINNET fingerprints from the exact binaries in all eight archives."""

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("package_verifier", ROOT / "verify-release-package.py")
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)

TARGETS = {
    ("Windows", "x86_64"): "x86_64-pc-windows-msvc",
    ("Linux", "x86_64"): "x86_64-unknown-linux-gnu",
    ("Darwin", "arm64"): "aarch64-apple-darwin",
    ("Darwin", "x86_64"): "x86_64-apple-darwin",
}
PROFILES = ("ordinary", "cumulative")
CORE = ("gensye-node", "gensye-cli")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def native_target():
    machine = platform.machine().lower().replace("amd64", "x86_64")
    if platform.system() == "Darwin":
        translated = subprocess.run(
            ["sysctl", "-in", "sysctl.proc_translated"], capture_output=True, text=True,
        )
        if translated.stdout.strip() == "1":
            raise ValueError("use a native Python process outside Rosetta")
    return TARGETS[(platform.system(), machine)]


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=VERIFIER.unique_json_object)


def inspect(package, manifest, archive_hash):
    target = manifest["build"]["target"]
    if target != native_target():
        raise ValueError(f"{target} must be captured on the matching native host")
    suffix = ".exe" if "windows" in target else ""
    observations = {}
    with tempfile.TemporaryDirectory() as unrelated:
        for binary in CORE:
            path = package / "bin" / (binary + suffix)
            output = subprocess.check_output(
                [str(path), "release-info"], cwd=unrelated, encoding="utf-8", timeout=30,
            )
            observations[binary] = {
                "sha256": digest(path),
                "release_info": json.loads(output, object_pairs_hook=VERIFIER.unique_json_object),
            }
    return {"archive_sha256": archive_hash, "binaries": observations}


def capture(args):
    archive = args.archive.resolve()
    expected = args.sha256.lower()
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("capture requires a SHA-256 digest from a trusted source")
    with tempfile.TemporaryDirectory() as destination:
        package = VERIFIER.safe_extract(archive, Path(destination), expected_sha256=expected)
        record = inspect(package, VERIFIER.verify_directory(package), expected)
    with args.receipt.open("x", encoding="utf-8") as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.write("\n")


def qualify(args):
    expected = {(target, profile) for target in TARGETS.values() for profile in PROFILES}
    pending = expected.copy()
    canonical = read_json(args.expected_mainnet)
    for path in sorted(args.archives.glob("*.tar.gz")):
        label = path.name.removesuffix(".tar.gz")
        manifest = VERIFIER.verify_package(path)
        build = manifest["build"]
        row = build["target"], build["distribution"]
        if row not in pending:
            raise ValueError(f"{label}: unknown or duplicate target/profile {row}")
        pending.remove(row)
        if (
            manifest["source"]["commit"] != args.commit
            or manifest["source"]["tree"] != args.tree
            or manifest["release"]["version"] != args.version
            or manifest["release"]["id"] != f"gensye-network-{args.version}"
        ):
            raise ValueError(f"{label}: different release source or version")
        if manifest["runtime"]["same_source_mainnet"] != canonical:
            raise ValueError(f"{label}: package MAINNET fingerprint differs from the baseline")
        receipt = read_json(args.receipts / f"{label}.native.json")
        if receipt["archive_sha256"] != digest(path) or set(receipt["binaries"]) != set(CORE):
            raise ValueError(f"{label}: receipt does not identify this archive")
        members = {member["path"]: member["sha256"] for member in manifest["files"]}
        suffix = ".exe" if "windows" in row[0] else ""
        for binary, observation in receipt["binaries"].items():
            info = observation["release_info"]
            if (
                observation["sha256"] != members[f"bin/{binary}{suffix}"]
                or info["binary"] != binary
                or info["version"] != args.version
                or info["release_id"] != f"gensye-network-{args.version}"
                or info["source_commit"] != args.commit
                or info["source_tree"] != "clean"
                or info["build_target"] != row[0]
                or info["mainnet"] != canonical
            ):
                raise ValueError(f"{label}: native identity mismatch for {binary}")
        print(f"PASS {label}")
    if pending:
        raise ValueError(f"release matrix is incomplete: {sorted(pending)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect = commands.add_parser("capture")
    collect.add_argument("archive", type=Path)
    collect.add_argument("receipt", type=Path)
    collect.add_argument("--sha256", required=True, help="expected digest from authenticated SHA256SUMS")
    verify = commands.add_parser("verify")
    verify.add_argument("archives", type=Path)
    verify.add_argument("receipts", type=Path)
    verify.add_argument("expected_mainnet", type=Path)
    verify.add_argument("--commit", required=True)
    verify.add_argument("--tree", required=True)
    verify.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        {"capture": capture, "verify": qualify}[args.command](args)
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"release gate failed: {error}\n")


if __name__ == "__main__":
    main()
