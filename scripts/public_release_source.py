#!/usr/bin/env python3
"""Export the tracked public software and describe the same scope in packages."""

import argparse
import gzip
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib


def public_paths(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"unsupported release version {version!r}")
    return (
        ".gitattributes", ".gitignore", "Cargo.toml", "Cargo.lock", "LICENSE",
        "LICENSE-SCOPE.md", "README.md", "CONTRIBUTING.md", "CHANGELOG.md", "build.rs", "rust-toolchain.toml",
        "src", "miner/src", "miner/Cargo.toml", "miner/Cargo.lock",
        "miner/build.rs", "miner/README.md", "miner/example.env",
        "config/mainnet-bootstrap.txt", "config/node-mainnet.json",
        "config/seeder-mainnet.json", "deploy/gensye-node.service",
        "deploy/gensye-node-start", "docs/network-installation.md",
        "docs/GROUP.md", "docs/native-mining-rpc-v1.md",
        "docs/aegis-release-authentication.md", "docs/aegis-transport.md",
        "docs/wallet-payment-workflow.md", "docs/release-0.6.6.md", f"docs/release-{version}.md",
        "docs/consensus-spec-v1.md", "docs/network-discovery.md", "docs/seeder-operations.md",
        "docs/chronos-ii-activation.txt", "docs/gips", "docs/release-integrity.md", "docs/continuum.md",
        "tests/fixtures/archive", "tests/fixtures/witness",
        "tests/support/apex_parallel.rs", "tests/support/prefix.rs",
        "tests/support/r2_accounting.rs", "tests/support/receipt_pipeline.rs",
        "tests/fixtures/mainnet-block-1.bin", "tests/fixtures/r2-pq-template-golden.tsv",
        "tests/fixtures/r2-t3b1-invalid-golden.tsv", "tests/fixtures/r2-t3b1-maturity-golden.tsv",
        "tests/fixtures/r2-t3b1-restart-golden.tsv", "tests/fixtures/r2-t3-reorg-golden.tsv",
        "tests/fixtures/r2-t3a-reorg-golden.tsv", "tests/fixtures/r2-t4-terminal-golden.tsv",
        "tests/fixtures/r2-t4-competing-golden.tsv", "test-vectors",
        "tests/fixtures/r2-t3b2-authorizations.tsv",
        "tests/fixtures/r2-t3b2-crypto.tsv",
        "tests/fixtures/r2-t3b2-reorg-golden.tsv",
        "tests/fixtures/r2-x4-authorizations.tsv",
        "tests/fixtures/r2-x4-components-golden.tsv",
        "tests/fixtures/r2-x4-crypto.tsv",
        "tests/fixtures/r2-x4-ledger-golden.tsv",
        "scripts/build-release-candidate.py", "scripts/public_release_source.py",
        "scripts/verify-release-package.py", "scripts/verify-release-matrix.py",
    )


def public_tree_listing(root, commit, version):
    listing = subprocess.check_output(
        ["git", "ls-tree", "-r", "--full-tree", commit, "--", *public_paths(version)],
        cwd=root,
    ).decode("utf-8")
    if not listing or any(
        not entry.startswith(("100644 blob ", "100755 blob "))
        for entry in listing.splitlines()
    ):
        raise ValueError("public source must consist exclusively of tracked regular files")
    return listing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="directory for the new source archive")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    with (root / "Cargo.toml").open("rb") as cargo_manifest:
        version = tomllib.load(cargo_manifest)["package"]["version"]
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root).decode().strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root):
        raise ValueError("export requires a clean tracked working tree")
    public_tree_listing(root, commit, version)
    name = f"gensye-network-{version}-source"
    args.output.mkdir(parents=True, exist_ok=True)
    archive = args.output / f"{name}.tar.gz"
    with tempfile.TemporaryFile() as staging:
        subprocess.run(
            ["git", "-c", "core.autocrlf=false", "-c", "core.eol=lf",
             "archive", "--format=tar", f"--prefix={name}/", commit,
             "--", *public_paths(version)],
            cwd=root, stdout=staging, check=True,
        )
        staging.seek(0)
        with archive.open("xb") as output:
            with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as compressed:
                shutil.copyfileobj(staging, compressed)
    print(archive)


if __name__ == "__main__":
    main()
