#!/usr/bin/env python3
"""Build and deterministically package a local Gensye release candidate."""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tomllib

from public_release_source import public_tree_listing


def run(
    args: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    display_output: bool = True,
) -> str:
    completed = subprocess.run(
        args,
        cwd=cwd,
        env=env,
        check=False,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    print(f"$ {' '.join(args)}")
    if completed.stdout and display_output:
        print(completed.stdout, end="" if completed.stdout.endswith("\n") else "\n")
    if completed.returncode:
        raise RuntimeError(f"command exited {completed.returncode}: {' '.join(args)}")
    return completed.stdout.strip()


def git(root: Path, *args: str) -> str:
    return run(["git", *args], root)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def clean_json_paths(value: object, replacements: list[tuple[str, str]]) -> object:
    if isinstance(value, str):
        for before, after in replacements:
            value = value.replace(before, after).replace(before.replace("\\", "/"), after)
        return value
    if isinstance(value, list):
        return [clean_json_paths(item, replacements) for item in value]
    if isinstance(value, dict):
        return {key: clean_json_paths(item, replacements) for key, item in value.items()}
    return value


def canonical_package_ids(metadata: dict) -> dict:
    """Expand Cargo's basename-dependent shorthand for local package IDs.

    Cargo omits the package name when it matches the checkout directory.
    Preserve the full identity in every reference before normalizing paths.
    """
    identities = {
        package["id"]: package["id"].split("#", 1)[0]
        + "#" + package["name"] + "@" + package["version"]
        for package in metadata["packages"]
        if package["source"] is None and package["id"].startswith("path+")
    }

    def expand(value):
        if isinstance(value, str):
            return identities.get(value, value)
        if isinstance(value, list):
            return [expand(item) for item in value]
        if isinstance(value, dict):
            return {key: expand(item) for key, item in value.items()}
        return value

    return expand(metadata)


BUILD_ENVIRONMENT_KEYS = (
    "CARGO_INCREMENTAL",
    "CARGO_TARGET_DIR",
    "GENSYE_RELEASE_ID",
    "LC_ALL",
    "SOURCE_DATE_EPOCH",
    "TZ",
    "CARGO_ENCODED_RUSTFLAGS",
)


def public_toolchain_version(output: str, tool: str) -> str:
    """Retain compiler identity without the host OS, host triple or host libraries."""
    lines = output.splitlines()
    if not lines or not re.fullmatch(r"(?:rustc|cargo) [0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.]+)?(?: \([0-9a-f]+ [0-9]{4}-[0-9]{2}-[0-9]{2}\))?", lines[0]):
        raise ValueError("unexpected toolchain version output")
    if not lines[0].startswith(tool + " "):
        raise ValueError("unexpected toolchain name")
    fields = ("release:", "commit-hash:", "commit-date:", "LLVM version:")
    return "\n".join([lines[0], *(line for line in lines[1:] if line.startswith(fields))])


def recorded_build_environment(
    environment: dict[str, str], root: Path, cargo_home: Path, target_dir: Path,
    *, sysroot: Path | None = None,
) -> dict[str, str]:
    """Record the effective remap mapping without absolute checkout paths.

    ``CARGO_ENCODED_RUSTFLAGS`` carries the canonical remap targets as its
    right-hand sides. Recording the executed flags verbatim would embed the machine-specific
    checkout path and make the packaged manifest differ between two builds of the
    same source. Normalizing the source left-hand side a second time as well
    would turn each flag into a no-op such as
    ``=/usr/src/gensye-chain=/usr/src/gensye-chain``. The stable descriptor keeps
    the mapping and replaces only the variable left-hand sides with placeholders.
    """

    flags = environment["CARGO_ENCODED_RUSTFLAGS"]
    flags = flags.replace(
        f"--remap-path-prefix={root}=", "--remap-path-prefix=<checkout>="
    )
    flags = flags.replace(
        f"--remap-path-prefix={cargo_home}=", "--remap-path-prefix=<cargo-home>="
    )
    if sysroot is not None:
        flags = flags.replace(f"--remap-path-prefix={sysroot}=", "--remap-path-prefix=<rust-sysroot>=")
    replacements = [
        (str(target_dir), "/usr/src/gensye-target"),
        (str(root), "/usr/src/gensye-chain"),
        (str(cargo_home), "/usr/local/cargo"),
    ]
    return {
        key: (
            flags
            if key == "CARGO_ENCODED_RUSTFLAGS"
            else clean_json_paths(environment[key], replacements)
        )
        for key in BUILD_ENVIRONMENT_KEYS
    }


def copy_payload(source: Path, destination: Path, executable: bool = False) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, destination)
    destination.chmod(0o755 if executable else 0o644)


def all_payload_files(root: Path) -> list[Path]:
    return sorted(
        (path for path in root.rglob("*") if path.is_file()),
        key=lambda path: path.relative_to(root).as_posix(),
    )


def deterministic_archive(package: Path, archive: Path, epoch: int) -> None:
    archive.parent.mkdir(parents=True, exist_ok=True)
    with archive.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=epoch, compresslevel=9) as zipped:
            with tarfile.open(fileobj=zipped, mode="w", format=tarfile.GNU_FORMAT) as bundle:
                root_info = tarfile.TarInfo(package.name)
                root_info.type = tarfile.DIRTYPE
                root_info.mode = 0o755
                root_info.uid = root_info.gid = 0
                root_info.uname = root_info.gname = "root"
                root_info.mtime = epoch
                bundle.addfile(root_info)
                for path in sorted(package.rglob("*"), key=lambda item: item.relative_to(package).as_posix()):
                    relative = path.relative_to(package).as_posix()
                    info = tarfile.TarInfo(f"{package.name}/{relative}")
                    info.uid = info.gid = 0
                    info.uname = info.gname = "root"
                    info.mtime = epoch
                    if path.is_dir():
                        info.type = tarfile.DIRTYPE
                        info.mode = 0o755
                        bundle.addfile(info)
                    elif path.is_file():
                        info.size = path.stat().st_size
                        info.mode = 0o755 if path.stat().st_mode & stat.S_IXUSR else 0o644
                        with path.open("rb") as handle:
                            bundle.addfile(info, handle)
                    else:
                        raise RuntimeError(f"unsupported package entry: {path}")


def release_rustflags(
    target: str,
    root: Path,
    cargo_home: Path,
    inherited: list[str],
    *, sysroot: Path | None = None,
) -> list[str]:
    flags = [
        *inherited,
        f"--remap-path-prefix={root}=/usr/src/gensye-chain",
        f"--remap-path-prefix={cargo_home}=/usr/local/cargo",
    ]
    if sysroot is not None:
        flags.append(f"--remap-path-prefix={sysroot}=/usr/local/rust-toolchain")
    if "windows-msvc" in target:
        for flag in ("-Clink-arg=/Brepro", "-Clink-arg=/DEBUG:NONE"):
            if flag not in flags:
                flags.append(flag)
    return flags


def reject_local_binary_paths(binary: Path, local_paths: tuple[Path, ...]) -> None:
    # Check textual separators and wide paths in addition to the compiler's
    # mappings. Linkers and native dependencies can introduce their own paths.
    data = binary.read_bytes().lower()
    for path in local_paths:
        if path == Path(path.anchor):
            continue
        for spelling in {str(path), path.as_posix()}:
            if any(spelling.lower().encode(encoding) in data for encoding in ("utf-8", "utf-16le")):
                raise RuntimeError(f"{binary.name} contains an unmapped build path")


def assert_source_identity(root: Path, commit: str, tree: str) -> None:
    if (git(root, "rev-parse", "HEAD") != commit
        or git(root, "show", "-s", "--format=%T", "HEAD") != tree
        or git(root, "status", "--porcelain", "--untracked-files=no")):
        raise RuntimeError("source changed during build; refusing to package mixed identities")


CORE_PROGRAMS = ("gensye-node", "gensye-cli", "gensye-seeder", "gensye-aegis", "gensye-release-auth")
CUMULATIVE_FEATURES = ("archive", "witness", "multiplex", "aegis-transport")
CUMULATIVE_PROGRAMS = ("gensye-pq-tunnel", "gensye-quanta")
DARWIN_CPUS = {"aarch64-apple-darwin": 0x0100000C, "x86_64-apple-darwin": 0x01000007}
PLATFORMS = {
    "x86_64-pc-windows-msvc": "windows-x64",
    "x86_64-unknown-linux-gnu": "linux-x64",
    "aarch64-apple-darwin": "macos-arm64",
    "x86_64-apple-darwin": "macos-x64",
}


def check_cross_binary(path: Path, target: str, commit: str, release_id: str) -> None:
    data = path.read_bytes()
    if data[:4] != bytes.fromhex("cffaedfe") or len(data) < 32:
        raise RuntimeError(f"expected a little-endian Mach-O executable: {path.name}")
    cpu, _, kind = struct.unpack_from("<III", data, 4)
    if cpu != DARWIN_CPUS[target] or kind != 2:
        raise RuntimeError(f"unexpected Mach-O target or file type: {path.name}")
    if path.name != "gensye-quanta" and (commit.encode() not in data or release_id.encode() not in data):
        raise RuntimeError(f"missing embedded build identity: {path.name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--target", default=None)
    parser.add_argument("--profile", choices=("ordinary", "cumulative"), default="ordinary")
    parser.add_argument("--expect-group-height", type=int, default=229)
    parser.add_argument(
        "--cross-mainnet-info", type=Path,
        help="release-info JSON from a native build of the same source; required for Darwin cross builds",
    )
    parser.add_argument("--release-id", default=None)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="isolated Cargo target directory (recommended for independent builds)",
    )
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--include-pq-tunnel", action="store_true", help="include optional hybrid transport companion")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    commit = git(root, "rev-parse", "HEAD")
    tree = git(root, "show", "-s", "--format=%T", "HEAD")
    status_text = git(root, "status", "--porcelain", "--untracked-files=no")
    if status_text:
        raise RuntimeError(
            "release candidate builds require an unchanged tracked worktree and index"
        )
    if not re.fullmatch(r"[0-9a-f]{40}", commit) or not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise RuntimeError("release candidate builds require full Git commit and tree identities")

    cargo_toml = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    version = cargo_toml["package"]["version"]
    rustc_verbose = run(["rustc", "--version", "--verbose"], root)
    host = next(
        line.split(":", 1)[1].strip()
        for line in rustc_verbose.splitlines()
        if line.startswith("host:")
    )
    target = args.target or host
    cross_build = target != host
    if cross_build and (target not in DARWIN_CPUS or not args.cross_mainnet_info):
        raise RuntimeError("cross builds require a Darwin target and same-source native release-info")
    if not cross_build and args.cross_mainnet_info:
        raise RuntimeError("native builds must verify their own binaries")
    release_id = args.release_id or f"gensye-chain-{version}-rc-{commit[:12]}"
    if not re.fullmatch(r"[A-Za-z0-9._-]+", release_id):
        raise RuntimeError("release id may contain only letters, digits, dot, underscore, and dash")
    epoch = int(git(root, "show", "-s", "--format=%ct", "HEAD"))
    built_at = dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat().replace("+00:00", "Z")

    environment = os.environ.copy()
    target_dir = (args.target_dir or (root / "target")).resolve()
    environment.update(
        {
            "CARGO_INCREMENTAL": "0",
            "CARGO_BUILD_JOBS": "1",
            "CARGO_TARGET_DIR": str(target_dir),
            "GENSYE_RELEASE_ID": release_id,
            "GENSYE_RELEASE_SOURCE_COMMIT": commit,
            "LC_ALL": "C",
            "SOURCE_DATE_EPOCH": str(epoch),
            "TZ": "UTC",
        }
    )
    cargo_home = Path(environment.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
    sysroot = Path(run(["rustc", "--print", "sysroot"], root)).resolve()
    inherited_rustflags = environment.get("RUSTFLAGS", "").strip()
    inherited_encoded = environment.get("CARGO_ENCODED_RUSTFLAGS", "").strip()
    if inherited_rustflags and inherited_encoded:
        raise RuntimeError(
            "set only one of RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS"
        )
    if inherited_encoded:
        rustflags = inherited_encoded.split("\x1f")
    elif inherited_rustflags:
        rustflags = shlex.split(inherited_rustflags)
    else:
        rustflags = []
    environment.pop("RUSTFLAGS", None)
    rustflags = release_rustflags(target, root, cargo_home, rustflags, sysroot=sysroot)
    environment["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(rustflags)
    common = ["--locked", "--release", "--target", target]
    if args.offline:
        common.insert(1, "--offline")
    features = CUMULATIVE_FEATURES if args.profile == "cumulative" else ()
    programs = CORE_PROGRAMS
    if features:
        programs += CUMULATIVE_PROGRAMS
    elif args.include_pq_tunnel:
        features = ("aegis-transport",)
        programs += ("gensye-pq-tunnel",)
    node_command = [args.cargo, "build", *common, "--no-default-features"]
    for name in programs:
        node_command += ["--bin", name]
    if features:
        node_command += ["--features", ",".join(features)]
    miner_command = [
        args.cargo,
        "build",
        *common,
        "--manifest-path",
        "miner/Cargo.toml",
        "--bin",
        "gensye-solo-miner",
    ]
    run(node_command, root, environment)
    run(miner_command, root, environment)

    extension = ".exe" if "windows" in target else ""
    root_release = target_dir / target / "release"
    binaries = {
        name: root_release / f"{name}{extension}"
        for name in (*programs, "gensye-solo-miner")
    }
    for name, binary in binaries.items():
        if not binary.is_file():
            raise RuntimeError(f"Cargo did not produce {name}: {binary}")
        reject_local_binary_paths(binary, (root, target_dir, cargo_home, sysroot, Path.home()))

    node_info = cli_info = miner_version = None
    if cross_build:
        source_info = json.loads(args.cross_mainnet_info.read_text(encoding="utf-8-sig"))
        if source_info.get("build_target") not in PLATFORMS:
            raise RuntimeError("invalid native receipt target")
        for binary in binaries.values():
            check_cross_binary(binary, target, commit, release_id)
    else:
        node_info = json.loads(run([str(binaries["gensye-node"]), "release-info"], root))
        cli_info = json.loads(run([str(binaries["gensye-cli"]), "release-info"], root))
        if node_info["mainnet"] != cli_info["mainnet"]:
            raise RuntimeError("node and CLI disagree on the MAINNET fingerprint")
        for info in (node_info, cli_info):
            if info["build_target"] != target:
                raise RuntimeError("binary target does not match the requested build")
        miner_version = run([str(binaries["gensye-solo-miner"]), "--version"], root)
        for name, binary in binaries.items():
            if name == "gensye-quanta":
                continue  # The offline codec only prints its package version.
            observed = run([str(binary), "--version"], root)
            if not all(token in observed for token in (
                f" {version} ", f"release={release_id}", f"commit={commit}",
                "tree=clean", f"target={target}",
            )):
                raise RuntimeError(f"unexpected version identity for {name}: {observed}")
        source_info = node_info
    if (
        source_info["source_commit"] != commit
        or source_info["source_tree"] != "clean"
        or source_info["release_id"] != release_id
        or source_info["version"] != version
        or source_info["mainnet"]["group_activation_height"] != args.expect_group_height
        or source_info["mainnet"]["group_transaction_verification_limit"] != 18
        or source_info["mainnet"]["group_block_verification_limit"] != 360
        or source_info["mainnet"]["titan_activation_height"] != 227
        or source_info["mainnet"]["titan_block_verification_limit"] != 360
    ):
        raise RuntimeError("release identity or MAINNET activation schedule does not match")

    assert_source_identity(root, commit, tree)
    output = args.output_dir.resolve()
    platform_name = PLATFORMS.get(target, target)
    distribution = "transport" if args.include_pq_tunnel and args.profile == "ordinary" else args.profile
    package_name = f"gensye-network-{version}-{platform_name}-{distribution}"
    package = output / package_name
    archive = output / f"{package_name}.tar.gz"
    if package.exists() or archive.exists():
        raise RuntimeError(f"refusing to overwrite an existing release candidate under {output}")
    package.mkdir(parents=True)

    for name, binary in binaries.items():
        copy_payload(binary, package / "bin" / f"{name}{extension}", executable=True)
    fixed_payload = {
        "README.md": root / "docs" / "network-installation.md",
        "RELEASE-NOTES.md": root / "docs" / f"release-{version}.md",
        "LICENSE": root / "LICENSE",
        "LICENSE-SCOPE.md": root / "LICENSE-SCOPE.md",
        "docs/GROUP.md": root / "docs" / "GROUP.md",
        "docs/native-mining-rpc-v1.md": root / "docs" / "native-mining-rpc-v1.md",
        "docs/aegis-release-authentication.md": root / "docs" / "aegis-release-authentication.md",
        "docs/wallet-payment-workflow.md": root / "docs" / "wallet-payment-workflow.md",
        "config/mainnet-bootstrap.txt": root / "config" / "mainnet-bootstrap.txt",
        "config/node-mainnet.json": root / "config" / "node-mainnet.json",
        "config/seeder-mainnet.json": root / "config" / "seeder-mainnet.json",
        "metadata/Cargo.lock": root / "Cargo.lock",
        "metadata/miner-Cargo.lock": root / "miner" / "Cargo.lock",
        "metadata/rust-toolchain.toml": root / "rust-toolchain.toml",
        "verify-release-package.py": root / "scripts" / "verify-release-package.py",
    }
    if args.profile == "cumulative":
        fixed_payload["docs/aegis-transport.md"] = root / "docs" / "aegis-transport.md"
    for relative, source in fixed_payload.items():
        copy_payload(source, package / relative, executable=relative.endswith(".py"))

    source_tree_text = public_tree_listing(root, commit, version)
    (package / "metadata" / "source-tree.txt").write_text(source_tree_text, encoding="utf-8")
    (package / "metadata" / "source-tree.txt").chmod(0o644)

    metadata_args = [
        args.cargo,
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--no-deps",
    ]
    if args.offline:
        metadata_args.insert(3, "--offline")
    raw_metadata = json.loads(run(metadata_args, root, environment, display_output=False))
    normalized_metadata = clean_json_paths(
        canonical_package_ids(raw_metadata),
        [
            (str(target_dir), "/usr/src/gensye-target"),
            (str(root), "/usr/src/gensye-chain"),
            (str(cargo_home), "/usr/local/cargo"),
        ],
    )
    (package / "metadata" / "cargo-metadata.json").write_text(
        json.dumps(normalized_metadata, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    (package / "metadata" / "cargo-metadata.json").chmod(0o644)
    miner_metadata_args = [
        args.cargo,
        "metadata",
        "--locked",
        "--format-version",
        "1",
        "--no-deps",
        "--manifest-path",
        "miner/Cargo.toml",
    ]
    if args.offline:
        miner_metadata_args.insert(3, "--offline")
    raw_miner_metadata = json.loads(
        run(miner_metadata_args, root, environment, display_output=False)
    )
    normalized_miner_metadata = clean_json_paths(
        canonical_package_ids(raw_miner_metadata),
        [
            (str(target_dir), "/usr/src/gensye-target"),
            (str(root), "/usr/src/gensye-chain"),
            (str(cargo_home), "/usr/local/cargo"),
        ],
    )
    (package / "metadata" / "miner-cargo-metadata.json").write_text(
        json.dumps(normalized_miner_metadata, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    (package / "metadata" / "miner-cargo-metadata.json").chmod(0o644)

    files = [
        {
            "path": path.relative_to(package).as_posix(),
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
            "mode": "0755" if path.stat().st_mode & stat.S_IXUSR else "0644",
        }
        for path in all_payload_files(package)
    ]
    manifest = {
        "manifest_version": 2,
        "release": {"id": release_id, "version": version, "status": "local-unsigned-rc"},
        "source": {
            "commit": commit,
            "tree": tree,
            "status": "clean",
            "commit_timestamp_utc": built_at,
            "source_tree_manifest": "metadata/source-tree.txt",
            "source_tree_manifest_scope": "public source export",
        },
        "build": {
            "target": target,
            "architecture": target.split("-", 1)[0],
            "distribution": distribution,
            "profile": "release",
            "features": list(features),
            "rustc_verbose": public_toolchain_version(rustc_verbose, "rustc"),
            "cargo_verbose": public_toolchain_version(
                run([args.cargo, "--version", "--verbose"], root), "cargo"
            ),
            "environment": recorded_build_environment(
                environment, root, cargo_home, target_dir, sysroot=sysroot
            ),
            "commands": [
                ["cargo", *command[1:]]
                for command in (node_command, miner_command, metadata_args, miner_metadata_args)
            ],
            "offline": args.offline,
        },
        "runtime": {
            "network_downloads_required": False,
            "node_release_info": node_info,
            "cli_release_info": cli_info,
            "miner_version": miner_version,
            "native_executed": not cross_build,
            "same_source_mainnet": source_info["mainnet"],
            "cross_native_receipt_sha256": sha256_file(args.cross_mainnet_info) if cross_build else None,
        },
        "signing": {
            "status": "unsigned",
            "detached_signature_slots": ["SHA256SUMS.sig", "release-manifest.json.sig"],
            "note": "No signing identity or official signature is included.",
        },
        "files": files,
    }
    manifest_path = package / "release-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    manifest_path.chmod(0o644)

    checksum_lines = [
        f"{sha256_file(path)}  {path.relative_to(package).as_posix()}"
        for path in all_payload_files(package)
        if path.name != "SHA256SUMS"
    ]
    (package / "SHA256SUMS").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    (package / "SHA256SUMS").chmod(0o644)

    verifier = package / "verify-release-package.py"
    run([sys.executable, str(verifier), str(package)], root)
    assert_source_identity(root, commit, tree)
    deterministic_archive(package, archive, epoch)
    run([sys.executable, str(verifier), str(archive)], root)
    sidecar = archive.with_suffix(archive.suffix + ".sha256")
    sidecar.write_text(f"{sha256_file(archive)}  {archive.name}\n", encoding="utf-8")
    print(f"PACKAGE={package}")
    print(f"ARCHIVE={archive}")
    print(f"ARCHIVE_SHA256={sha256_file(archive)}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, KeyError, ValueError, json.JSONDecodeError) as error:
        print(f"BUILD FAILED: {error}", file=sys.stderr)
        raise SystemExit(1)
