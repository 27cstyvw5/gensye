#!/usr/bin/env python3
"""Fail-closed verification for a Gensye release-candidate package.

This tool intentionally uses only the Python standard library so an operator
can verify an extracted package without Cargo, Rust, or the source tree.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tarfile
import tempfile
from typing import BinaryIO
import unicodedata
import zlib


CHECKSUM_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
WINDOWS_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"} | {
    f"{prefix}{digit}" for prefix in ("COM", "LPT") for digit in "123456789\u00b9\u00b2\u00b3"
}
# Package verification is deliberately usable without a Rust installation, so it
# is often run before an operator trusts either a package or its producer.
# Bound both gzip expansion and the tar inventory before extraction: otherwise a
# small hostile archive can consume unbounded CPU, memory, or disk merely by
# asking the verifier to inspect it.  These limits leave substantial headroom
# over the current release payload while keeping the verifier fail-closed.
MAX_ARCHIVE_COMPRESSED_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 2 * 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBER_BYTES = 512 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 4_096
MAX_PACKAGE_METADATA_BYTES = 8 * 1024 * 1024
ARCHIVE_READ_CHUNK_BYTES = 1024 * 1024


class VerificationError(RuntimeError):
    pass


def unique_json_object(pairs: list[tuple[str, object]]) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise VerificationError(f"duplicate release manifest key: {key!r}")
        result[key] = value
    return result


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def checked_relative_path(value: str) -> Path:
    posix = PurePosixPath(value)
    # Inspect raw components before PurePosixPath removes empty and dot parts.
    # The same inert archive must be safe on both POSIX and Windows, including
    # older supported Python versions without a default tar extraction filter.
    parts = value.split("/")
    if (
        not value
        or "\\" in value
        or posix.is_absolute()
        or any(part in ("", ".", "..") for part in parts)
        or any(character in '<>:"|?*' or ord(character) < 32 for character in value)
        or any(
            part.endswith((" ", "."))
            or part.split(".", 1)[0].rstrip(" ").upper() in WINDOWS_RESERVED_NAMES
            for part in parts
        )
    ):
        raise VerificationError(f"unsafe package path: {value!r}")
    return Path(*posix.parts)


def register_path(relative: str, is_directory: bool, names: dict) -> None:
    normalized = unicodedata.normalize("NFD", relative)
    for form, spelling in (("fold", normalized.casefold()), ("upper", normalized.upper())):
        previous = names.setdefault((form, spelling), (relative, is_directory))
        if previous[0] != relative:
            raise VerificationError(
                f"case-aliased archive destination or Unicode alias: {previous[0]!r} and {relative!r}"
            )
        if previous[1] != is_directory:
            raise VerificationError(f"archive file is also a parent directory: {relative}")


def entry_stat(path: Path) -> os.stat_result:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise VerificationError(f"symbolic links and reparse points are not allowed: {path}")
    return info


def regular_files(root: Path) -> set[str]:
    files: set[str] = set()
    names: dict[tuple[str, str], tuple[str, bool]] = {}
    pending = [root]
    member_count = 0
    payload_size = 0
    while pending:
        for path in pending.pop().iterdir():
            member_count += 1
            if member_count >= MAX_ARCHIVE_MEMBERS:  # Includes the package root.
                raise VerificationError("package member count exceeds the verification bound")
            relative = path.relative_to(root).as_posix()
            checked_relative_path(relative)
            info = entry_stat(path)
            is_directory = stat.S_ISDIR(info.st_mode)
            register_path(relative, is_directory, names)
            if is_directory:
                pending.append(path)
            elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                payload_size += info.st_size
                if info.st_size > MAX_ARCHIVE_MEMBER_BYTES or payload_size > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise VerificationError("package payload size exceeds the verification bound")
                files.add(relative)
            else:
                raise VerificationError(f"unsupported package entry: {path}")
    return files


def read_metadata(path: Path) -> str:
    with path.open("rb") as stream:
        data = stream.read(MAX_PACKAGE_METADATA_BYTES + 1)
    if len(data) > MAX_PACKAGE_METADATA_BYTES:
        raise VerificationError(f"package metadata exceeds the verification bound: {path.name}")
    return data.decode("utf-8")


def parse_checksums(path: Path) -> dict[str, str]:
    entries: dict[str, str] = {}
    try:
        lines = read_metadata(path).splitlines()
    except (OSError, UnicodeError) as error:
        raise VerificationError(f"cannot read SHA256SUMS: {error}") from error
    if not lines:
        raise VerificationError("SHA256SUMS is empty")
    for number, line in enumerate(lines, 1):
        match = CHECKSUM_RE.fullmatch(line)
        if not match:
            raise VerificationError(f"malformed SHA256SUMS line {number}")
        digest, value = match.groups()
        relative = checked_relative_path(value).as_posix()
        if relative == "SHA256SUMS":
            raise VerificationError("SHA256SUMS cannot checksum itself")
        if relative in entries:
            raise VerificationError(f"duplicate checksum entry: {relative}")
        entries[relative] = digest
    return entries


def verify_directory(root: Path) -> dict:
    if not stat.S_ISDIR(entry_stat(root).st_mode):
        raise VerificationError(f"package directory does not exist: {root}")
    root = root.resolve()
    actual_files = regular_files(root)
    checksum_path = root / "SHA256SUMS"
    manifest_path = root / "release-manifest.json"
    if not {checksum_path.name, manifest_path.name} <= actual_files:
        raise VerificationError("package requires SHA256SUMS and release-manifest.json")

    entries = parse_checksums(checksum_path)
    expected_files = set(entries) | {"SHA256SUMS"}
    missing = sorted(expected_files - actual_files)
    extra = sorted(actual_files - expected_files)
    if missing:
        raise VerificationError(f"missing package files: {', '.join(missing)}")
    if extra:
        raise VerificationError(f"unlisted package files: {', '.join(extra)}")

    for relative, expected in sorted(entries.items()):
        actual = sha256_file(root / checked_relative_path(relative))
        if actual != expected:
            raise VerificationError(
                f"SHA-256 mismatch for {relative}: expected {expected}, observed {actual}"
            )

    try:
        manifest = json.loads(
            read_metadata(manifest_path), object_pairs_hook=unique_json_object
        )
    except (OSError, ValueError, RecursionError) as error:
        raise VerificationError(f"invalid release-manifest.json: {error}") from error

    if not isinstance(manifest, dict):
        raise VerificationError("release manifest must be an object")
    if type(manifest.get("manifest_version")) is not int or manifest["manifest_version"] != 2:
        raise VerificationError("unsupported release manifest version")
    for field in ("release", "source", "build", "signing"):
        if not isinstance(manifest.get(field), dict):
            raise VerificationError(f"manifest {field} must be an object")
    release_id = manifest["release"].get("id")
    if not isinstance(release_id, str) or not re.fullmatch(r"[A-Za-z0-9._-]+", release_id):
        raise VerificationError("manifest release id is invalid")
    target = manifest["build"].get("target")
    if not isinstance(target, str) or not target:
        raise VerificationError("manifest build target must be a nonempty string")
    source = manifest["source"]
    if not isinstance(source.get("commit"), str) or not HEX40_RE.fullmatch(source["commit"]):
        raise VerificationError("manifest source commit is not a full Git object ID")
    if not isinstance(source.get("tree"), str) or not HEX40_RE.fullmatch(source["tree"]):
        raise VerificationError("manifest source tree is not a full Git object ID")
    if source.get("status") != "clean":
        raise VerificationError("release manifest does not describe a clean source tree")
    if manifest["signing"].get("status") != "unsigned":
        raise VerificationError("this verifier only accepts the declared unsigned RC layout")

    declared = manifest.get("files")
    if not isinstance(declared, list):
        raise VerificationError("manifest files must be an array")
    declared_map: dict[str, dict] = {}
    for item in declared:
        if not isinstance(item, dict):
            raise VerificationError("manifest file entry must be an object")
        if not isinstance(item.get("path"), str):
            raise VerificationError("manifest file path must be a string")
        relative = checked_relative_path(item["path"]).as_posix()
        digest = str(item.get("sha256", ""))
        if relative in declared_map:
            raise VerificationError(f"duplicate manifest file entry: {relative}")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise VerificationError(f"invalid manifest SHA-256 for {relative}")
        if type(item.get("size")) is not int or item["size"] < 0:
            raise VerificationError(f"invalid manifest size for {relative}")
        if item.get("mode") not in ("0644", "0755"):
            raise VerificationError(f"invalid manifest mode for {relative}")
        declared_map[relative] = item

    manifest_payload = set(entries) - {"release-manifest.json"}
    if set(declared_map) != manifest_payload:
        missing_manifest = sorted(manifest_payload - set(declared_map))
        extra_manifest = sorted(set(declared_map) - manifest_payload)
        raise VerificationError(
            "manifest inventory differs from SHA256SUMS"
            f"; missing={missing_manifest}; extra={extra_manifest}"
        )
    for relative, item in declared_map.items():
        path = root / checked_relative_path(relative)
        if entries[relative] != item["sha256"]:
            raise VerificationError(f"manifest/checksum disagreement for {relative}")
        if path.stat().st_size != item["size"]:
            raise VerificationError(f"manifest size disagreement for {relative}")
        if os.name != "nt":
            observed_mode = stat.S_IMODE(path.stat().st_mode)
            if observed_mode != int(item["mode"], 8):
                raise VerificationError(f"manifest mode disagreement for {relative}")

    required = {
        "bin/gensye-node",
        "bin/gensye-cli",
        "bin/gensye-solo-miner",
        "metadata/Cargo.lock",
        "metadata/miner-Cargo.lock",
        "metadata/rust-toolchain.toml",
    }
    if "windows" in target:
        required = {f"{value}.exe" if value.startswith("bin/") else value for value in required}
    absent = sorted(required - actual_files)
    if absent:
        raise VerificationError(f"required release payload is absent: {', '.join(absent)}")
    return manifest


def read_archive_chunk(stream: gzip.GzipFile, length: int) -> bytes:
    data = stream.read(length)
    if stream.tell() > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
        raise VerificationError("release archive uncompressed size exceeds the verification bound")
    return data


def copy_archive_payload(stream: gzip.GzipFile, length: int, output: BinaryIO | None = None) -> None:
    while length:
        chunk = read_archive_chunk(stream, min(length, ARCHIVE_READ_CHUNK_BYTES))
        if not chunk:
            raise VerificationError("truncated release archive member")
        if output is not None:
            output.write(chunk)
        length -= len(chunk)


def archive_inventory(stream: gzip.GzipFile) -> tuple[str, set[str], list[tuple[str, tarfile.TarInfo]]]:
    # The packager emits plain regular-file and directory headers. Decode each
    # fixed-size header directly so tar extension metadata cannot allocate by
    # its declared size or reinterpret a path before the policy checks run.
    block_size = tarfile.BLOCKSIZE
    zero_block = bytes(block_size)
    roots: set[str] = set()
    names: dict[tuple[str, str], tuple[str, bool]] = {}
    explicit: set[str] = set()
    directories: set[str] = set()
    files: list[tuple[str, tarfile.TarInfo]] = []
    while (header := read_archive_chunk(stream, block_size)) != zero_block:
        if len(explicit) >= MAX_ARCHIVE_MEMBERS:
            raise VerificationError("release archive member count exceeds the verification bound")
        member = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
        if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
            raise VerificationError(f"unsupported archive member: {member.name}")
        is_directory = member.isdir()
        if member.linkname or member.size < 0 or (is_directory and member.size != 0):
            raise VerificationError(f"invalid archive metadata: {member.name}")
        if member.size > MAX_ARCHIVE_MEMBER_BYTES:
            raise VerificationError(f"release archive member exceeds the verification bound: {member.name}")
        if member.mode not in ((0o755,) if is_directory else (0o644, 0o755)):
            raise VerificationError(f"unsupported archive mode for {member.name}: {member.mode:o}")
        if is_directory and header[:100].partition(b"\0")[0].endswith(b"//"):
            raise VerificationError(f"unsafe archive path: {member.name!r}")
        name = member.name
        try:
            checked_relative_path(name)
        except VerificationError as error:
            raise VerificationError(f"unsafe archive path: {member.name!r}") from error
        if name in explicit:
            raise VerificationError(f"duplicate archive destination: {name}")
        explicit.add(name)
        parts = name.split("/")
        if len(parts) == 1 and not is_directory:
            raise VerificationError("archive root must be a directory")
        roots.add(parts[0])
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            register_path(parent, True, names)
            directories.add(parent)
        register_path(name, is_directory, names)
        if is_directory:
            directories.add(name)
        else:
            member.offset_data = stream.tell()
            files.append((name, member))
            copy_archive_payload(stream, member.size)
            padding = -member.size % block_size
            if read_archive_chunk(stream, padding) != bytes(padding):
                raise VerificationError("invalid release archive member padding")
        if len(directories) + len(files) > MAX_ARCHIVE_MEMBERS:
            raise VerificationError("release archive member count exceeds the verification bound")
    if read_archive_chunk(stream, block_size) != zero_block:
        raise VerificationError("release archive is missing its end marker")
    while chunk := read_archive_chunk(stream, ARCHIVE_READ_CHUNK_BYTES):
        if chunk.strip(b"\0"):
            raise VerificationError("unexpected data after the release archive end marker")
    if len(roots) != 1:
        raise VerificationError("archive must contain exactly one top-level directory")
    return next(iter(roots)), directories, files


def safe_extract(archive: Path, destination: Path, *, expected_sha256: str | None = None) -> Path:
    # All callers own an empty private destination. Snapshot the bounded input
    # through one open handle so the validated layout and extracted bytes match.
    try:
        if not stat.S_ISDIR(entry_stat(destination).st_mode) or any(destination.iterdir()):
            raise VerificationError("package extraction requires an empty private destination")
        with (
            archive.open("rb") as source,
            tempfile.TemporaryFile(dir=destination) as snapshot,
        ):
            compressed_size = 0
            digest = hashlib.sha256()
            while chunk := source.read(ARCHIVE_READ_CHUNK_BYTES):
                compressed_size += len(chunk)
                if compressed_size > MAX_ARCHIVE_COMPRESSED_BYTES:
                    raise VerificationError("release archive compressed size exceeds the verification bound")
                if expected_sha256 is not None:
                    digest.update(chunk)
                snapshot.write(chunk)
            if expected_sha256 is not None and digest.hexdigest() != expected_sha256:
                raise VerificationError("release archive differs from the expected SHA-256")
            snapshot.seek(0)
            with gzip.GzipFile(fileobj=snapshot) as stream:
                root, directories, files = archive_inventory(stream)
                stream.rewind()
                with tempfile.TemporaryDirectory(prefix="gensye-extract-", dir=destination) as staging:
                    stage = Path(staging)
                    for directory in sorted(directories, key=lambda name: (name.count("/"), name)):
                        # Exclusive creation also fails on filesystem-specific aliases.
                        (stage / checked_relative_path(directory)).mkdir(mode=0o755)
                    for name, member in files:
                        path = stage / checked_relative_path(name)
                        stream.seek(member.offset_data)
                        with path.open("xb") as output:
                            copy_archive_payload(stream, member.size, output)
                        path.chmod(member.mode)
                    return (stage / root).rename(destination / root)
    except (OSError, EOFError, UnicodeError, zlib.error, tarfile.TarError) as error:
        raise VerificationError(f"cannot extract release archive: {error}") from error


def verify_package(path: Path) -> dict:
    if path.is_dir():
        return verify_directory(path)
    if not path.is_file():
        raise VerificationError(f"package does not exist: {path}")
    with tempfile.TemporaryDirectory(prefix="gensye-verify-") as temporary:
        root = safe_extract(path, Path(temporary))
        return verify_directory(root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="package directory or .tar.gz archive")
    args = parser.parse_args()
    try:
        manifest = verify_package(args.package)
    except (OSError, VerificationError) as error:
        print(f"VERIFY FAILED: {error}")
        return 1
    print(
        "VERIFY OK"
        f" release_id={manifest['release']['id']}"
        f" commit={manifest['source']['commit']}"
        f" tree={manifest['source']['tree']}"
        f" files={len(manifest['files'])}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
