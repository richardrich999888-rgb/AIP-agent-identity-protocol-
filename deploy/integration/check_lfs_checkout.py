"""Refuse reuse of an I0 source checkout containing materialized LFS objects."""
from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from pathlib import Path


def verify(path: Path) -> None:
    # Inspection must never fetch even a promised Git blob or run a smudge filter.
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}

    def git(*args: str, data: bytes | None = None) -> bytes:
        return subprocess.check_output(["git", "-C", str(path), *args], env=env, input=data)

    git_dir = Path(os.fsdecode(git("rev-parse", "--path-format=absolute", "--git-common-dir")).rstrip("\n"))
    cache = git_dir / "lfs" / "objects"

    def raise_io_error(error: OSError) -> None:
        raise error

    if cache.is_symlink():
        raise ValueError("unexpected LFS cache symlink")
    if cache.exists():
        for base, dirs, files in os.walk(cache, onerror=raise_io_error):
            if files or any((Path(base) / child).is_symlink() for child in dirs):
                raise ValueError("checkout contains cached LFS objects")

    configured = os.fsdecode(git("config", "--path", "--default", "", "--get", "lfs.storage")).rstrip("\n")
    tracked = git("ls-tree", "-rz", "--name-only", "HEAD")
    attrs = git("check-attr", "--source=HEAD", "-z", "--stdin", "filter", data=tracked)
    fields = iter(attrs.removesuffix(b"\0").split(b"\0") if attrs else [])
    for raw_name, _, driver in zip(fields, fields, fields, strict=True):
        if driver != b"lfs":
            continue
        name = os.fsdecode(raw_name)
        blob = f"HEAD:{name}"
        # Git LFS treats blobs larger than 1024 bytes as content, never pointers.
        if int(git("cat-file", "-s", blob)) > 1024:
            raise ValueError(f"LFS path {name!r} lacks a pointer at HEAD")
        pointer = git("cat-file", "blob", blob)
        oid = re.search(rb"^oid sha256:([0-9a-f]{64})$", pointer, re.MULTILINE)
        if not pointer.startswith(b"version https://git-lfs.github.com/spec/v1\n") or oid is None:
            raise ValueError(f"LFS path {name!r} lacks a SHA-256 pointer")
        file = path / name
        if not stat.S_ISREG(file.lstat().st_mode) or not file.resolve().is_relative_to(path.resolve()):
            raise ValueError(f"invalid working-tree LFS path {name!r}")
        with file.open("rb") as handle:
            if handle.read(1025) != pointer:
                raise ValueError(f"LFS path {name!r} does not contain its committed pointer")
        if configured:
            # A shared store may contain objects belonging to unrelated projects.
            digest = oid[1].decode("ascii")
            obj = git_dir / configured / "objects" / digest[:2] / digest[2:4] / digest
            if obj.exists() or obj.is_symlink():
                raise ValueError(f"configured LFS store contains the object for {name!r}")


if __name__ == "__main__":
    try:
        verify(Path(sys.argv[1]))
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        sys.exit(f"LFS checkout reuse refused: {exc}; use a fresh destination")
