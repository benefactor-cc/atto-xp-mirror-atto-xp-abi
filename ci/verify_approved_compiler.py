#!/usr/bin/env python3
"""Repo-reviewed compiler pin admission; never proof of compiled guest execution."""
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

HEADER = "# AttoXP reviewed LLVM compiler pins v1"
PINS = Path(__file__).resolve().parent / "approved-compilers.tsv"
R40 = re.compile(r"[a-f0-9]{40}\Z")
R64 = re.compile(r"[a-f0-9]{64}\Z")
class AdmissionError(Exception):
    pass

def reject(reason):
    raise AdmissionError(reason)

def read_pins(path):
    p = Path(path)
    if p.is_symlink() or not p.is_file():
        reject("pin file missing or symlink")
    raw = p.read_bytes()
    if not raw or len(raw) > 16384:
        reject("pin file over budget")
    try:
        contents = raw.decode("ascii")
    except UnicodeError:
        reject("pin file not ASCII")
    lines = contents.splitlines()
    if not lines or lines[0] != HEADER or not contents.endswith("\n"):
        reject("pin file header or line ending invalid")
    if len(lines) > 17:
        reject("too many pins")
    seen = set()
    for line in lines[1:]:
        cols = line.split("\t")
        if (len(cols) != 4 or cols[0] != "llvm" or
            not R40.fullmatch(cols[1]) or not R40.fullmatch(cols[2]) or
            not R64.fullmatch(cols[3])):
            reject("noncanonical compiler pin")
        identity = tuple(cols[1:])
        if identity in seen:
            reject("duplicate compiler pin")
        seen.add(identity)
    return seen

def authorize(binary, digest, commit, tree, pin_path=PINS):
    if not isinstance(binary, str) or not os.path.isabs(binary):
        reject("absolute compiler binary required")
    if not isinstance(digest, str) or not R64.fullmatch(digest):
        reject("invalid claimed digest")
    if not isinstance(commit, str) or not R40.fullmatch(commit):
        reject("invalid source commit")
    if not isinstance(tree, str) or not R40.fullmatch(tree):
        reject("invalid source tree")
    path = Path(binary)
    if path.is_symlink() or not path.is_file():
        reject("compiler must be a regular non-symlink file")
    info = path.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_size == 0 or
        info.st_size > 1024 * 1024 * 1024 or
        not os.access(path, os.X_OK) or info.st_mode & stat.S_IWOTH):
        reject("invalid or world-writable compiler binary")
    try:
        fd = os.open(binary, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            opened = os.fstat(f.fileno())
            if (opened.st_dev, opened.st_ino, opened.st_size) != (
                    info.st_dev, info.st_ino, info.st_size):
                reject("compiler identity changed while opening")
            hash_value = hashlib.sha256()
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                hash_value.update(chunk)
            closed = os.fstat(f.fileno())
            if (closed.st_size, closed.st_mtime_ns, closed.st_ctime_ns) != (
                    opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns):
                reject("compiler changed during hashing")
    except OSError:
        reject("compiler file descriptor could not be checked")
    if hash_value.hexdigest() != digest:
        reject("compiler binary checksum mismatch")
    pins = read_pins(pin_path)
    identity = (commit, tree, digest)
    if identity not in pins:
        reject("compiler not in reviewed source-controlled allowlist")
    return "PIN_ONLY_NOT_PROVENANCE_OR_GUEST_EXECUTION"

if __name__ == "__main__":
    try:
        if len(sys.argv) != 5:
            reject("usage: ABS_BINARY SHA256 SOURCE_COMMIT SOURCE_TREE")
        result = authorize(*sys.argv[1:])
    except (AdmissionError, TypeError) as exc:
        print("ATTOXP_COMPILER_DENIED: " + str(exc), file=sys.stderr)
        sys.exit(3)
    print("ATTOXP_COMPILER_ADMISSION=" + result)
