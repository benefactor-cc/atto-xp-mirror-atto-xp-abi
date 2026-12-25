#!/usr/bin/env python3
"""Launch reviewed official ELF compiler from a sealed executable snapshot.

A verified pathname can be replaced between SHA verification and exec.
Never execute that pathname: copy the byte-exact reviewed ELF into a Linux
memfd, seal it, and execute that same descriptor. This is policy and
runtime isolation, not a proof of compiler source/reproducible provenance.
"""
import fcntl
import hashlib
import os
import stat
import sys

import verify_approved_compiler as pins

MAX_SIZE = 1024 * 1024 * 1024

def stage_compiler(binary, digest, commit, tree, pin_path=pins.PINS):
    # Retain the original reviewed policy and its independent hostile tests.
    pins.authorize(binary, digest, commit, tree, pin_path)
    if (not hasattr(os, "memfd_create") or not hasattr(os, "MFD_ALLOW_SEALING")
            or os.execve not in os.supports_fd):
        pins.reject("Linux sealed descriptor execution is unavailable")
    src = -1
    sealed = -1
    try:
        src = os.open(binary, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
        st = os.fstat(src)
        if (not stat.S_ISREG(st.st_mode) or st.st_size < 4 or
                st.st_size > MAX_SIZE or (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH))):
            pins.reject("insecure or malformed compiler source")
        sealed = os.memfd_create("attoxp-approved-llvmc",
            os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        digestor = hashlib.sha256()
        size = 0
        magic = b""
        while True:
            chunk = os.read(src, 1024 * 1024)
            if not chunk:
                break
            if not magic:
                magic = chunk[:4]
            size += len(chunk)
            if size > MAX_SIZE:
                pins.reject("compiler exceeds staging quota")
            digestor.update(chunk)
            offset = 0
            while offset < len(chunk):
                written = os.write(sealed, chunk[offset:])
                if written <= 0:
                    pins.reject("staged compiler short write")
                offset += written
        end = os.fstat(src)
        if ((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns) !=
                (end.st_dev, end.st_ino, end.st_size, end.st_mtime_ns, end.st_ctime_ns)):
            pins.reject("compiler source changed during sealed staging")
        if size != st.st_size or digestor.hexdigest() != digest:
            pins.reject("staged compiler digest mismatch")
        if magic != b"\x7fELF":
            pins.reject("approved compiler is not a native ELF executable")
        # The policy was read before staging; recheck the reviewed pin as the
        # last authority gate, rather than trusting a mutable caller checksum.
        if (commit, tree, digest) not in pins.read_pins(pin_path):
            pins.reject("reviewed compiler pin revoked during staging")
        os.fchmod(sealed, 0o500)
        seals = (fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK |
                 fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, seals)
        if fcntl.fcntl(sealed, fcntl.F_GET_SEALS) & seals != seals:
            pins.reject("compiler memfd not fully sealed")
        os.lseek(sealed, 0, os.SEEK_SET)
        return sealed
    except (OSError, ValueError) as exc:
        pins.reject("could not seal reviewed compiler: " + str(exc))
    finally:
        if src >= 0:
            os.close(src)
        if sealed >= 0 and sys.exc_info()[0] is not None:
            os.close(sealed)

# Dynamic loader / compiler driver variables are not inherited from the caller.
# This does not authenticate shared libraries; it removes injection authority
# from LD_PRELOAD, LD_AUDIT, LD_LIBRARY_PATH, CPATH, GCC_EXEC_PREFIX and peers.
def clean_compiler_env():
    return {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
        "TZ": "UTC",
        "HOME": "/nonexistent",
    }

def exec_staged_compiler(fd, binary, guest):
    # Calls the same sealed fd staged by stage_compiler, not the original path.
    os.execve(fd, [binary, guest], clean_compiler_env())

def main(argv):
    if len(argv) != 6:
        print("usage: sealed_compiler_launcher.py ABS_ELF SHA256 COMMIT TREE GUEST", file=sys.stderr)
        return 2
    binary, digest, commit, tree, guest = argv[1:]
    try:
        fd = stage_compiler(binary, digest, commit, tree)
        # fexecve on a sealed FD preserves the bytes authenticated above,
        # regardless of a subsequent pathname rename or replacement.
        exec_staged_compiler(fd, binary, guest)
    except (pins.AdmissionError, OSError) as exc:
        print("ATTOXP_SEALED_COMPILER_DENIED: " + str(exc), file=sys.stderr)
        return 3

if __name__ == "__main__":
    sys.exit(main(sys.argv))
