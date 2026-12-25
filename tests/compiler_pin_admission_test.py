#!/usr/bin/env python3
"""Policy-only tests, not compiler execution or source attestation."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

SRC = Path(__file__).resolve().parents[1] / "ci" / "verify_approved_compiler.py"
spec = importlib.util.spec_from_file_location("pin_gate", SRC)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.binary = self.root / "fake-compiler"
        self.binary.write_bytes(b"#!/bin/sh\nexit 8\n")
        self.binary.chmod(0o700)
        self.digest = hashlib.sha256(self.binary.read_bytes()).hexdigest()
        self.commit, self.tree = "a" * 40, "b" * 40
        self.pinfile = self.root / "pins"
        self.enroll([])

    def enroll(self, records):
        self.pinfile.write_text(gate.HEADER + "\n" + "".join(records))

    def entry(self):
        return f"llvm\t{self.commit}\t{self.tree}\t{self.digest}\n"

    def authorize(self, binary=None, digest=None, commit=None, tree=None, pinfile=None):
        return gate.authorize(
            str(self.binary) if binary is None else binary,
            self.digest if digest is None else digest,
            self.commit if commit is None else commit,
            self.tree if tree is None else tree,
            self.pinfile if pinfile is None else pinfile,
        )

    def test_no_enrollment_rejects_self_attested_fake(self):
        with self.assertRaisesRegex(gate.AdmissionError, "not in reviewed"):
            self.authorize()
        with self.assertRaisesRegex(gate.AdmissionError, "not in reviewed"):
            gate.authorize(str(self.binary), self.digest, self.commit, self.tree)

    def test_reviewed_exact_tuple_only_policy_match(self):
        self.enroll([self.entry()])
        self.assertEqual(self.authorize(), "PIN_ONLY_NOT_PROVENANCE_OR_GUEST_EXECUTION")

    def test_wrong_digest_and_replaced_bytes_rejected(self):
        self.enroll([self.entry()])
        with self.assertRaisesRegex(gate.AdmissionError, "checksum mismatch"):
            self.authorize(digest="f" * 64)
        self.binary.write_bytes(b"#!/bin/sh\nexit 9\n")
        with self.assertRaisesRegex(gate.AdmissionError, "checksum mismatch"):
            self.authorize()

    def test_wrong_source_identity_rejected(self):
        self.enroll([self.entry()])
        for c, t in (("c" * 40, self.tree), (self.commit, "c" * 40)):
            with self.assertRaisesRegex(gate.AdmissionError, "not in reviewed"):
                self.authorize(commit=c, tree=t)

    def test_noncanonical_identity_and_relative_path_rejected(self):
        self.enroll([self.entry()])
        for kw in ({"digest": self.digest.upper()}, {"tree": "G" * 40},
                   {"commit": ""}, {"binary": "./fake-compiler"}):
            with self.assertRaises(gate.AdmissionError):
                self.authorize(**kw)

    def test_symlinked_binary_or_policy_denied(self):
        self.enroll([self.entry()])
        link = self.root / "binary-link"
        link.symlink_to(self.binary)
        with self.assertRaises(gate.AdmissionError):
            self.authorize(binary=str(link))
        self.pinfile.rename(self.root / "actual")
        self.pinfile.symlink_to(self.root / "actual")
        with self.assertRaises(gate.AdmissionError):
            self.authorize()

    def test_world_writable_binary_denied(self):
        self.enroll([self.entry()])
        self.binary.chmod(0o777)
        with self.assertRaisesRegex(gate.AdmissionError, "world-writable"):
            self.authorize()

    def test_duplicate_or_malformed_pins_denied(self):
        for bad in ([self.entry(),self.entry()], ["\n"], ["not-llvm\t" + self.commit +
            "\t" + self.tree + "\t" + self.digest + "\n"],
            ["llvm\t" + self.commit + "\t" + self.tree + "\n"],
            ["llvm\t" + self.commit.upper() + "\t" + self.tree + "\t" + self.digest + "\n"]):
            self.enroll(bad)
            with self.assertRaises(gate.AdmissionError):
                self.authorize()

    def test_missing_policy_denied(self):
        self.pinfile.unlink()
        with self.assertRaises(gate.AdmissionError):
            self.authorize()

if __name__ == "__main__":
    runner = unittest.main(exit=False, verbosity=2)
    if not runner.result.wasSuccessful():
        raise SystemExit(1)
    print("ATTOXP_COMPILER_PIN_POLICY_ONLY_PASS")
