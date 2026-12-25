# Reviewed official compiler pin policy (no enrolled compilers yet)

A self-supplied compiler binary checksum is not sufficient authority for the
AttoXP guest-to-ABI bridge. Both production bridge entrypoints must now match
the *exact* SHA-256 + compiler source commit + compiler source Git tree to an
entry in committed ci/approved-compilers.tsv. All pins must be independently
reviewed. The default committed pin list intentionally contains no candidates.

A reviewer must independently establish compiler artifact provenance and
approvals before enrolling a candidate. A binary pin alone is not proof of a
reproducible build, source authenticity, code signing, or real AttoLang guest
execution. A pinned compiler must still compile a real .atto guest, execute the
linked native ABI and emit a separate exact-head receipt. This policy does not
replace runtime isolation or prevent all time-of-check/time-of-use races; use a
single-tenant protected tool directory and immutable runtime artifact.

Source-level mutation tests kill the deleted-allowlist-check mutant. The
workflow reports POLICY_ONLY and ATTO_GUEST=NOT_EXECUTED. This change does not
mirror private compiler source across organizations or modify other agents'
ongoing PRs.

## Eliminate checked-path replacement before compiler execution

A hash check followed by a separate pathname execution leaves a TOCTOU
window. Both official compiler bridge scripts now invoke
`ci/sealed_compiler_launcher.py` instead of executing the separately
checked pathname. The launcher stages the approved, byte-exact **ELF**
into a Linux `memfd`, checks the compiler source pin and staged SHA-256,
seals writes/growth/shrink and executes **the same sealed descriptor**.

Dedicated hosted tests compile a disposable stand-in C ELF, stage and
seal it, swap the original pathname for a different executable, and verify
the **sealed original** returns the expected exit status. The fake ELF is
not enrolled in the committed production pin manifest, and the tests do not
claim AttoLang guest or ABI execution.

The compiler and its shared libraries remain subject to system/runtime
loader and filesystem authority, so deployment must isolate the runner,
toolchain libraries and source checkout. This enhancement closes the binary
path replacement window, not the full compiler supply-chain problem.

## Compiler environment injection and loader control

The fd-execution launcher previously copied the caller's complete environment
into the compiler process. A malicious `LD_PRELOAD`, `LD_AUDIT`,
`LD_LIBRARY_PATH`, `GCC_EXEC_PREFIX`, `COMPILER_PATH`, or
`CPATH` could change its runtime behavior even when the compiler's own ELF
bytes were sealed. The launcher now passes only fixed locale, timezone,
PATH, and nonwritable HOME values. All caller-provided environment variables
are absent from the child. Host-native tests execute a real C ELF with
adversarial loader/driver variables set and require them to be absent in the
child. The real environment guard is also source-mutated to a fail-open
pass-through, and the mutation must be caught. This is a local environment
isolation gate, not an attestation of dynamic library bytes, OS sandboxing,
or of an official AttoLang compiler/guest.
