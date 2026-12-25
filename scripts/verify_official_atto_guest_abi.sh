#!/usr/bin/env bash
set -euo pipefail
# REAL official-compiler pathway. This script intentionally refuses to run
# on an ordinary hosted runner lacking an approved production compiler.
: "${ATTO_APPROVED_COMPILER_PATH:?approved compiler path required}"
: "${ATTO_APPROVED_COMPILER_SHA256:?approved binary SHA-256 required}"
: "${ATTO_APPROVED_GUEST_HEAD:?exact AttoXP guest source HEAD required}"
: "${ATTO_APPROVED_GUEST_TREE:?exact AttoXP guest tree required}"
test "$(uname -s)" = Linux
[[ "$ATTO_APPROVED_COMPILER_PATH" = /* &&
   -f "$ATTO_APPROVED_COMPILER_PATH" &&
   -x "$ATTO_APPROVED_COMPILER_PATH" &&
   ! -L "$ATTO_APPROVED_COMPILER_PATH" ]]
[[ "$ATTO_APPROVED_COMPILER_SHA256" =~ ^[a-f0-9]{64}$ ]]
[[ "$ATTO_APPROVED_GUEST_HEAD" =~ ^[a-f0-9]{40}$ ]]
[[ "$ATTO_APPROVED_GUEST_TREE" =~ ^[a-f0-9]{40}$ ]]
test "$(git rev-parse HEAD)" = "$ATTO_APPROVED_GUEST_HEAD"
test "$(git rev-parse HEAD^{tree})" = "$ATTO_APPROVED_GUEST_TREE"
observed="$(sha256sum "$ATTO_APPROVED_COMPILER_PATH" | cut -d ' ' -f1)"
test "$observed" = "$ATTO_APPROVED_COMPILER_SHA256"
: "${ATTO_APPROVED_COMPILER_SOURCE_COMMIT:?reviewed compiler source commit required}"
: "${ATTO_APPROVED_COMPILER_SOURCE_TREE:?reviewed compiler source tree required}"
python3 ci/verify_approved_compiler.py \
  "$ATTO_APPROVED_COMPILER_PATH" "$ATTO_APPROVED_COMPILER_SHA256" \
  "$ATTO_APPROVED_COMPILER_SOURCE_COMMIT" "$ATTO_APPROVED_COMPILER_SOURCE_TREE"
# No source crossing organization boundaries. All AttoXP source remains in
# this repository; the operator must provision the compiler independently.
make lib
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
python3 ci/sealed_compiler_launcher.py \
  "$ATTO_APPROVED_COMPILER_PATH" "$ATTO_APPROVED_COMPILER_SHA256" \
  "$ATTO_APPROVED_COMPILER_SOURCE_COMMIT" "$ATTO_APPROVED_COMPILER_SOURCE_TREE" \
  fixtures/guest_counter_42.atto >"$tmp/guest.ll" 2>"$tmp/compiler.stderr"
test -s "$tmp/guest.ll"
test ! -s "$tmp/compiler.stderr"
clang -Werror -Wno-override-module -x ir -c "$tmp/guest.ll" -o "$tmp/raw.o"
objcopy --redefine-sym main=axp_guest_main "$tmp/raw.o" "$tmp/guest.o"
nm -g "$tmp/guest.o" | grep -Eq ' T axp_guest_main$'
cc -std=c11 -O1 -Wall -Wextra -Werror -pedantic -pthread \
  native/guest_scalar_bridge.c "$tmp/guest.o" .build/libattoxp_counter.a \
  -o "$tmp/guest-executable"
set +e
"$tmp/guest-executable" >"$tmp/stdout" 2>"$tmp/stderr"
exit_code=$?
set -e
test "$exit_code" -eq 42
test ! -s "$tmp/stdout"
test ! -s "$tmp/stderr"
printf 'ATTO_OFFICIAL_LLVM_GUEST_ABI_LINK_PASS=42\n'
printf 'COMPILER_SHA256=%s\n' "$observed"
sha256sum "$tmp/guest.o" "$tmp/guest-executable"
