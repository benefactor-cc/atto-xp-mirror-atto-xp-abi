#!/usr/bin/env bash
# Compile real AttoLang guest and link its scalar value to trusted native C ABI.
# This is not iOS/Android UI, sandbox, or physical-device evidence.
set -euo pipefail
export LC_ALL=C
: "${ATTOXP_ATTO_LLVM_COMPILER:?trusted compiler path required}"
: "${ATTOXP_ATTO_LLVM_SHA256:?approved compiler SHA-256 required}"
: "${ATTOXP_CLANG:?approved clang path required}"
: "${ATTOXP_CLANG_SHA256:?approved clang SHA-256 required}"
: "${ATTOXP_OBJCOPY:?approved objcopy path required}"
: "${ATTOXP_OBJCOPY_SHA256:?approved objcopy SHA-256 required}"
: "${ATTOXP_EXPECTED_HEAD:?exact source head required}"
: "${ATTOXP_EXPECTED_TREE:?exact Git tree required}"
for name in ATTOXP_ATTO_LLVM_COMPILER ATTOXP_CLANG ATTOXP_OBJCOPY; do
  path="${!name}"
  [[ "$path" = /* && -f "$path" && -x "$path" && ! -L "$path" ]] ||
    { printf 'Unapproved tool path: %s\n' "$name" >&2; exit 2; }
done
for name in ATTOXP_ATTO_LLVM_SHA256 ATTOXP_CLANG_SHA256 ATTOXP_OBJCOPY_SHA256; do
  [[ "${!name}" =~ ^[0-9a-f]{64}$ ]] ||
    { printf 'Invalid SHA-256: %s\n' "$name" >&2; exit 2; }
done
[[ "$ATTOXP_EXPECTED_HEAD" =~ ^[0-9a-f]{40}$ &&
   "$ATTOXP_EXPECTED_TREE" =~ ^[0-9a-f]{40}$ ]] ||
   { echo 'Missing immutable source identifiers' >&2; exit 2; }
cd "$(/usr/bin/dirname "$0")/.."
/usr/bin/test "$(/usr/bin/git rev-parse HEAD)" = "$ATTOXP_EXPECTED_HEAD"
/usr/bin/test "$(/usr/bin/git rev-parse 'HEAD^{tree}')" = "$ATTOXP_EXPECTED_TREE"
/usr/bin/git diff --quiet --
/usr/bin/git diff --cached --quiet --
: "${ATTOXP_ATTO_LLVM_SOURCE_COMMIT:?reviewed compiler source commit required}"
: "${ATTOXP_ATTO_LLVM_SOURCE_TREE:?reviewed compiler source tree required}"
python3 ci/verify_approved_compiler.py \
  "$ATTOXP_ATTO_LLVM_COMPILER" "$ATTOXP_ATTO_LLVM_SHA256" \
  "$ATTOXP_ATTO_LLVM_SOURCE_COMMIT" "$ATTOXP_ATTO_LLVM_SOURCE_TREE"
for pair in \
  "ATTOXP_ATTO_LLVM_COMPILER ATTOXP_ATTO_LLVM_SHA256" \
  "ATTOXP_CLANG ATTOXP_CLANG_SHA256" \
  "ATTOXP_OBJCOPY ATTOXP_OBJCOPY_SHA256"; do
  read -r path_var hash_var <<< "$pair"
  printf '%s  %s\n' "${!hash_var}" "${!path_var}" | /usr/bin/sha256sum -c - >&2
done
work="$(/usr/bin/mktemp -d)"
trap '/usr/bin/rm -rf -- "$work"' EXIT
python3 ci/sealed_compiler_launcher.py \
  "$ATTOXP_ATTO_LLVM_COMPILER" "$ATTOXP_ATTO_LLVM_SHA256" \
  "$ATTOXP_ATTO_LLVM_SOURCE_COMMIT" "$ATTOXP_ATTO_LLVM_SOURCE_TREE" \
  tests/atto_guest_value.atto > "$work/guest.ll"
/usr/bin/test -s "$work/guest.ll"
"$ATTOXP_CLANG" -x ir -c "$work/guest.ll" -o "$work/guest.o"
# ELF symbol rename preserves compiler-produced instructions. No generated
# assembly or guest code is invented by the bridge.
"$ATTOXP_OBJCOPY" --redefine-sym main=attoxp_guest_main \
  "$work/guest.o" "$work/renamed.o"
/usr/bin/nm -g "$work/renamed.o" | /usr/bin/grep -Eq ' [TW] attoxp_guest_main$'
"$ATTOXP_CLANG" -std=c11 -O2 -Wall -Wextra -Werror -pedantic -pthread \
  native/counter_engine.c native/atto_guest_value_bridge.c \
  native/atto_guest_driver.c "$work/renamed.o" -o "$work/guest-bridge"
if "$work/guest-bridge" >"$work/guest.stdout" 2>"$work/guest.stderr"; then
  result=0
else
  result=$?
fi
/usr/bin/test "$result" -eq 42
/usr/bin/test ! -s "$work/guest.stdout"
/usr/bin/test ! -s "$work/guest.stderr"
printf 'ATTOXP_ATTO_LLVM_GUEST_TO_NATIVE_ABI=PASS head=%s tree=%s source_sha256=%s\n' \
  "$ATTOXP_EXPECTED_HEAD" "$ATTOXP_EXPECTED_TREE" \
  "$(/usr/bin/sha256sum tests/atto_guest_value.atto | /usr/bin/cut -d' ' -f1)"
