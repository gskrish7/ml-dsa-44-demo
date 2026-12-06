#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
build="${root}/build"
work="${root}/test/work"
cmake -S "$root" -B "$build"
cmake --build "$build" --target clean
cmake --build "$build" --parallel "${BUILD_JOBS:-2}"
rm -rf "$work"
mkdir -p "$work"
fail() { printf 'FAIL: %s\n' "$1" >&2; exit 1; }
pass() { printf 'PASS: %s\n' "$1"; }

"$build/keygen" >/dev/null || fail 'primary key generation'
cp "$root/keys/public_key.bin" "$work/public_key.bin"
python3 -c 'import pathlib; pathlib.Path("'"$work"'/payload.bin").write_bytes(bytes([0,1,2,0,255,65]))'
"$build/sign_payload" "$root/keys/private_key.pem" "$work/payload.bin" "$work/signature.bin" >/dev/null || fail 'signing binary payload'
"$build/verify_payload" "$work/public_key.bin" "$work/signature.bin" "$work/payload.bin" >/dev/null || fail 'valid signature'
pass 'valid signature'

cp "$work/payload.bin" "$work/modified.bin"
python3 -c 'import pathlib; p=pathlib.Path("'"$work"'/modified.bin"); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(b)'
if "$build/verify_payload" "$work/public_key.bin" "$work/signature.bin" "$work/modified.bin" >/dev/null 2>&1; then fail 'modified payload accepted'; fi
pass 'modified payload rejected'

mkdir -p "$work/other"
(cd "$work/other" && "$build/keygen" >/dev/null)
if "$build/verify_payload" "$work/other/keys/public_key.bin" "$work/signature.bin" "$work/payload.bin" >/dev/null 2>&1; then fail 'incorrect public key accepted'; fi
pass 'incorrect public key rejected'

cp "$work/signature.bin" "$work/modified_signature.bin"
python3 -c 'import pathlib; p=pathlib.Path("'"$work"'/modified_signature.bin"); b=bytearray(p.read_bytes()); b[0]^=1; p.write_bytes(b)'
if "$build/verify_payload" "$work/public_key.bin" "$work/modified_signature.bin" "$work/payload.bin" >/dev/null 2>&1; then fail 'modified signature accepted'; fi
pass 'modified signature rejected'

: > "$work/empty.bin"
"$build/sign_payload" "$root/keys/private_key.pem" "$work/empty.bin" "$work/empty.sig" >/dev/null || fail 'empty payload signing'
"$build/verify_payload" "$work/public_key.bin" "$work/empty.sig" "$work/empty.bin" >/dev/null || fail 'empty payload verification'
pass 'empty payload'
