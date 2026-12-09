#!/bin/sh
# Host test for WebAuthnBinding.c. Usage: test/webauthn_binding/run.sh [path-to-Web3E/src]
# Default Web3E path: the PlatformIO libdeps copy from a previous `pio run`.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
W3E=${1:-$(ls -d "$ROOT"/.pio/libdeps/*/Web3E/src 2>/dev/null | head -1)}
[ -d "$W3E/Trezor" ] || { echo "Web3E sources not found (run pio run once, or pass the path)"; exit 2; }
T=$W3E/Trezor
OUT=${TMPDIR:-/tmp}/test_webauthn_binding
cc -std=c99 -O1 -DWAB_HOST_TEST -I"$ROOT/src" -I"$W3E" -I"$HERE" \
  "$HERE/test_webauthn_binding.c" "$ROOT/src/WebAuthnBinding.c" \
  "$T/sha2.c" "$T/sha3.c" "$T/ecdsa.c" "$T/bignum.c" "$T/nist256p1.c" "$T/secp256k1.c" \
  "$T/memzero.c" "$T/rand.c" "$T/hmac.c" "$T/rfc6979.c" "$T/curves.c" \
  -o "$OUT"
"$OUT"
