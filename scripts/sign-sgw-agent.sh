#!/bin/sh
# #751: sign the sgw-agent the gateway serves, in the image build. Prints the signature in base64.
#
#   sign-sgw-agent.sh <binary> <version> <arch> <private key PEM> <trusted keys file>
#
# The signed text names the version, the arch (Rust's: x86_64, aarch64) and the sha256 of the
# binary; sgw-agent setup builds the same text from /api/agent and checks it against the keys
# compiled into it (relay/src/agent_setup/agent_signing_keys.txt). A signature no key there
# verifies is refused here, since every dev would refuse it.
set -eu
[ $# -eq 5 ] || { echo "usage: $0 <binary> <version> <arch> <key.pem> <keys.txt>" >&2; exit 2; }
bin=$1 version=$2 arch=$3 key=$4 keys=$5
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sha=$(sha256sum "$bin" | cut -d' ' -f1)
printf 'sekimore-gw sgw-agent signature v1\nversion %s\narch %s\nsha256 %s\n' \
  "$version" "$arch" "$sha" > "$tmp/msg"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$tmp/msg" -out "$tmp/sig"
for k in $(grep -v '^[[:space:]]*#' "$keys"); do
  # the raw key behind the fixed SubjectPublicKeyInfo prefix of an Ed25519 key
  { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$k" | base64 -d; } > "$tmp/pub.der"
  if openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey "$tmp/pub.der" \
      -sigfile "$tmp/sig" -in "$tmp/msg" >/dev/null 2>&1; then
    base64 -w0 "$tmp/sig"
    echo
    exit 0
  fi
done
echo "sign-sgw-agent: the signature verifies with no key in $keys; add the signing key's public key there" >&2
exit 1
