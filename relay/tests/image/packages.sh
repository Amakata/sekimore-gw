#!/usr/bin/env bash
# What the gateway image holds, asked of the image itself (#571): every Debian package the
# Dockerfile names, at the version it names; the CA certificates the relay trusts; and no Python —
# no interpreter, no site-packages, no /app/src. `python` is the stand-in that tells an old `sgw`
# to update (scripts/no-python.sh). Prints the installed size of the packages and the image.
#
#   relay/tests/image/packages.sh IMAGE
#
# Needs Docker; starts one container with the image's own shell and nothing else (no network, no
# privileges). CI runs it on the image preview.yml builds (arm64), base.yml builds (amd64) and the
# release builds (docker-publish.yml, amd64).
set -euo pipefail

IMAGE=${1:?usage: packages.sh IMAGE}
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)

# `    name=version \` lines of the Dockerfile's apt-get installs
mapfile -t want < <(sed -n 's/^[[:space:]]*\([a-z0-9][a-z0-9.+-]*\)=\([^[:space:]\\]*\).*$/\1 \2/p' "$ROOT/Dockerfile")
[ "${#want[@]}" -ge 10 ] || { echo "found ${#want[@]} pinned packages in the Dockerfile; the pattern is wrong" >&2; exit 1; }
names=()
for w in "${want[@]}"; do names+=("${w%% *}"); done

out=$(docker run --rm --network none --entrypoint sh "$IMAGE" -c '
    echo "== versions"
    dpkg-query -W -f "\${Package} \${Version}\n" "$@" 2>&1
    echo "== checks"
    test -s /etc/ssl/certs/ca-certificates.crt && echo "ca-bundle ok"
    test -s /etc/protocols && test -s /etc/services && echo "netbase ok"
    for p in python3 pip pip3 uv; do command -v "$p" >/dev/null 2>&1 && echo "found $p"; done
    ls -d /usr/bin/python3* /usr/local/bin/python3* /usr/local/lib/python3* /usr/lib/python3* /app/src 2>/dev/null | sed "s/^/found /"
    msg=$(python -m src.maint db-stats 2>&1); rc=$?
    echo "python rc=$rc"
    case "$msg" in *"has no Python"*"sgw update"*) echo "python says update" ;; esac
    echo "== sizes"
    dpkg-query -W -f "\${Installed-Size}\n" | awk "{s+=\$1} END {print \"dpkg installed size: \" s \" KiB\"}"
' sh "${names[@]}")
echo "$out"

fail=0
for w in "${want[@]}"; do
    grep -qxF "$w" <<<"$out" || { echo "FAIL: $w is not installed at that version" >&2; fail=1; }
done
for line in "ca-bundle ok" "netbase ok" "python rc=127" "python says update"; do
    grep -qxF "$line" <<<"$out" || { echo "FAIL: expected \"$line\"" >&2; fail=1; }
done
if grep -q '^found ' <<<"$out"; then
    echo "FAIL: Python in the image:" >&2
    grep '^found ' <<<"$out" >&2
    fail=1
fi
echo "image size: $(docker image inspect -f '{{.Size}}' "$IMAGE") bytes"
[ "$fail" = 0 ] && echo "packages.sh: ok"
exit "$fail"
