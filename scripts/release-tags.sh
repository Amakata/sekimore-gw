#!/usr/bin/env sh
# Which floating tags a release takes, decided by comparing versions (#325).
#
#   git ls-remote --tags --refs origin 'v*' | scripts/release-tags.sh 0.2.87
#       the floating tags 0.2.87 takes, on one line: some of `0.2 0 latest`, or nothing
#   gh release list … --json tagName --jq '.[].tagName' | scripts/release-tags.sh --newest
#       the newest release among them, without the `v`
#
# A release takes `X.Y` when no X.Y.* release is newer, `X` when no X.* release is newer, and
# `latest` when no release at all is newer. So a 0.2.x cut after 0.3.0 takes `0.2` and nothing
# else, and `latest`, `0` and GitHub's latest Release stay on 0.3. A prerelease (`0.3.0-alpha.1`)
# takes none of them, and it never counts as newer than a release.
#
# Standard input: the versions released so far, one per line, as `0.2.86`, `v0.2.86`,
# `refs/tags/v0.2.86` or a `git ls-remote` line (the last field is read). Prereleases and
# anything else that is not X.Y.Z are skipped. The version asked about counts as released too,
# so a re-run for the newest release takes its tags again. Empty input is refused rather than read
# as "nothing released yet": a failed `git ls-remote` must not hand a 0.2.x `latest`.
set -eu

die() { echo "release-tags: $*" >&2; exit 2; }

stable='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

# stdin -> the X.Y.Z releases, one per line
releases() {
  awk '{ print $NF }' | sed -e 's|^refs/tags/||' -e 's|^v||' | grep -E "$stable" || true
}

# stdin (X.Y.Z lines) -> the newest of them
newest() { sort -t. -k1,1n -k2,2n -k3,3n | tail -n 1; }

[ $# -eq 1 ] || die "usage: release-tags.sh X.Y.Z | --newest  (the releases on standard input)"

if [ "$1" = --newest ]; then
  releases | newest
  exit 0
fi

version=${1#v}
case "$version" in
  *-*)
    # a prerelease: its own version tag only. Its core must still be a version.
    printf '%s\n' "${version%%-*}" | grep -Eq "$stable" || die "'$1' is not X.Y.Z or X.Y.Z-pre"
    # Read the releases to their end although nothing here needs them: leaving them unread ends
    # the writer with SIGPIPE, and under `set -o pipefail` that fails the workflow step (it did,
    # for v0.3.0-alpha.10).
    cat >/dev/null
    echo
    exit 0
    ;;
esac
printf '%s\n' "$version" | grep -Eq "$stable" || die "'$1' is not X.Y.Z or X.Y.Z-pre"

input=$(cat)
[ -n "$(printf '%s' "$input" | tr -d '[:space:]')" ] || die "no releases on standard input; refusing to decide"
all=$( { printf '%s\n' "$input" | releases; echo "$version"; } )
major=${version%%.*}
minor=${version%.*}
tags=
# each floating tag in turn, with the releases it ranges over
for pair in "$minor:$minor." "$major:$major." "latest:"; do
  tag=${pair%%:*}; prefix=${pair#*:}
  top=$(printf '%s\n' "$all" | while read -r v; do case "$v" in "$prefix"*) echo "$v" ;; esac; done | newest)
  [ "$top" = "$version" ] && tags="$tags $tag"
done
echo "${tags# }"
