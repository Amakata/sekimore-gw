#!/bin/sh
# Sets the relay's own version to 0.0.0 in <dir>/Cargo.toml and <dir>/Cargo.lock, in place, and
# nothing else. The Dockerfile's relay-manifests stage runs it so the layer that compiles the
# dependencies is keyed on the dependencies alone: a release, which changes only that version,
# can then take the layer from the build cache (RELEASING.md). tools/tests/release_cache.rs holds
# what it must do.
#
#   unversion-relay-manifests.sh <dir>
set -eu

dir=${1:?usage: unversion-relay-manifests.sh <dir>}

# Cargo.toml: the `version =` of the [package] table. Cargo.lock: the `version =` right after
# `name = "sekimore-relay"`. Exactly one line in each, or the file is not what this expects.
unversion() {
  awk -v mode="$2" '
    /^\[/ { table = $0 }
    mode == "toml" && table == "[package]" && /^version = / && !done { print "version = \"0.0.0\""; done = 1; next }
    mode == "lock" && after_name && /^version = / { print "version = \"0.0.0\""; done = 1; after_name = 0; next }
    { after_name = (mode == "lock" && $0 == "name = \"sekimore-relay\"") }
    { print }
    END { if (done != 1) exit 3 }
  ' "$1" > "$1.tmp" || { rm -f "$1.tmp"; echo "$1: no version of sekimore-relay to unset" >&2; exit 1; }
  mv "$1.tmp" "$1"
}

unversion "$dir/Cargo.toml" toml
unversion "$dir/Cargo.lock" lock
