#!/usr/bin/env sh
# Install `sgw`, the operator's tool for a sekimore-gw project, on this host (macOS or Linux).
#
#   curl -fsSL https://github.com/Amakata/sekimore-gw/releases/latest/download/install.sh | sh
#   curl -fsSL … | sh -s -- --version 0.3.2      a particular release
#   curl -fsSL … | sh -s -- --to DIR             another directory (--dir is the same)
#
# sgw goes to /usr/local/bin, a directory only root can write, outside your home: on Docker
# Desktop a privileged dev container can write your home, and an sgw there could be replaced
# (#800). sudo asks for your password to put it there. Where /usr/local/bin is yours (Homebrew
# on an Intel Mac), sgw goes to /opt/sgw/bin instead, which /etc/paths.d/sgw puts on PATH on
# macOS. A directory named with --to that you can write, or in your home, is used with a
# warning. The archive's sha256 is checked against the one published beside it; nothing else
# is written. Run it again to move to a newer release.
set -eu
# what sudo makes takes this too (it adds sudoers' umask): a 077 of the user's would leave the
# directory, sgw and /etc/paths.d/sgw to root alone
umask 022

# The system's own tools: a directory of the home on PATH is dev's to write (#800). The PATH
# this was started with is read only to say which sgw your shell will run.
ORIG_PATH=${PATH:-}
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

SUDO_BIN=/usr/bin/sudo
ROOT_UID=0
TOP=/
DEFAULT_DIR=/usr/local/bin
FALLBACK_DIR=/opt/sgw/bin
PATHS_D=/etc/paths.d

REPO=${SGW_REPO:-Amakata/sekimore-gw}
BASE=${SGW_RELEASES_URL:-https://github.com/$REPO/releases}
VERSION=""
TO="${SGW_INSTALL_DIR:-}"
ARGS=""
while [ $# -gt 0 ]; do
  case $1 in
    --version) VERSION=$2; ARGS="$ARGS --version $2"; shift ;;
    --to|--dir) TO=$2; ARGS="$ARGS --to $2"; shift ;;
    -h|--help) sed -n '2,14p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true; exit 0 ;;
    *) echo "install-sgw: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done

say() { echo "install-sgw: $*"; }
warn() { echo "install-sgw: WARNING: $*" >&2; }
die() { echo "install-sgw: $*" >&2; exit 1; }

os=$(uname -s); arch=$(uname -m)
case "$os/$arch" in
  Darwin/arm64) target=aarch64-apple-darwin ;;
  Linux/x86_64) target=x86_64-unknown-linux-musl ;;
  Linux/aarch64|Linux/arm64) target=aarch64-unknown-linux-musl ;;
  *) die "no build for $os/$arch (macOS on Apple silicon, Linux x86_64 or arm64)" ;;
esac
asset="sgw-$target.tar.gz"
if [ -n "$VERSION" ]; then url="$BASE/download/v${VERSION#v}/$asset"; else url="$BASE/latest/download/$asset"; fi

ME=$(id -u)
MY_GROUPS=" $(id -G) "

# The physical path of an existing directory.
phys() { (cd "$1" 2>/dev/null && pwd -P); }
# The nearest directory of $1 that exists (itself, or one above).
existing() {
  p=$1
  while [ ! -d "$p" ]; do p=$(dirname "$p"); done
  phys "$p"
}
# Why you (not only root) can change what is in directory $1, or nothing: it is yours, or its
# group's and you are in it, or anyone's.
# shellcheck disable=SC2012 # the mode, owner and group of one directory; its name is not read
yours() {
  read -r m uid gid <<EOF
$(ls -ldn "$1" | awk '{print $1, $3, $4}')
EOF
  if [ "$uid" = "$ME" ] && [ "$ME" != "$ROOT_UID" ]; then echo "$1 is yours"; return; fi
  case $m in ????????w*) echo "$1 is writable by anyone"; return ;; esac
  case $m in ?????w*) case "$MY_GROUPS" in *" $gid "*) echo "$1 is writable by a group you are in"; return ;; esac ;; esac
}
# Whether directory $1 (made if it is not there) and every directory above it are root's
# alone: owned by root, and writable by no one else you could be.
# shellcheck disable=SC2012
root_only() {
  p=$(existing "$1")
  while :; do
    [ "$(ls -ldn "$p" | awk '{print $3}')" = "$ROOT_UID" ] || return 1
    [ -z "$(yours "$p")" ] || return 1
    [ "$p" = "$TOP" ] || [ "$p" = / ] && return 0
    p=$(dirname "$p")
  done
}
# What makes directory $1 reachable from the dev container or replaceable by you, one per line.
exposure() {
  p=$(existing "$1")
  home=$(phys "${HOME:-/nonexistent}" || true)
  if [ -n "$home" ]; then
    case "$p/" in "$home"/*) echo "$1 is inside your home ($home): on Docker Desktop a privileged dev container can write it, and replace sgw there" ;; esac
  fi
  if [ "$os" = Darwin ]; then
    for s in /Volumes /tmp /private/tmp /var/folders /private/var/folders; do
      case "$p/" in "$s"/*) echo "$1 is in $s, which Docker Desktop shares with containers" ;; esac
    done
  fi
  while :; do
    y=$(yours "$p")
    if [ -n "$y" ]; then echo "$y: anything running as you can replace sgw there"; break; fi
    [ "$p" = / ] && break
    p=$(dirname "$p")
  done
}

fallback=0
if [ -n "$TO" ]; then
  case "$TO" in /*) ;; *) die "--to takes an absolute path: $TO" ;; esac
  why=$(exposure "$TO")
  if [ -n "$why" ]; then
    echo "$why" | while IFS= read -r l; do warn "$l"; done
    warn "sgw is meant to live where only root can write. Without --to it goes to $DEFAULT_DIR"
  fi
elif root_only "$DEFAULT_DIR"; then
  TO=$DEFAULT_DIR
elif root_only "$FALLBACK_DIR"; then
  TO=$FALLBACK_DIR
  fallback=1
  why=$(exposure "$DEFAULT_DIR" | head -n 1)
  say "$DEFAULT_DIR is not root's alone (${why:-it or a directory above it is not owned by root}); sgw goes to $FALLBACK_DIR"
else
  die "neither $DEFAULT_DIR nor $FALLBACK_DIR is root's alone; name a directory with --to (read the warnings it prints)"
fi

command -v curl >/dev/null 2>&1 || die "curl is needed"
if [ -x /usr/bin/sha256sum ]; then SUM="/usr/bin/sha256sum"; else SUM="/usr/bin/shasum -a 256"; fi

tmp=$(mktemp -d)
S=""
stage=""
cleanup() {
  rm -rf "$tmp"
  if [ -n "$stage" ]; then $S rm -rf "$stage"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
say "$url"
curl -fsSL -o "$tmp/$asset" "$url"
# the published sum names the file the way `shasum` wrote it; compare the digest only
want=$(curl -fsSL "$url.sha256" | cut -d' ' -f1)
case "$want" in
  *[!0-9a-fA-F]*|"") die "the published $asset.sha256 holds no digest" ;;
esac
[ ${#want} -eq 64 ] || die "the published $asset.sha256 holds no digest"
got=$($SUM "$tmp/$asset" | cut -d' ' -f1)
[ "$want" = "$got" ] || die "sha256 mismatch for $asset (want $want, got $got)"

# root's directory: through sudo, by its own path (a sudo found on PATH could be dev's)
if [ "$ME" != 0 ] && ! [ -w "$(existing "$TO")" ]; then
  [ -x "$SUDO_BIN" ] || die "$TO is root's and there is no $SUDO_BIN; run this script as root"
  say "$TO is root's: sudo asks for your password to put sgw there"
  if ! "$SUDO_BIN" -v; then
    echo "install-sgw: sudo could not ask for a password here. Run it in a terminal:" >&2
    echo "  curl -fsSL $BASE/latest/download/install.sh | sh -s --$ARGS" >&2
    exit 1
  fi
  S=$SUDO_BIN
fi
# as root, never into a directory someone else can change: they could swap the staging
# directory for a link and have root write elsewhere
if { [ -n "$S" ] || [ "$ME" = 0 ]; } && ! root_only "$TO"; then
  die "as root, sgw goes only to a directory that is root's alone; $TO is not. Run it as yourself for that directory"
fi

# The checked archive is copied into the directory it installs to and checked again there, then
# unpacked there: the temporary directory can be one Docker Desktop shares (/var/folders), and
# what was checked in it could be changed before it was copied.
$S mkdir -p "$TO"
stage="$TO/.sgw-install.$$"
$S mkdir -m 0700 "$stage"
$S cp "$tmp/$asset" "$stage/$asset"
# shellcheck disable=SC2086 # $SUM is a command and its options
again=$($S $SUM "$stage/$asset" | cut -d' ' -f1)
[ "$want" = "$again" ] || die "$asset changed after it was checked (want $want, got $again)"
$S tar -C "$stage" --no-same-owner -xzf "$stage/$asset" sgw
$S chmod 0755 "$stage/sgw"
if [ -n "$S" ] || [ "$ME" = 0 ]; then $S chown "$ROOT_UID" "$stage/sgw"; fi
$S mv -f "$stage/sgw" "$TO/sgw"
$S rm -rf "$stage"
stage=""
say "$("$TO/sgw" --version) → $TO/sgw"

if [ "$fallback" = 1 ] && [ "$os" = Darwin ] && [ -d "$PATHS_D" ]; then
  echo "$TO" | $S tee "$PATHS_D/sgw" >/dev/null
  say "$PATHS_D/sgw puts $TO on PATH for new terminals"
fi

# Which sgw your shell runs: an older one in the home comes first on PATH as a rule.
first=""
set -f
IFS=:
for d in $ORIG_PATH; do
  if [ -n "$d" ] && [ -f "$d/sgw" ] && [ -x "$d/sgw" ]; then first="$d/sgw"; break; fi
done
unset IFS
set +f
old="${HOME:-/nonexistent}/.local/bin/sgw"
if [ -f "$old" ] && ! [ "$old" -ef "$TO/sgw" ]; then
  warn "an older sgw is at $old, inside your home, where the dev container can replace it. Remove it, then open a new terminal:"
  echo "  rm $old" >&2
fi
if [ -n "$first" ] && ! [ "$first" -ef "$TO/sgw" ] && ! [ "$first" -ef "$old" ]; then
  warn "your shell runs $first, not $TO/sgw. Remove it or put $TO first on PATH:"
  echo "  rm $first" >&2
elif [ -z "$first" ] && [ "$fallback" = 1 ] && [ "$os" = Darwin ]; then
  say "open a new terminal to have sgw on PATH"
elif [ -z "$first" ]; then
  say "$TO is not on your PATH; add it, e.g.  export PATH=\"$TO:\$PATH\""
fi
