#!/usr/bin/env sh
# Install `sgw`, the operator's tool for a sekimore-gw project, on this host (macOS or Linux).
# Run with -h for how. The whole script is one function called on its last line, so a download
# cut short runs nothing.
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
# The owner root's directories have. Whether this script runs as root is `id -u` = 0; the tests
# change this one only, to make a tree of their own count as root's
ROOT_UID=0
TOP=/
DEFAULT_DIR=/usr/local/bin
FALLBACK_DIR=/opt/sgw/bin
PATHS_D=/etc/paths.d
# The only place releases are taken from, and curl's only protocol (the tests use file://).
# Not from the environment: it can come from rc files dev can write (#800)
RELEASES=https://github.com/Amakata/sekimore-gw/releases
PROTO="=https"
# What Docker Desktop shares with containers besides the home: relay/src/host/docker_bin.rs's
# SHARED_DIRS (a test keeps them the same)
SHARED_DIRS="/Volumes /tmp /private/tmp /var/folders /private/var/folders"

usage() {
  cat <<'EOF'
Install sgw, the operator's tool for a sekimore-gw project (macOS on Apple silicon, Linux).

  curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/vX.Y.Z/install.sh | sh -s -- --version X.Y.Z
  … | sh -s -- --to DIR        another directory (--dir is the same; SGW_INSTALL_DIR too)

sgw goes to /usr/local/bin, a directory only root can write, outside your home: on Docker
Desktop a privileged dev container can write your home, and an sgw there could be replaced
(#800). sudo asks for your password to put it there. Where /usr/local/bin is not root's alone
(Homebrew on an Intel Mac), sgw goes to /opt/sgw/bin instead, which /etc/paths.d/sgw puts on
PATH on macOS. A directory named with --to that is in your home or that you can write is used
with a warning. The archive's sha256 is checked against the one published beside it; nothing
else is written. Run it again to move to a newer release.
EOF
}

say() { echo "install-sgw: $*"; }
warn() { echo "install-sgw: WARNING: $*" >&2; }
die() { echo "install-sgw: $*" >&2; exit 1; }

# $1 as a shell word: as it is, or in single quotes.
q() {
  case $1 in
    ""|*[!A-Za-z0-9_./:=@,+-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf '%s' "$1" ;;
  esac
}

# The physical path of an existing directory.
phys() { (cd "$1" 2>/dev/null && pwd -P); }
# The nearest directory of $1 that exists (itself, or one above), physical.
existing() {
  p=$1
  while [ ! -d "$p" ]; do p=$(dirname "$p"); done
  phys "$p"
}
# $1 (absolute) with every link in the part that exists resolved: what is checked is what is
# written to.
physical() {
  p=$1 rest=""
  while [ ! -d "$p" ]; do rest="/$(basename "$p")$rest"; p=$(dirname "$p"); done
  p=$(phys "$p")
  [ "$p" = / ] && p=""
  echo "$p$rest"
}
# Why you (not only root) can change what is in directory $1, or nothing: it is yours, anyone's,
# its group's and you are in it, an ACL lets you, or (macOS) it has an ACL at all.
# shellcheck disable=SC2012 # the mode, owner and group of one directory; its name is not read
yours() {
  read -r m uid gid <<EOF
$(ls -ldn "$1" | awk '{print $1, $3, $4}')
EOF
  if [ "$ME" != "$ROOT_UID" ]; then
    if [ "$uid" = "$ME" ]; then echo "$1 is yours"; return; fi
  fi
  case $m in ????????w*) echo "$1 is writable by anyone"; return ;; esac
  case $m in ?????w*) case "$MY_GROUPS" in *" $gid "*) echo "$1 is writable by a group you are in"; return ;; esac ;; esac
  if [ "$ME" != "$ROOT_UID" ] && [ -w "$1" ]; then
    case $m in d????????t*|d????????T*) ;; *) echo "$1 is writable by you"; return ;; esac
  fi
  if [ "$os" = Darwin ]; then
    case $m in *+) echo "$1 has an access control list (ls -lde $1)"; return ;; esac
  fi
}
# Whether directory $1 (made if it is not there) and every directory above it are root's
# alone: owned by root, and writable by no one else you could be.
# shellcheck disable=SC2012
root_only() {
  p=$(existing "$1")
  while :; do
    [ "$(ls -ldn "$p" | awk '{print $3}')" = "$ROOT_UID" ] || return 1
    [ -z "$(yours "$p")" ] || return 1
    if [ "$p" = "$TOP" ] || [ "$p" = / ]; then return 0; fi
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
    for s in $SHARED_DIRS; do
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

main() {
  BASE=$RELEASES
  VERSION=""
  TO="${SGW_INSTALL_DIR:-}"
  ARGS=""
  [ -n "$TO" ] && ARGS=" --to $(q "$TO")"
  while [ $# -gt 0 ]; do
    case $1 in
      --version) VERSION=${2#v}; ARGS="$ARGS --version $(q "$2")"; shift ;;
      --to|--dir) TO=$2; ARGS="$ARGS --to $(q "$2")"; shift ;;
      -h|--help) usage; exit 0 ;;
      *) echo "install-sgw: unknown option $1" >&2; exit 2 ;;
    esac
    shift
  done

  os=$(uname -s); arch=$(uname -m)
  case "$os/$arch" in
    Darwin/arm64) target=aarch64-apple-darwin ;;
    Linux/x86_64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64|Linux/arm64) target=aarch64-unknown-linux-musl ;;
    *) die "no build for $os/$arch (macOS on Apple silicon, Linux x86_64 or arm64)" ;;
  esac
  asset="sgw-$target.tar.gz"
  if [ -n "$VERSION" ]; then url="$BASE/download/v$VERSION/$asset"; else url="$BASE/latest/download/$asset"; fi

  ME=$(id -u)
  MY_GROUPS=" $(id -G) "

  fallback=0
  if [ -n "$TO" ]; then
    case "$TO" in /*) ;; *) die "--to takes an absolute path: $TO" ;; esac
    # what is checked is the path resolved; what sudo writes to must be the same one, and a
    # `..` after a part that does not exist yet would be followed by mkdir, not by the check
    case "$TO/" in */./*|*/../*) die "--to takes a path without . or .. in it: $TO" ;; esac
    TO=$(physical "$TO")
    why=$(exposure "$TO")
    if [ -n "$why" ]; then
      echo "$why" | while IFS= read -r l; do warn "$l"; done
      warn "sgw is meant to live where only root can write. Without --to it goes to $DEFAULT_DIR"
    fi
  elif root_only "$DEFAULT_DIR"; then
    TO=$(physical "$DEFAULT_DIR")
  elif root_only "$FALLBACK_DIR"; then
    TO=$(physical "$FALLBACK_DIR")
    fallback=1
    why=$(exposure "$DEFAULT_DIR" | head -n 1)
    say "$DEFAULT_DIR is not root's alone (${why:-it or a directory above it is not owned by root}); sgw goes to $TO (docs/template.md: sgw lives outside your home)"
  else
    die "neither $DEFAULT_DIR nor $FALLBACK_DIR is root's alone; name a directory with --to (read the warnings it prints)"
  fi

  command -v curl >/dev/null 2>&1 || die "curl is needed"
  if [ -x /usr/bin/sha256sum ]; then SUM="/usr/bin/sha256sum"; else SUM="/usr/bin/shasum -a 256"; fi

  # root's directory: through sudo, by its own path (a sudo found on PATH could be dev's)
  S=""
  if [ "$ME" != 0 ] && ! [ -w "$(existing "$TO")" ]; then
    [ -x "$SUDO_BIN" ] || die "$TO is root's and there is no $SUDO_BIN; run this script as root"
    say "$TO is root's: sudo asks for your password to put sgw there"
    if ! "$SUDO_BIN" -v; then
      echo "install-sgw: sudo could not ask for a password (no terminal here, or you may not use sudo). Run the same command again in a terminal, as a user who may use sudo, or as root" >&2
      if [ -n "$VERSION" ]; then
        echo "  curl -q -fsSL --proto '=https' $BASE/download/v$VERSION/install.sh | sh -s --$ARGS" >&2
      fi
      exit 1
    fi
    S=$SUDO_BIN
  fi
  # as root, never into a directory someone else can change: they could swap the staging
  # directory for a link and have root write elsewhere
  if { [ -n "$S" ] || [ "$ME" = 0 ]; } && ! root_only "$TO"; then
    die "as root, sgw goes only to a directory that is root's alone; $TO is not. Run it as yourself for that directory"
  fi

  # The archive goes straight from curl into a directory of the target's own, made for it, and
  # is checked and unpacked there: no file in a temporary directory, which can be one Docker
  # Desktop shares (/var/folders). curl runs as you, reading no ~/.curlrc (-q).
  stage=""
  trap 'if [ -n "$stage" ]; then $S rm -rf "$stage"; fi' EXIT
  trap 'exit 1' INT TERM
  $S mkdir -p "$TO"
  stage="$TO/.sgw-install.$$"
  $S mkdir -m 0700 "$stage"
  say "$url"
  # the published sum names the file the way `shasum` wrote it; compare the digest only
  want=$(curl -q -fsSL --proto "$PROTO" "$url.sha256" | cut -d' ' -f1)
  case "$want" in
    *[!0-9a-fA-F]*|"") die "the published $asset.sha256 holds no digest" ;;
  esac
  [ ${#want} -eq 64 ] || die "the published $asset.sha256 holds no digest"
  curl -q -fsSL --proto "$PROTO" "$url" | $S tee "$stage/$asset" >/dev/null
  # shellcheck disable=SC2086 # $SUM is a command and its options
  got=$($S $SUM "$stage/$asset" | cut -d' ' -f1)
  [ "$want" = "$got" ] || die "sha256 mismatch for $asset (want $want, got $got)"
  $S tar -C "$stage" --no-same-owner -xzf "$stage/$asset" sgw
  $S chmod 0755 "$stage/sgw"
  if [ -n "$S" ] || [ "$ME" = 0 ]; then $S chown "$ROOT_UID" "$stage/sgw"; fi
  $S mv -f "$stage/sgw" "$TO/sgw"
  $S rm -rf "$stage"
  stage=""
  say "$("$TO/sgw" --version) → $TO/sgw"

  if [ "$fallback" = 1 ] && [ "$os" = Darwin ] && [ -d "$PATHS_D" ]; then
    echo "$TO" | $S tee "$PATHS_D/sgw" >/dev/null
    say "$PATHS_D/sgw puts $TO on PATH for new terminals, after /etc/paths: an sgw in $DEFAULT_DIR would come first"
  fi

  # Which sgw your shell runs: an older one in the home comes first on PATH as a rule. One in
  # another directory is said even when it links to this one: the link can be replaced.
  first=""
  set -f
  IFS=:
  for d in $ORIG_PATH; do
    if [ -n "$d" ] && { [ -L "$d/sgw" ] || { [ -f "$d/sgw" ] && [ -x "$d/sgw" ]; }; }; then
      [ "$(phys "$d")" = "$TO" ] || first="$d/sgw"
      break
    fi
  done
  unset IFS
  set +f
  olddir="${HOME:-/nonexistent}/.local/bin"
  old="$olddir/sgw"
  if { [ -L "$old" ] || [ -e "$old" ]; } && [ "$(phys "$olddir")" != "$TO" ]; then
    warn "an older sgw is at $old, inside your home, where the dev container can replace it. Remove it, then open a new terminal:"
    echo "  rm $(q "$old")" >&2
  fi
  if [ -n "$first" ] && [ "$first" != "$old" ]; then
    warn "your shell runs $first, not $TO/sgw. Remove it or put $TO first on PATH:"
    echo "  rm $(q "$first")" >&2
  elif [ -z "$first" ] && [ "$fallback" = 1 ] && [ "$os" = Darwin ]; then
    say "open a new terminal to have sgw on PATH"
  elif [ -z "$first" ]; then
    found=0
    set -f; IFS=:
    for d in $ORIG_PATH; do [ -n "$d" ] && [ "$(phys "$d")" = "$TO" ] && found=1; done
    unset IFS; set +f
    [ "$found" = 1 ] || say "$TO is not on your PATH; add it, e.g.  export PATH=\"$TO:\$PATH\""
  fi
}

main "$@"
