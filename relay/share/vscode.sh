#!/usr/bin/env bash
# vscode.sh — start VS Code so that SSH_AUTH_SOCK never reaches it (what `sgw open` runs). Run it on the host (Mac).
#
# With SSH_AUTH_SOCK in VS Code's own environment, the Dev Containers extension forwards the operator's (your) SSH key (ssh-agent)
# into the container unconditionally (no setting disables it: vscode-remote-release#11413). A plain `env -u SSH_AUTH_SOCK code …` fails on macOS:
#   1. the `code` CLI on macOS (Big Sur and later) starts the app with `open -n -a …`. open goes through LaunchServices,
#      so the app inherits launchd's environment (SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.*/Listeners), not the shell's
#   2. the app then starts a login shell and takes its environment in (shell env resolution). Exporting SSH_AUTH_SOCK
#      from ~/.zshrc and the like (1Password, say) brings it back. Only VSCODE_CLI=1 leaves that step out
#   3. when VS Code is already running, a new `code` only hands the folder to the existing instance (which has the socket)
# So this script (a) unsets launchd's SSH_AUTH_SOCK, (b) starts the app directly rather than through open, with no
# SSH_AUTH_SOCK and VSCODE_CLI=1, and (c) checks the app's environment with ps -Eww once it is up.
#
# Order with Docker Desktop: the /run/host-services/ssh-auth.sock handed to the gateway is Docker Desktop forwarding the
# SSH_AUTH_SOCK it had "at its own start-up". Start Docker Desktop first (with SSH_AUTH_SOCK). To start Docker Desktop again
# after (a), put launchd's value back with `vscode.sh --restore-agent-env` first, then quit Docker Desktop and start it.
# Its Restart menu item is not enough: the app process keeps running and does not read launchd's environment again.
#
# The dev container build (the Dev Containers extension's `docker compose build`) runs with BUILDX_BAKE_ENTITLEMENTS_FS=0.
# buildx 0.37.2 checks fs.read entitlements on the bake call Compose makes, and Compose grants them only for
# build.context and additional_contexts, not for build.dockerfile. The devcontainer CLI points dockerfile: at a
# Dockerfile-with-features it writes under $TMPDIR, so every compose-based dev container fails with "additional
# privileges requested" (docker/compose#14285, devcontainers/cli#1320, vscode-remote-release#11887). COMPOSE_BAKE=false
# does not help. The variable goes to VS Code alone (and so to its integrated terminals on the host), not into an rc file,
# so other builds keep the check; drop it once docker/compose#14286 ships (sekimore-gw #401).
#
#   vscode.sh                      launch (with the checks)
#   vscode.sh --check              report only (launchd / shell / rc files / Docker Desktop / a running VS Code)
#   vscode.sh --restore-agent-env  put SSH_AUTH_SOCK back into launchd (before quitting and starting Docker Desktop)
#   SEKIMORE_VSCODE_APP=/path/to/Visual Studio Code.app   name the app (macOS; read by sgw, on the host)
#   SEKIMORE_VSCODE_CODE=/path/to/code                     name the `code` CLI (Linux; read by sgw, on the host)
#
# Embedded in the sgw binary from relay/share/vscode.sh; sgw open runs it with the system's bash
# (`/bin/bash -c`, no file) and PATH set to the system's directories, so nothing here is looked up in
# a directory of the home (sekimore-gw #799). sgw passes SGW_CLI=1, SGW_OPEN_ROOT=<project>,
# SGW_VSCODE (the app on macOS, the `code` CLI elsewhere, as sgw resolved it), SGW_VSCODE_HOW, and
# SGW_USER_PATH (the operator's PATH, which VS Code gets back). The store check and the next steps
# are sgw's own (host::open), after this script returns. VS Code starts without these, and without
# MISE_PROJECT_ROOT, which older versions passed here and sgw read before 0.2.74 (sekimore-gw #419, #445).
set -euo pipefail

ROOT=${SGW_OPEN_ROOT:?run by sgw open}
# VS Code gets the operator's PATH back (its Dev Containers extension finds docker on it)
USER_PATH=${SGW_USER_PATH:-$PATH}
VS_UNSET=(-u SSH_AUTH_SOCK -u SGW_OPEN_ROOT -u MISE_PROJECT_ROOT -u SGW_CLI -u SGW_VSCODE -u SGW_VSCODE_HOW -u SGW_USER_PATH)
MODE=${1:-launch}
STATE_DIR=${SEKIMORE_HOST_STATE_DIR:-$HOME/.sekimore}
SAVED_SOCK_FILE=$STATE_DIR/launchd_ssh_auth_sock
os=$(uname -s)

# The relay's rule, so the gateway and these scripts agree: the first of these that names a
# language we have decides; C, POSIX, empty and languages we do not have fall through.
sgw_lang() {
  local v p
  for v in "${SEKIMORE_LANG:-}" "${LC_ALL:-}" "${LC_MESSAGES:-}" "${LANG:-}"; do
    p=$(printf '%s' "$v" | sed 's/^[[:space:]]*//; s/[^A-Za-z].*//' | tr 'A-Z' 'a-z')
    case $p in en|ja) echo "$p"; return ;; esac
  done
  echo en
}
L=$(sgw_lang)
# The commands the hints name
H_RESTORE='sgw open --restore-agent-env'; H_CHECK='sgw open --check'

# msg <key>: the format string for the current language. English is the fallback.
msg() {
  case "$L:$1" in
    ja:n_launchd) echo '(unset なら以後 GUI 経由で起動するアプリには渡らない)' ;;
    *:n_launchd) echo '(unset: apps started through the GUI from now on do not get it)' ;;
    ja:n_rc) echo '(あれば VS Code の shell env resolution で戻る → VSCODE_CLI=1 で起動する必要)' ;;
    *:n_rc) echo "(if any, VS Code's shell env resolution brings it back → launch with VSCODE_CLI=1)" ;;
    ja:n_dd_down) echo '(gateway の agent はこれが転送する。SSH_AUTH_SOCK ありで先に起動する)' ;;
    *:n_dd_down) echo '(this is what forwards the agent to the gateway; start it first, with SSH_AUTH_SOCK)' ;;
    ja:n_dd_ok) echo '(OK: gateway に agent が渡る)' ;;
    *:n_dd_ok) echo '(OK: the agent reaches the gateway)' ;;
    ja:n_dd_bad) echo 'gateway の agent は動かない (--restore-agent-env の後に Docker Desktop を終了 (Quit) して起動し直す。Restart では足りない)' ;;
    *:n_dd_bad) echo "the gateway's agent will not work (after --restore-agent-env, quit Docker Desktop and start it; Restart is not enough)" ;;
    ja:n_exposed) echo 'このままだとあなたの SSH 鍵がコンテナ内の AI から使えてしまう' ;;
    *:n_exposed) echo 'as it stands, your SSH key is usable by the AI inside the container' ;;
    ja:restored) echo 'vscode.sh: launchd の SSH_AUTH_SOCK を %s に戻しました (Docker Desktop を終了 (Quit) して起動し直すならこの後。Restart では足りない)' ;;
    *:restored) echo 'vscode.sh: launchd SSH_AUTH_SOCK restored to %s (quit Docker Desktop and start it after this, if you are going to; Restart is not enough)' ;;
    ja:must_quit) echo '  起動中の VS Code が SSH_AUTH_SOCK を持っています。完全終了 (Cmd+Q) が必要です。' ;;
    *:must_quit) echo '  The running VS Code has SSH_AUTH_SOCK. It has to be quit completely (Cmd+Q).' ;;
    ja:quit_now) echo '  今終了しますか? (未保存があれば VS Code が確認します) [y/N] ' ;;
    *:quit_now) echo '  Quit it now? (VS Code will ask about anything unsaved) [y/N] ' ;;
    ja:unset_launchd) echo "vscode.sh: launchd の SSH_AUTH_SOCK を外しました (保存: %s。戻すには: $H_RESTORE)" ;;
    *:unset_launchd) echo "vscode.sh: unset launchd's SSH_AUTH_SOCK (saved in %s; to put it back: $H_RESTORE)" ;;
    ja:w_dd_down) echo "vscode.sh: ⚠️  Docker Desktop が起動していません。gateway に agent を渡すには、$H_RESTORE の後に Docker Desktop を起動してください" ;;
    *:w_dd_down) echo "vscode.sh: ⚠️  Docker Desktop is not running. To get the agent to the gateway, start Docker Desktop after $H_RESTORE" ;;
    ja:w_dd_bad) echo "vscode.sh: ⚠️  Docker Desktop が SSH_AUTH_SOCK 無しで動いています。gateway の agent は使えません ($H_RESTORE → Docker Desktop を終了 (Quit) → 起動。Restart では足りない)" ;;
    *:w_dd_bad) echo "vscode.sh: ⚠️  Docker Desktop is running without SSH_AUTH_SOCK. The gateway's agent will not work ($H_RESTORE → quit Docker Desktop → start it; Restart is not enough)" ;;
    ja:e_launched) echo 'vscode.sh: ❌ 直接起動した本体 (pid %s) の環境に SSH_AUTH_SOCK があります。この出力を添えて報告してください' ;;
    *:e_launched) echo 'vscode.sh: ❌ the directly launched app (pid %s) has SSH_AUTH_SOCK in its environment. Report this with the output above' ;;
    ja:e_running) echo "vscode.sh: ❌ 起動中の VS Code の環境に SSH_AUTH_SOCK があります。この出力を添えて報告してください ($H_CHECK でも再確認できます)" ;;
    *:e_running) echo "vscode.sh: ❌ the running VS Code has SSH_AUTH_SOCK in its environment. Report this with the output above ($H_CHECK re-checks it)" ;;
    ja:launching) echo '起動: %s' ;;
    *:launching) echo 'launching: %s' ;;
    ja:b_launchd_ok) echo '  launchd         SSH_AUTH_SOCK なし              OK' ;;
    *:b_launchd_ok) echo '  launchd         no SSH_AUTH_SOCK               OK' ;;
    ja:b_launchd_set) echo '  launchd         SSH_AUTH_SOCK あり              外す（GUI から起動するアプリに渡ってしまう）' ;;
    *:b_launchd_set) echo '  launchd         SSH_AUTH_SOCK set               will be unset (apps started from the GUI would get it)' ;;
    ja:b_dd_ok) echo '  Docker Desktop  SSH_AUTH_SOCK あり              OK（gateway に agent が渡る）' ;;
    *:b_dd_ok) echo '  Docker Desktop  SSH_AUTH_SOCK set               OK (the agent reaches the gateway)' ;;
    ja:b_dd_down) echo '  Docker Desktop  起動していない                  gateway の agent はこれが転送する' ;;
    *:b_dd_down) echo '  Docker Desktop  not running                     this is what forwards the agent to the gateway' ;;
    ja:b_dd_bad) echo '  Docker Desktop  SSH_AUTH_SOCK なし              gateway の agent は動かない（--restore-agent-env の後に Quit して起動）' ;;
    *:b_dd_bad) echo "  Docker Desktop  no SSH_AUTH_SOCK               the gateway's agent will not work (after --restore-agent-env, quit it and start it)" ;;
    ja:b_vs_none) echo '  VS Code         起動していない                  OK' ;;
    *:b_vs_none) echo '  VS Code         not running                     OK' ;;
    ja:b_vs_ok) echo '  VS Code         起動中、SSH_AUTH_SOCK なし      OK' ;;
    *:b_vs_ok) echo '  VS Code         running, no SSH_AUTH_SOCK      OK' ;;
    ja:b_vs_bad) echo '  VS Code         起動中、SSH_AUTH_SOCK あり      あなたの SSH 鍵がコンテナ内の AI から使えてしまう' ;;
    *:b_vs_bad) echo '  VS Code         running WITH SSH_AUTH_SOCK     your SSH key is usable by the AI inside the container' ;;
  esac
}
say() { local f; f=$(msg "$1"); shift; printf "$f\n" "$@"; }
# ---- macOS: where the VS Code app is, and the name of its executable ----
APP=""; EXE=""; APP_HOW=""
resolve_app() {
  [ "$os" = Darwin ] || return 0
  # sgw resolved it (#799): /Applications, or SEKIMORE_VSCODE_APP; never the `code` on PATH, never
  # LaunchServices, which can both name an app in the home
  if [ -n "${SGW_VSCODE:-}" ]; then APP=${SGW_VSCODE%/}; APP_HOW=${SGW_VSCODE_HOW:-sgw}; fi
  [ -n "$APP" ] || return 0
  EXE=$(defaults read "$APP/Contents/Info" CFBundleExecutable 2>/dev/null || true)
  [ -n "$EXE" ] || EXE=Electron
}

# "pid command" lines for VS Code itself (the main process). Helpers (renderer and the rest) are excluded
# sgw runs this script as `bash -c <script>`, so this shell's own command line (and that of each
# subshell) is the whole script, these patterns included: not_self drops it, by the marker on the
# next line (which the pattern itself does not spell) and by pid.
# sgw-vscode-sh-self
not_self() { grep -v 'sgw-vscode-sh-[s]elf' | awk -v me="$$" '$1 != me' || true; }
vscode_procs() {
  case "$os" in
    Darwin)
      # the app sgw resolved, and any other VS Code too (another copy, Insiders): either one
      # holding SSH_AUTH_SOCK would hand it on
      {
        if [ -n "$APP" ]; then
          ps -axo pid=,command= | grep -F "$APP/Contents/MacOS/$EXE" || true
        fi
        ps -axo pid=,command= | grep -F '/Contents/MacOS/' | grep -Ei 'visual studio code|/code( - insiders)?\.app' || true
      } | grep -Ev 'Helper|--type=|Frameworks/| grep ' | not_self | sort -u ;;
    *) ps -axo pid=,command= | grep -E '^ *[0-9]+ +(/[^ ]*/)?code(-insiders)?( |$)' | not_self ;;
  esac
}
find_vscode_pids() { vscode_procs | awk '{print $1}'; }
# 0 if the given PID's environment has SSH_AUTH_SOCK (only your own processes are visible)
has_agent_env() {
  case "$os" in
    Darwin) ps -Eww -o command= -p "$1" 2>/dev/null | tr ' ' '\n' | grep -q '^SSH_AUTH_SOCK=' ;;
    *)      tr '\0' '\n' < "/proc/$1/environ" 2>/dev/null | grep -q '^SSH_AUTH_SOCK=' ;;
  esac
}
launchd_sock() { if [ "$os" = Darwin ]; then launchctl getenv SSH_AUTH_SOCK 2>/dev/null || true; fi; }
docker_backend_pid() { pgrep -f 'com[.]docker[.]backend' 2>/dev/null | head -1 || true; }

# report [full]: returns 0 = VS Code is running and has SSH_AUTH_SOCK. Three lines by default;
# `full` (sgw open --check) adds the shell's socket, the rc files, the app's path and the processes.
report() {
  local full=${1:-} pids found=0 dirty=0 ls dp rc
  if [ "$os" = Darwin ]; then
    ls=$(launchd_sock)
    if [ "$full" = full ]; then
      echo "launchd SSH_AUTH_SOCK: ${ls:-<unset>}   $(msg n_launchd)"
      echo "shell   SSH_AUTH_SOCK: ${SSH_AUTH_SOCK:-<unset>}"
      rc=$(grep -ln 'SSH_AUTH_SOCK' "$HOME/.zshenv" "$HOME/.zprofile" "$HOME/.zshrc" "$HOME/.bash_profile" "$HOME/.bashrc" "$HOME/.profile" 2>/dev/null | tr '\n' ' ' || true)
      echo "rc files setting it:   ${rc:-<none>}   $(msg n_rc)"
    elif [ -n "$ls" ]; then say b_launchd_set; else say b_launchd_ok; fi
    dp=$(docker_backend_pid)
    if [ -z "$dp" ]; then
      if [ "$full" = full ]; then echo "Docker Desktop:        not running $(msg n_dd_down)"; else say b_dd_down; fi
    elif has_agent_env "$dp"; then
      if [ "$full" = full ]; then echo "Docker Desktop:        running with SSH_AUTH_SOCK $(msg n_dd_ok)"; else say b_dd_ok; fi
    else
      if [ "$full" = full ]; then echo "Docker Desktop:        running WITHOUT SSH_AUTH_SOCK — $(msg n_dd_bad)"; else say b_dd_bad; fi
    fi
    if [ "$full" = full ]; then
      if [ -n "$APP" ]; then echo "VS Code app:           $APP (exe: $EXE; via $APP_HOW)"; else echo "VS Code app:           NOT FOUND (set SEKIMORE_VSCODE_APP)"; fi
    fi
  fi
  pids=$(find_vscode_pids)
  for p in $pids; do found=1; has_agent_env "$p" && dirty=1; done
  if [ "$found" -eq 0 ]; then
    if [ "$full" = full ]; then echo "VS Code:               not running"; else say b_vs_none; fi
    return 1
  fi
  [ "$full" = full ] && vscode_procs | cut -c1-160 | sed 's/^/  process: /'
  if [ "$dirty" -eq 1 ]; then
    if [ "$full" = full ]; then echo "VS Code:               RUNNING WITH SSH_AUTH_SOCK — $(msg n_exposed)"; else say b_vs_bad; fi
    return 0
  fi
  if [ "$full" = full ]; then echo "VS Code:               running without SSH_AUTH_SOCK (OK)"; else say b_vs_ok; fi
  return 1
}

restore_agent_env() {
  [ "$os" = Darwin ] || { echo "vscode.sh: --restore-agent-env is for macOS" >&2; exit 2; }
  local v
  v=$(cat "$SAVED_SOCK_FILE" 2>/dev/null || true)
  if [ -z "$v" ]; then
    # with nothing saved, look for launchd's ssh-agent socket (com.openssh.ssh-agent's Listeners)
    v=$(ls /private/tmp/com.apple.launchd.*/Listeners 2>/dev/null | head -1 || true)
  fi
  [ -n "$v" ] || { echo "vscode.sh: no saved value and no launchd agent socket found; logging out/in restores it" >&2; exit 1; }
  launchctl setenv SSH_AUTH_SOCK "$v"
  say restored "$v"
}

resolve_app
case "$MODE" in
  --check) if report full; then exit 1; else exit 0; fi ;;
  --restore-agent-env) restore_agent_env; exit 0 ;;
  launch) ;;
  *) echo "usage: sgw open [--check | --restore-agent-env]" >&2; exit 2 ;;
esac

if [ "${TERM_PROGRAM:-}" = "vscode" ]; then
  echo "vscode.sh: run this from Terminal.app / iTerm, not from a VS Code integrated terminal." >&2; exit 2
fi
if [ "${DEVCONTAINER:-}" = "true" ]; then
  echo "vscode.sh: this is the inside of the dev container; run it on the host (Mac)." >&2; exit 2
fi

# Have an already running VS Code quit (a new code only hands over to the existing instance)
if report; then
  say must_quit >&2
  if [ -t 0 ] && [ "$os" = Darwin ]; then
    printf '%s' "$(msg quit_now)"
    read -r ans
    if [ "$ans" = y ] || [ "$ans" = Y ]; then
      # the app sgw resolved, by its bundle identifier: never another app that has the name
      bid=$(defaults read "$APP/Contents/Info" CFBundleIdentifier 2>/dev/null || true)
      [ -z "$bid" ] || osascript -e "tell application id \"$bid\" to quit" || true
      for _ in $(seq 1 30); do [ -z "$(find_vscode_pids)" ] && break; sleep 1; done
    fi
  fi
  [ -z "$(find_vscode_pids)" ] || { echo "vscode.sh: VS Code is still running; quit it (Cmd+Q) and run 'sgw open' again." >&2; exit 1; }
fi

launched_pid=""
if [ "$os" = Darwin ]; then
  [ -n "$APP" ] || { echo "vscode.sh: VS Code app not found. Run with SEKIMORE_VSCODE_APP=\"/path/to/Visual Studio Code.app\" (find it with: mdfind 'kMDItemCFBundleIdentifier == com.microsoft.VSCode')" >&2; exit 2; }
  electron="$APP/Contents/MacOS/$EXE"
  [ -x "$electron" ] || { echo "vscode.sh: executable not found: $electron" >&2; exit 2; }

  # (a) unset launchd's SSH_AUTH_SOCK (apps started through the GUI from now on do not get it; logging back in restores it)
  cur=$(launchd_sock)
  if [ -n "$cur" ]; then
    mkdir -p "$STATE_DIR"; printf '%s\n' "$cur" > "$SAVED_SOCK_FILE"
    launchctl unsetenv SSH_AUTH_SOCK
    say unset_launchd "$SAVED_SOCK_FILE"
  fi
  dp=$(docker_backend_pid)
  if [ -z "$dp" ]; then
    say w_dd_down >&2
  elif ! has_agent_env "$dp"; then
    say w_dd_bad >&2
  fi

  # (b) start the app directly instead of through open (it inherits the shell's environment = no SSH_AUTH_SOCK; VSCODE_CLI=1 leaves shell env
  #     resolution out; BUILDX_BAKE_ENTITLEMENTS_FS=0 lets the dev container build through buildx 0.37.2, see the header)
  say launching "$ROOT"
  cd /
  env "${VS_UNSET[@]}" PATH="$USER_PATH" VSCODE_CLI=1 BUILDX_BAKE_ENTITLEMENTS_FS=0 /usr/bin/nohup "$electron" "$ROOT" >/dev/null 2>&1 &
  launched_pid=$!
  disown "$launched_pid" 2>/dev/null || true
  cd "$ROOT"
else
  [ -n "${SGW_VSCODE:-}" ] || { echo "vscode.sh: no trusted 'code' CLI found; name it with SEKIMORE_VSCODE_CODE=/path/to/code" >&2; exit 2; }
  say launching "$ROOT"
  env "${VS_UNSET[@]}" PATH="$USER_PATH" VSCODE_CLI=1 BUILDX_BAKE_ENTITLEMENTS_FS=0 "$SGW_VSCODE" "$ROOT"
fi

# (c) wait for it to come up, then check the app's environment
for _ in $(seq 1 30); do [ -n "$(find_vscode_pids)" ] && break; sleep 1; done
sleep 3
if [ -n "$launched_pid" ] && kill -0 "$launched_pid" 2>/dev/null; then
  if has_agent_env "$launched_pid"; then
    say e_launched "$launched_pid" >&2; exit 1
  fi
fi
if report >/dev/null; then
  report full
  say e_running >&2
  exit 1
fi
