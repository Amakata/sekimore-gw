# syntax=docker/dockerfile:1.7
#
# sgw-devcontainer-base
# Base image for Amakata personal-dev devcontainers that sit behind sekimore-gw.
#
# What's baked in:
#   - mcr.microsoft.com/devcontainers/base:bookworm or :trixie (provides vscode user uid=1000, git,
#     sudo, etc.; ARG DEBIAN below picks the Debian)
#   - common shell tooling (fzf, iproute2, jq, vim, rsync, ...)
#   - DB client dev headers (libpq-dev, default-libmysqlclient-dev)
#   - git-delta
#   - zsh + oh-my-zsh + plugins
#   - mise (jdx/mise) — unified version manager for python/node/ruby/php/rust/...
#     (no specific language versions — those are downstream's responsibility).
#     shims are on PATH via ENV, so non-interactive subprocesses (Claude Code
#     tool invocations, `docker exec cmd`, make, etc.) resolve language binaries
#     without needing `mise activate` to run.
#   - sgw-install-ai, which a project image runs to install Claude Code, Codex and the
#     Anthropic skills (#405: not in this image; they are not ours to redistribute)
#   - sekimore-gw agent-setup script (at /usr/local/bin/sekimore-agent-setup.sh)
#   - AWS CLI v2                (== devcontainers/features/aws-cli)
#   - Docker CE + buildx + compose plugin   (== devcontainers/features/docker-in-docker)
#
# What is NOT baked in (intentionally case-specific):
#   - GitHub CLI (gh). Deliberately absent: api.github.com is reached through the relay's 443
#     passthrough, which forwards without reading, so a `gh` holding a token would act on GitHub
#     with none of the per-action permissions the relay enforces (pr:merge and the rest) and
#     against repositories outside the project. `sekimore` covers the same ground through the
#     agent API, where each action is checked and audited (#62)
#   - sekimore-gw service itself (runs as a separate compose service)
#   - /workspace contents, .env, config.yml, zsh rc.d overlays
#   - anything pinned to a specific project layout
# ---------------------------------------------------------------------------
# sekimore-gw image: source of the sekimore-relay binary (static musl) and the
# agent-setup script. Taking both from the SAME tag keeps them in lock-step.
# Override for local testing: --build-arg SEKIMORE_GW_IMAGE=sekimore-gw:relay-dev
# ---------------------------------------------------------------------------
ARG SEKIMORE_GW_IMAGE=ghcr.io/amakata/sekimore-gw:0.3.2-beta.10
# ---------------------------------------------------------------------------
# #507: the Debian the image is on. bookworm (Debian 12) is what the plain tag `<version>` is, and
# is published as `<version>-bookworm` too; trixie (Debian 13) is `<version>-trixie`, which a
# project chooses. One Dockerfile for both: where the two differ, the line says so.
#   docker build --build-arg DEBIAN=trixie -t sgw-devcontainer-base:dev-trixie base
# ---------------------------------------------------------------------------
ARG DEBIAN=bookworm
FROM ${SEKIMORE_GW_IMAGE} AS sekimore-gw

FROM mcr.microsoft.com/devcontainers/base:${DEBIAN}

ARG USERNAME=vscode
ARG TARGETARCH
ARG DEBIAN

# ---------------------------------------------------------------------------
# Base apt packages
#
# #507: the same list on both Debians but one name. `dnsutils` (dig, nslookup; agent-setup
# looks the gateway up with nslookup) is a transitional package on bookworm and gone on trixie,
# where the package is `bind9-dnsutils`. bookworm keeps the name it always had, so its image holds
# what it held. Everything else here has the same name on both; versions differ (trixie's
# iptables is 1.8.11 against 1.8.9, both defaulting to the nft backend). The upstream tag is
# the codename, and the first line holds the image to it.
# ---------------------------------------------------------------------------
RUN . /etc/os-release && [ "${VERSION_CODENAME}" = "${DEBIAN}" ] \
    || { echo "DEBIAN=${DEBIAN} but the upstream image is ${VERSION_CODENAME}" >&2; exit 1; }; \
    case "${DEBIAN}" in \
      bookworm) DNSUTILS=dnsutils ;; \
      trixie) DNSUTILS=bind9-dnsutils ;; \
      *) echo "DEBIAN=${DEBIAN}: bookworm or trixie" >&2; exit 1 ;; \
    esac \
    && apt-get update && apt-get install -y --no-install-recommends \
      fzf \
      iptables \
      iproute2 \
      iputils-ping \
      "${DNSUTILS}" \
      jq \
      nano \
      vim \
      pv \
      wget \
      curl \
      ca-certificates \
      unzip \
      sudo \
      rsync \
      gnupg \
      media-types \
      chromium \
      fonts-noto-cjk \
      fonts-noto-color-emoji \
      # DB client dev headers
      libpq-dev default-libmysqlclient-dev \
    && apt-get clean && rm -rf /var/lib/apt/lists/*

# #339: GID 20 is the Mac's `staff`. Debian gives it to `dialout` (serial ports, which a dev
# container has no use for), and Dev Containers' updateRemoteUserUID changes neither the UID nor
# the GID when the host's GID is already taken — so on a Linux VM built with the Mac's 501:20 the
# user stayed 1000:1000 and files written in the container were not the VM user's. Moved aside.
RUN if [ "$(getent group dialout | cut -d: -f3)" = 20 ]; then groupmod -g 9920 dialout; fi \
    && ! getent group 20 >/dev/null

# 0.3 (#377): /usr/local/share stays root's. It used to be handed to the user, which made every
# language a project installed there writable by the agent, and kept mise from using a system
# directory beside it. Languages go in /opt/mise (below); a project that needs a writable directory
# makes one of its own.

# Persist zsh history via a well-known path (devcontainer mounts /commandhistory).
RUN mkdir -p /commandhistory \
    && touch /commandhistory/.zsh_history \
    && chown -R ${USERNAME} /commandhistory

# Orientation hint for tools that special-case devcontainers.
ENV DEVCONTAINER=true

RUN mkdir -p /workspace /home/${USERNAME}/.claude \
    && chown -R ${USERNAME}:${USERNAME} /workspace /home/${USERNAME}/.claude

WORKDIR /workspace

# ---------------------------------------------------------------------------
# git-delta
# ---------------------------------------------------------------------------
ARG GIT_DELTA_VERSION=0.18.2
RUN ARCH=$(dpkg --print-architecture) && \
    wget -q "https://github.com/dandavison/delta/releases/download/${GIT_DELTA_VERSION}/git-delta_${GIT_DELTA_VERSION}_${ARCH}.deb" && \
    dpkg -i "git-delta_${GIT_DELTA_VERSION}_${ARCH}.deb" && \
    rm "git-delta_${GIT_DELTA_VERSION}_${ARCH}.deb"

# ---------------------------------------------------------------------------
# AWS CLI v2  (replaces ghcr.io/devcontainers/features/aws-cli:1)
# ---------------------------------------------------------------------------
RUN set -eux; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) AWS_ARCH=x86_64 ;; \
        arm64) AWS_ARCH=aarch64 ;; \
        *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSL "https://awscli.amazonaws.com/awscli-exe-linux-${AWS_ARCH}.zip" -o awscliv2.zip; \
    unzip -q awscliv2.zip; \
    ./aws/install; \
    rm -rf awscliv2.zip aws

# ---------------------------------------------------------------------------
# Docker CE + buildx + compose  (replaces ghcr.io/devcontainers/features/docker-in-docker:2)
# ---------------------------------------------------------------------------
COPY scripts/install-docker.sh /tmp/install-docker.sh
RUN USERNAME=${USERNAME} bash /tmp/install-docker.sh && rm /tmp/install-docker.sh

# dockerd startup helper. Consumers call this from postStartCommand.
COPY scripts/docker-init.sh /usr/local/bin/docker-init.sh
RUN chmod +x /usr/local/bin/docker-init.sh

# ---------------------------------------------------------------------------
# zsh / oh-my-zsh / plugins  (as vscode user)
# ---------------------------------------------------------------------------
USER ${USERNAME}
ENV SHELL=/bin/zsh

# zsh plugins (oh-my-zsh is already installed in the devcontainers base image)
RUN git clone --depth 1 https://github.com/zsh-users/zsh-completions.git           ${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}/plugins/zsh-completions && \
    git clone --depth 1 https://github.com/zsh-users/zsh-autosuggestions.git       ${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}/plugins/zsh-autosuggestions && \
    git clone --depth 1 https://github.com/zsh-users/zsh-syntax-highlighting.git   ${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}/plugins/zsh-syntax-highlighting && \
    git clone --depth 1 https://github.com/zdharma-continuum/fast-syntax-highlighting.git ${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}/plugins/fast-syntax-highlighting && \
    git clone --depth 1 https://github.com/marlonrichert/zsh-autocomplete.git      ${ZSH_CUSTOM:-$HOME/.oh-my-zsh/custom}/plugins/zsh-autocomplete

# ---------------------------------------------------------------------------
# mise (jdx/mise) — unified version manager
#
# mise itself, and the node codex runs on (below). A project bakes its languages into the system
# directory, /opt/mise (#375, docs/languages.md).
#
# 0.3 (#377): the template no longer stages ~/.local/share/mise/installs-default for post-create
# to copy into the mise-store volume; that volume holds only what a person adds.
# ---------------------------------------------------------------------------
USER root
# Pinned, from the GitHub release by sha256 rather than from mise's apt repository: that carries
# only the newest version, and 2026.10.17 picked up the day it came out failed the build (#436,
# fixed by the sudo env_file below, #440). Bumped by hand after the image builds with the new
# version; the sums are the release's SHASUMS256.txt.
ARG MISE_VERSION=2026.10.17
ARG MISE_SHA256_AMD64=17565e268c5542d8ce944321e17af81e0b741b65af4aa7e8e010ee77376a4aa3
ARG MISE_SHA256_ARM64=cac510e51793ad45e65fe92305bdbe4309c9c60b5907badbc7eba111738ab08f
RUN set -eux; \
    case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) MISE_ARCH=x64;   MISE_SHA256="${MISE_SHA256_AMD64}" ;; \
        arm64) MISE_ARCH=arm64; MISE_SHA256="${MISE_SHA256_ARM64}" ;; \
        *) echo "unsupported arch: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    cd /tmp; \
    curl -fsSL "https://github.com/jdx/mise/releases/download/v${MISE_VERSION}/mise-v${MISE_VERSION}-linux-${MISE_ARCH}.tar.gz" \
      -o mise.tar.gz; \
    echo "${MISE_SHA256}  mise.tar.gz" | sha256sum -c -; \
    tar xzf mise.tar.gz; \
    install -m 0755 mise/bin/mise /usr/bin/mise; \
    install -Dm 0644 mise/man/man1/mise.1 /usr/share/man/man1/mise.1; \
    rm -rf mise.tar.gz mise; \
    mise --version

USER ${USERNAME}

# #375: the system data directory. Languages a project bakes into its image go here, root-owned
# and read-only: `mise install --system …`, or `COPY --from=` a prebuilt language image, then
# `HOME=/root mise reshim --system && chmod -R a-w /opt/mise` (docs/languages.md). The user's
# mise reads it and never writes it; what a person adds with `mise use -g` stays in
# ~/.local/share/mise/installs (the mise-store volume), and wins for the same version. Only an
# environment variable sets it.
ENV MISE_SYSTEM_DATA_DIR=/opt/mise
USER root
RUN install -d -m 0755 /opt/mise /opt/mise/installs /opt/mise/shims
# #440: and the same directory for root under sudo. Since 2026.10.8 every install directory, the
# system one too, holds a `global` link to the version the user's global config selects, so the
# user's `mise use -g` rewrites a link in /opt/mise, through `sudo mise __publish-system-install`.
# sudo resets the environment and the helper reads no config file (/etc/mise included), so it fell
# back to /usr/local/share/mise and refused /opt/mise. env_file sets the value for every sudo
# command from this root-owned file. Why not env_keep, which the mise docs suggest: that passes
# the user's own value through, and lets the user aim root's mise at a directory of its choosing;
# env_file is a fixed value, and the user's is ignored. Adds nothing the user could not do:
# vscode already has passwordless sudo, and the helper writes only inside /opt/mise.
RUN printf 'MISE_SYSTEM_DATA_DIR=/opt/mise\n' > /etc/sudo-mise.env \
 && chmod 0644 /etc/sudo-mise.env \
 && printf 'Defaults env_file=/etc/sudo-mise.env\n' > /etc/sudoers.d/mise-system-dir \
 && chmod 0440 /etc/sudoers.d/mise-system-dir \
 && visudo -c
USER ${USERNAME}

# Put the mise shims directory on PATH for EVERY process — including non-login
# and non-interactive ones (Claude Code tool subprocesses, `docker exec cmd`,
# postCreateCommand, make, etc.). /etc/profile.d is NOT read by those paths,
# so we rely on Docker ENV here. `mise activate` in the zsh rc.d adds the
# interactive-only cd hook on top of this. The user's shims first, then the system's (#375).
ENV PATH="/home/${USERNAME}/.local/share/mise/shims:/opt/mise/shims:${PATH}"

# ...and put it back for LOGIN shells, which is the one path ENV does not cover.
# Debian's /etc/profile assigns PATH rather than appending to it, so a login shell
# (`docker exec -l`, `sh -lc`, a terminal a person opens) throws the line above away
# and loses node and npm with it (#60). /etc/profile.d runs after that
# assignment, so this is where it goes back.
USER root
RUN printf '%s\n' \
      '# mise shims: /etc/profile assigns PATH, so a login shell would drop the image ENV (#60)' \
      'case ":$PATH:" in' \
      '  *":/opt/mise/shims:"*) ;;' \
      '  *) PATH="/opt/mise/shims:$PATH" ;;' \
      'esac' \
      'case ":$PATH:" in' \
      '  *":$HOME/.local/share/mise/shims:"*) ;;' \
      '  *) PATH="$HOME/.local/share/mise/shims:$PATH" ;;' \
      'esac' \
      'export PATH' \
    > /etc/profile.d/05-mise-shims.sh && chmod 0644 /etc/profile.d/05-mise-shims.sh
USER ${USERNAME}


# Claude Codeの設定ファイルを配置
USER root
RUN mkdir -p /etc/claude-code
COPY managed-settings.json /etc/claude-code/managed-settings.json

# ---------------------------------------------------------------------------
# The node codex runs on
# #405: Claude Code, Codex and the Anthropic skills are not in this image. A project's image
# installs them with sgw-install-ai (below), when the person who uses it builds it. The node
# stays: sgw-install-ai puts codex on it, a node of its own in the system directory, so whatever
# node a project or a person selects, codex keeps running (#375). Pinned: `lts` moved with every
# base rebuild.
# ---------------------------------------------------------------------------
ARG NODE_VERSION=24.21.0
USER root
RUN umask 022 && \
    HOME=/root mise install --system "node@${NODE_VERSION}" && \
    HOME=/root mise reshim --system && \
    chmod -R a-w /opt/mise
# sgw-install-ai: the template's Dockerfile runs it. The node codex goes on is written in here
COPY scripts/sgw-install-ai /usr/local/bin/sgw-install-ai
RUN sed -i "s/@NODE_VERSION@/${NODE_VERSION}/" /usr/local/bin/sgw-install-ai && \
    chmod 0755 /usr/local/bin/sgw-install-ai
USER ${USERNAME}
# The user's default node, as before, now the same pinned version: a project that never named a
# node still has one, and a downstream image that copies its installs keeps getting it.
# #393: and the user's mise directories, made by the user here. The mise-store volume is mounted
# on installs; where the image lacks it, Docker creates the mount point and its missing parents as
# root, and the user's `mise reshim` can no longer write its shims
RUN mise use -g "node@${NODE_VERSION}" \
 && mkdir -p "$HOME/.local/share/mise/installs" "$HOME/.local/share/mise/shims"

# ---------------------------------------------------------------------------
# Default zsh rc.d snippets
#
# Staged at /etc/skel/zsh-rc.d/. Downstream post-create scripts can copy
# these into ~/.config/zsh/rc.d/ (same pattern as envs-default):
#   rsync -a --ignore-existing /etc/skel/zsh-rc.d/ "$HOME/.config/zsh/rc.d/"
# Projects can override or add more snippets as needed.
# ---------------------------------------------------------------------------
USER root
COPY zsh-config/rc.d/ /etc/skel/zsh-rc.d/
RUN chown -R ${USERNAME}:${USERNAME} /etc/skel/zsh-rc.d/

USER root
# ---------------------------------------------------------------------------
# sekimore-gw agent-setup script + sekimore-relay CLI
#
# Both come from the sekimore-gw image (see the sekimore-gw stage at the top),
# so the devcontainer can run `sudo /usr/local/bin/sekimore-agent-setup.sh`
# without a network fetch, and `sekimore` / `sekimore-relay agent ...` talk to
# the relay with the project token that agent-setup writes to
# /etc/sekimore-agent/env.
#
# Last on purpose. The relay binary changes with every sekimore-gw release and
# nothing below depends on these three files, so a gateway bump invalidates only
# these layers — not node or the oh-my-zsh plugins, which is
# what made every bump a full re-pull.
# ---------------------------------------------------------------------------
COPY --from=sekimore-gw /usr/local/bin/sekimore-relay /usr/local/bin/sekimore-relay
# sgw-agent is the AI's command (#257): sekimore-relay agent with the env file and the token
# refresh built in, and `sgw-agent setup` is what the container needs from the gateway at every
# start (agent-setup.sh, ported). `sekimore` is its former name and execs it; sgw-post-start is
# the one line postStartCommand runs
COPY --from=sekimore-gw /usr/local/bin/sgw-agent /usr/local/bin/sgw-agent
COPY scripts/sekimore /usr/local/bin/sekimore
COPY scripts/sgw-post-start /usr/local/bin/sgw-post-start
RUN chmod +x /usr/local/bin/sgw-agent /usr/local/bin/sekimore-relay /usr/local/bin/sekimore /usr/local/bin/sgw-post-start
RUN mkdir -p /etc/sekimore-agent
# #742: `sgw-agent setup` installs the gateway's own sgw-agent here at every start, so the agent's
# command is the gateway's version without a rebuild of this image; the copy above stays for setup
# itself and for when the gateway serves none. Root's, and ahead of /usr/local/bin for every
# process (ENV) and for a login shell, whose /etc/profile assigns PATH (#60).
RUN install -d -m 0755 -o root -g root /opt/sekimore /opt/sekimore/bin \
 && printf '%s\n' \
      '# the gateway'"'"'s sgw-agent, installed by sgw-agent setup, ahead of the image'"'"'s (#742)' \
      'case ":$PATH:" in' \
      '  *":/opt/sekimore/bin:"*) ;;' \
      '  *) PATH="/opt/sekimore/bin:$PATH" ;;' \
      'esac' \
      'export PATH' \
    > /etc/profile.d/06-sekimore-agent.sh && chmod 0644 /etc/profile.d/06-sekimore-agent.sh
ENV PATH="/opt/sekimore/bin:${PATH}"

USER ${USERNAME}
WORKDIR /workspace
