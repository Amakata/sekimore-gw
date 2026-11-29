# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# ---- sekimore-relay (Rust) ----
# Build natively on the runner's CPU (BUILDPLATFORM) and cross-compile a static musl binary for
# TARGETARCH with cargo-zigbuild, because building arm64 under QEMU takes over 40 minutes.
# Being static musl, it does not depend on the glibc generation and works as-is when COPY --from'd
# into the devcontainer base image.
FROM --platform=$BUILDPLATFORM ghcr.io/rust-cross/cargo-zigbuild:0.23.4@sha256:d8313491ec5798de0633fdc1c5753761bff79967bea69076020dc78121b2cca8 AS relay-builder
ARG TARGETARCH
WORKDIR /build
# Install the toolchain version from rust-toolchain.toml first (a layer source changes do not invalidate)
COPY relay/rust-toolchain.toml ./
RUN CHANNEL="$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)" \
    && rustup toolchain install "$CHANNEL" --profile minimal --component rustfmt --component clippy \
    && rustup target add --toolchain "$CHANNEL" x86_64-unknown-linux-musl aarch64-unknown-linux-musl
RUN case "$TARGETARCH" in \
      amd64) echo x86_64-unknown-linux-musl > /tmp/t ;; \
      arm64) echo aarch64-unknown-linux-musl > /tmp/t ;; \
      *) echo "unsupported TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
    esac
# Layer that compiles only the dependencies (just Cargo.toml/lock, with a dummy src); src changes do not invalidate it
COPY relay/Cargo.toml relay/Cargo.lock ./
# (every [[bin]] needs a source file for the manifest to load, or this layer builds nothing)
RUN mkdir -p src/bin && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/sgw.rs && echo "fn main() {}" > src/bin/sgw_agent.rs \
    && cargo zigbuild --release --locked --target "$(cat /tmp/t)" || true \
    && rm -rf src
# Copy the real sources and do the real build (dependencies are cached above); drop the dummy artifacts so the binary is definitely rebuilt
COPY relay/src ./src
# The sekimore guide (usage notes for AI agents) and the CLI locale dictionaries are embedded
# in the binary via include_str!, so both have to be here before the build
COPY relay/share ./share
COPY relay/locales ./locales
RUN T="$(cat /tmp/t)" \
    && rm -f "target/$T/release/deps/sekimore_relay"* "target/$T/release/sekimore-relay" \
             "target/$T/release/deps/sgw_agent"* "target/$T/release/sgw-agent" 2>/dev/null || true; \
    cargo zigbuild --release --locked --target "$T" \
    && install -m 0755 "target/$T/release/sekimore-relay" /sekimore-relay \
    && install -m 0755 "target/$T/release/sgw-agent" /sgw-agent

# ---- uv ----
# What installs the Python dependencies below. Only the build runs it: the two RUNs that need it
# bind-mount the binary from this stage, so it is in no layer of the image (#540). Installed with
# pip into the image, as it used to be, it was 32 MB that nothing ran after the build, at whatever
# version PyPI served that day. Pinned here, Dependabot's docker updater moves it with the base image.
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

# ---- gateway ----
FROM python:3.14-slim@sha256:a2b82f3c48559aa0a8446d9af49826b6e2b2016f4cd2afabfe6013ec53729170

# No bytecode in this image, and none written at runtime. A .pyc carries its source's mtime inside
# the header, so a layer holding one gets a new digest every build and every deployment re-pulls
# it (#97). Precompiling with a hash instead worked, but is a mechanism to keep right; having no
# .pyc at all is a problem that does not exist. The cost is compiling on first import — measured
# at ~360 ms for the whole gateway, once per start, for a process that runs for weeks.
ENV PYTHONDONTWRITEBYTECODE=1

# The Debian archive as of one moment, so a rebuild of this commit installs what the last one did.
#
# The base image is pinned by digest, but everything installed on top of it was not: `apt-get
# update` takes whatever Debian is serving that day. Two releases apart, this layer moved by 1,275
# bytes and every consumer re-pulled 160 MB of identical content. Naming versions alone does not
# fix it — the ~100 transitive dependencies would still float, and a named version disappears from
# the archive within weeks of being superseded. The snapshot is what makes both hold.
#
# **Bumping this is how security updates arrive.** Nothing reaches this image between bumps. Do it
# on a schedule, not when something breaks; `tools/tests/supply_chain_pins.rs` fails once it is stale.
ARG DEBIAN_SNAPSHOT=20261020T000000Z

# System package installation. Only what something in this image runs (#520):
#
# --no-install-recommends: Recommends are what brought git, a second Python (Debian's 3.13 beside
#   the image's own), xauth, exim and nftables in, none of which anything here calls. A package
#   one of the lines below needs is named on it, not left to arrive as a Recommends.
# docker-cli, not docker.io: the gateway runs two client commands against the socket it is given
#   (`docker network inspect`, `docker inspect`); it never runs a daemon, a build or a container.
#   docker.io is the engine (containerd, runc, buildx: ~220 MB) and depends on this same
#   docker-cli, so the `docker` binary is the one the image always had.
# What stays although nothing calls it, because a package below depends on it: Perl (squid ->
#   libdbi-perl), squid-langpack (squid-common), logrotate and cron (squid), systemd
#   (cron-daemon-common). ca-certificates (squid's Recommends) comes with the base image.
#   squid-langpack's files stay too: they are Squid's error pages in each language a client may
#   ask for, 0.4 MB compressed, and without them such a client gets the English page instead.
# Not here, because nothing in the gateway, `sgw` or the docs runs it: bind9-dnsutils (`dig`,
#   `nslookup`). It was kept for an operator in `sgw shell`; `getent hosts` and the gateway's
#   own dnspython (`python -c "import dns.resolver; …"`) answer the same questions (#540).
#
# iptables: iptables-legacy (the gateway's own rules), iptables-nft / iptables-legacy (the host's
#   rules, run through nsenter); ipset: the per-domain allow sets
# iproute2: ip (addresses, the default route), ss (the compose healthcheck)
# procps: ps / top / pgrep, for an operator in `sgw shell`; nothing in the gateway calls them
# squid: the HTTP proxy; ulogd2: the firewall's block log
# openssh-client: ssh / ssh-add / ssh-keyscan / ssh-keygen, used when the relay reaches out to the upstream git
# openssl: the CLI, for `sekimore-relay check` (#206). Where rustls gets HandshakeFailure from a
#   TLS upstream proxy, `openssl s_client -brief` still completes — OpenSSL has the RSA key
#   exchange rustls does not — and names the protocol and cipher the proxy actually offers. The
#   relay itself links no OpenSSL; this is a diagnostic binary, invoked only by `check`.
RUN set -eu \
    # Fail here rather than inside apt if the base image ever stops shipping the keyring: the
    # snapshot is still signature-verified, and a missing key must not degrade to trusting less.
    && test -f /usr/share/keyrings/debian-archive-keyring.gpg \
    && rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list \
    && printf '%s\n' \
        'Types: deb' \
        "URIs: https://snapshot.debian.org/archive/debian/${DEBIAN_SNAPSHOT}" \
        'Suites: trixie' \
        'Components: main' \
        'Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg' \
        > /etc/apt/sources.list.d/snapshot.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        iptables=1.8.11-2 \
        ipset=7.22-1+b1 \
        iproute2=6.15.0-1 \
        procps=2:4.0.4-9 \
        squid=6.13-2+deb13u3 \
        ulogd2=2.0.8-3 \
        docker-cli=26.1.5+dfsg1-9+deb13u1 \
        openssh-client=1:10.0p1-7+deb13u4 \
        openssl=3.5.7-1~deb13u3 \
    && rm -rf /var/lib/apt/lists/* \
    # Everything below records *that a build happened*, not anything the gateway reads. Left in,
    # they are the whole reason an unchanged 160 MB layer gets a new digest every release and
    # every deployment re-pulls it (#97). Measured: these were the only files whose contents
    # differed between 0.2.21 and 0.2.22 — metadata was already identical, so BuildKit's
    # timestamp normalisation had done its half.
    #
    # machine-id must be *empty*, not absent: systemd and dbus treat an empty one as
    # "first boot, generate at runtime", while a missing one is an error. dbus is no longer
    # installed (it came with docker.io), so its directory is only there if something brings it back.
    && : > /etc/machine-id \
    && { [ ! -d /var/lib/dbus ] || : > /var/lib/dbus/machine-id; } \
    && rm -f /var/log/alternatives.log /var/log/dpkg.log \
             /var/log/apt/history.log /var/log/apt/term.log \
             /var/cache/ldconfig/aux-cache

# Working directory
WORKDIR /app

# Dependencies first, from the lock alone. The source arrives after, so editing it does not
# rebuild site-packages — the same shape the relay-builder stage above uses for cargo.
#
# The manifests are bind-mounted, not COPY'd, and the project is left out of the install. Both for
# #97: a COPY is a layer, and pyproject.toml carries the version, so that layer moved every
# release; and `uv pip install .` — even with a stand-in package — wrote the project's own
# dist-info, version and all, into site-packages, so *this* layer moved by a few bytes every
# release too, with not one dependency changed. What this RUN leaves behind now is the
# dependencies and nothing that knows which release it is.
#
# --no-cache keeps /root/.cache/uv out of the image. It is size-neutral — uv hardlinks from the
# cache into site-packages, so the bytes were never duplicated — but a cache directory in an image
# that never installs again is clutter, and one less thing to explain in a layer diff.
#
# uv itself is bind-mounted from its stage, like the manifests (#540). pip, which the base image
# ships, goes here too: nothing in the image installs anything after this line. Its bytes stay in
# the base image's layer, so this saves nothing to pull; it takes an unused installer off the
# gateway's PATH.
RUN --mount=type=bind,source=pyproject.toml,target=/app/pyproject.toml \
    --mount=type=bind,source=uv.lock,target=/app/uv.lock \
    --mount=type=bind,source=README.md,target=/app/README.md \
    --mount=type=bind,from=uv,source=/uv,target=/usr/local/bin/uv \
    uv export --frozen --no-dev --no-emit-project --quiet -o /tmp/requirements.txt \
    && uv pip install --system --no-cache -r /tmp/requirements.txt \
    && uv pip uninstall --system --no-cache pip \
    # the base image's `pip -> pip3` link, which pip's own record does not list
    && rm -f /usr/local/bin/pip \
    && rm -f /tmp/requirements.txt \
    # uv does not compile bytecode today; this holds if that default ever changes
    && find /usr/local/lib/python3.14/site-packages -name '__pycache__' -type d -prune -exec rm -rf {} +

# The project itself, and everything that changes with it
COPY pyproject.toml .
COPY README.md .
COPY src/ ./src/
COPY config/ulogd.conf /etc/ulogd.conf
COPY entrypoint.sh /app/entrypoint.sh
COPY scripts/start-relay.sh /app/scripts/start-relay.sh
COPY scripts/start-gateway.sh /app/scripts/start-gateway.sh
# agent-setup.sh is shipped in the image so that sgw-devcontainer-base can COPY --from it
# (same tag as the relay binary => the two always match)
COPY agent-setup.sh /usr/local/share/sekimore/agent-setup.sh
# The gw:* mise tasks, for the same reason: the operator's interface belongs to the gateway, not
# to a copy in every project's mise.toml. A project reads one out of the image (or COPY --from's
# it) and includes it, so the tasks and the relay that serves them always come from one release.
# Two languages, as with agent-guide.{en,ja}.md: the descriptions are what `mise tasks` prints on
# the operator's terminal. The task set is the same in both, and a test holds them to that.
RUN --mount=type=bind,from=uv,source=/uv,target=/usr/local/bin/uv \
    uv pip install --system --no-cache --no-deps . \
    && find /usr/local/lib/python3.14/site-packages /app/src -name '__pycache__' -type d -prune -exec rm -rf {} +

# sekimore-relay binary (starts only when config.yml has a git-relay handler)
COPY --from=relay-builder /sekimore-relay /usr/local/bin/sekimore-relay
# the AI's command for the dev container (#257); the base image copies it out of here
COPY --from=relay-builder /sgw-agent /usr/local/bin/sgw-agent

# Create data directories (relay state lives under /data/relay on the gateway-data volume)
RUN mkdir -p /data /data/relay /etc/sekimore /var/spool/squid /var/log/squid /var/log/ulog \
    && chmod 700 /data/relay

# Grant execution permission to entrypoint.sh
RUN chmod +x /app/entrypoint.sh /app/scripts/start-relay.sh /app/scripts/start-gateway.sh /usr/local/share/sekimore/agent-setup.sh

# Initialize Squid cache directories
RUN squid -z || true

# Privileged mode required (for iptables, ipset operations)
# Specify cap_add: NET_ADMIN in docker-compose.yml
# For host-side iptables manipulation, privileged: true is required

# Expose Web UI port. 22 (git relay) / 8420 (relay API) / 443 (relay passthrough) are
# documentation only: agents reach them over internal-net; do not publish them to the host.
EXPOSE 8080 22 8420 443

# Entrypoint (ulogd2 + relay + Web UI + Main app)
CMD ["/app/entrypoint.sh"]
