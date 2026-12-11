# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# ---- the relay's manifests, without the relay's own version ----
# Every release changes the version in Cargo.toml and Cargo.lock, and those two files are the key
# of the layer that compiles the dependencies below: so every release compiled them again (121s
# of v0.3.2-beta.13's 423s amd64 build). Here they are copied with that one version set to 0.0.0,
# so the layer's key changes only when a dependency does, and a release can take it from the
# build cache (docker-publish.yml, release-cache.yml). The real files replace these before the
# relay itself is built, so the binary still says its version.
FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS relay-manifests
COPY relay/Cargo.toml relay/Cargo.lock /m/
RUN set -eu \
    && sed -i '0,/^version = /s/^version = .*/version = "0.0.0"/' /m/Cargo.toml \
    && sed -i '/^name = "sekimore-relay"$/{n;s/^version = .*/version = "0.0.0"/}' /m/Cargo.lock \
    && test "$(grep -c '^version = "0.0.0"$' /m/Cargo.toml)" -eq 1 \
    && test "$(grep -c '^version = "0.0.0"$' /m/Cargo.lock)" -eq 1

# ---- sekimore-relay (Rust) ----
# Build natively on the runner's CPU (BUILDPLATFORM) and cross-compile a static musl binary for
# TARGETARCH with cargo-zigbuild, because building arm64 under QEMU takes over 40 minutes.
# Being static musl, it does not depend on the glibc generation and works as-is when COPY --from'd
# into the devcontainer base image.
#
# Two stages: relay-deps (the toolchain and the compiled dependencies, what the build cache holds)
# and relay-builder (the relay itself, never cached across releases).
FROM --platform=$BUILDPLATFORM ghcr.io/rust-cross/cargo-zigbuild:0.24.1@sha256:3abe26afb5537ea225c223c6790c1bf056271ef51ea52d2c4e343c569c8f129a AS relay-deps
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
# Layer that compiles only the dependencies (just Cargo.toml/lock, with a dummy src); src changes
# do not invalidate it, nor does a version bump (relay-manifests above)
COPY --from=relay-manifests /m/Cargo.toml /m/Cargo.lock ./
# (every [[bin]] needs a source file for the manifest to load, or this layer builds nothing)
RUN mkdir -p src/bin && echo "fn main() {}" > src/main.rs \
    && echo "fn main() {}" > src/bin/sgw.rs && echo "fn main() {}" > src/bin/sgw_agent.rs \
    && cargo zigbuild --release --locked --target "$(cat /tmp/t)" || true \
    && rm -rf src

FROM relay-deps AS relay-builder
# The real manifests (the version the binary reports), the real sources, and the real build
# (dependencies are compiled above); drop the dummy artifacts so the binary is definitely rebuilt
COPY relay/Cargo.toml relay/Cargo.lock ./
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
# #751: the release signature of sgw-agent, which dev checks against the keys compiled into its
# own copy (src/agent_setup/agent_signing_keys.txt). The key comes as a BuildKit secret, so it is in
# no layer; the release build passes it and SGW_AGENT_SIGNATURE=required, so a release without it
# fails. Any other build (local, preview, CI) ships an empty sgw-agent.sig: the gateway then
# publishes no signature, and dev keeps its own sgw-agent.
COPY scripts/sign-sgw-agent.sh /usr/local/bin/sign-sgw-agent
ARG SGW_AGENT_SIGNATURE=optional
RUN --mount=type=secret,id=sgw_agent_signing_key \
    set -eu; k=/run/secrets/sgw_agent_signing_key; \
    if [ -s "$k" ]; then v="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n1)"; \
      [ -n "$v" ] || { echo "no version in Cargo.toml to sign sgw-agent with" >&2; exit 1; }; \
      sign-sgw-agent /sgw-agent "$v" "$(cut -d- -f1 /tmp/t)" "$k" src/agent_setup/agent_signing_keys.txt > /sgw-agent.sig; \
    elif [ "$SGW_AGENT_SIGNATURE" = required ]; then \
      echo "SGW_AGENT_SIGNATURE=required, and no sgw_agent_signing_key secret" >&2; exit 1; \
    else \
      : > /sgw-agent.sig; \
    fi


# ---- gateway ----
# Plain Debian, the release the packages below come from. Nothing in the gateway is Python since
# 0.3.0-alpha.8 (#571): what python:3.14-slim added on top of this image was the interpreter, its
# libraries and three packages, and the three are named below.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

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
# Keep it no older than the base image: a package the base already has at a newer version than the
# snapshot's is kept at the base's, and a version named below that only the base had resolves only
# while that base is the one in use.
ARG DEBIAN_SNAPSHOT=20261129T000000Z

# System package installation. Only what something in this image runs (#520):
#
# --no-install-recommends: Recommends are what brought git, a second Python, xauth, exim and
#   nftables in, none of which anything here calls. A package one of the lines below needs is
#   named on it, not left to arrive as a Recommends.
# docker-cli, not docker.io: the gateway runs two client commands against the socket it is given
#   (`docker network inspect`, `docker inspect`); it never runs a daemon, a build or a container.
#   docker.io is the engine (containerd, runc, buildx: ~220 MB) and depends on this same
#   docker-cli, so the `docker` binary is the one the image always had.
# What stays although nothing calls it, because a package below depends on it: Perl (squid ->
#   libdbi-perl), squid-langpack (squid-common), logrotate and cron (squid), systemd
#   (cron-daemon-common). squid-langpack's files stay too: they are Squid's error pages in each
#   language a client may ask for, 0.4 MB compressed, and without them such a client gets the
#   English page instead.
# Not here, because nothing in the gateway, `sgw` or the docs runs it: bind9-dnsutils (`dig`,
#   `nslookup`); `getent hosts` answers the question an operator in `sgw shell` asks (#540).
#
# What the Python base image used to bring, and is named here now (#571):
# ca-certificates: the roots `sekimore-relay` trusts (rustls-native-certs reads
#   /etc/ssl/certs) when it reaches GitHub and the upstream git, and the ones `openssl s_client`
#   checks against; also what lets apt below reach the snapshot over https
# netbase: /etc/protocols and /etc/services, which iptables, ipset and ssh look names up in
# tzdata is in the base image already (a TZ given to the container still names a zone).
#
# iptables: iptables-legacy (the gateway's own rules), iptables-nft / iptables-legacy (the host's
#   rules, run through nsenter); ipset: the per-domain allow sets
# iproute2: ip (addresses, the default route), ss (the compose healthcheck)
# procps: ps / top / pgrep, for an operator in `sgw shell` and for start-gateway.sh's stray Squid
# squid: the HTTP proxy; ulogd2: the firewall's block log
# openssh-client: ssh / ssh-add / ssh-keyscan / ssh-keygen, used when the relay reaches out to the upstream git
# openssl: the CLI, for `sekimore-relay check` (#206). Where rustls gets HandshakeFailure from a
#   TLS upstream proxy, `openssl s_client -brief` still completes — OpenSSL has the RSA key
#   exchange rustls does not — and names the protocol and cipher the proxy actually offers. The
#   relay itself links no OpenSSL; this is a diagnostic binary, invoked only by `check`.
#
# Two passes, because the base image has no CA certificates and so cannot check the snapshot's
# https certificate. The first fetches ca-certificates and its one dependency, openssl, over
# plain http: apt checks the index's signature against the keyring and every package against the
# index's hashes, so what it installs is exactly what https would have given, at the versions
# named. The second goes back to https and installs the rest.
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
    && sed -i 's#^URIs: https://#URIs: http://#' /etc/apt/sources.list.d/snapshot.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates=20250419+deb13u1 \
        openssl=3.5.9-1~deb13u1 \
    && sed -i 's#^URIs: http://#URIs: https://#' /etc/apt/sources.list.d/snapshot.sources \
    && rm -rf /var/lib/apt/lists/* \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        netbase=6.5 \
        iptables=1.8.11-2 \
        ipset=7.22-1+b1 \
        iproute2=6.15.0-1 \
        procps=2:4.0.4-9 \
        squid=6.13-2+deb13u4 \
        ulogd2=2.0.8-3 \
        docker-cli=26.1.5+dfsg1-9+deb13u1+b1 \
        openssh-client=1:10.0p1-7+deb13u4 \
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

# Working directory: the start scripts live under /app
WORKDIR /app

COPY config/ulogd.conf /etc/ulogd.conf
COPY entrypoint.sh /app/entrypoint.sh
COPY scripts/start-relay.sh /app/scripts/start-relay.sh
COPY scripts/start-gateway.sh /app/scripts/start-gateway.sh
# agent-setup.sh is shipped in the image so that sgw-devcontainer-base can COPY --from it
# (same tag as the relay binary => the two always match)
COPY agent-setup.sh /usr/local/share/sekimore/agent-setup.sh
# What an `sgw` from before 0.3.0-alpha.5 runs in the gateway (`python -m src.maint …`, and
# `python -c` to wait for it): a message saying to update `sgw`, rather than "python: not found".
# Not an interpreter: it runs nothing it is given, and exits 127 as a missing command would.
COPY scripts/no-python.sh /usr/local/bin/python

# sekimore-relay binary: the gateway's core, `serve` (the Web UI and the relay) and `maint`
COPY --from=relay-builder /sekimore-relay /usr/local/bin/sekimore-relay
# the AI's command for the dev container (#257); the base image copies it out of here
COPY --from=relay-builder /sgw-agent /usr/local/bin/sgw-agent
# its release signature (#751), served in /api/agent; empty in a build without the key
COPY --from=relay-builder /sgw-agent.sig /usr/local/bin/sgw-agent.sig

# Create data directories (relay state lives under /data/relay on the gateway-data volume)
RUN mkdir -p /data /data/relay /etc/sekimore /var/lib/sekimore /var/spool/squid /var/log/squid /var/log/ulog \
    && chmod 700 /data/relay

# Grant execution permission to entrypoint.sh
RUN chmod +x /app/entrypoint.sh /app/scripts/start-relay.sh /app/scripts/start-gateway.sh \
    /usr/local/bin/python /usr/local/share/sekimore/agent-setup.sh

# Initialize Squid cache directories
RUN squid -z || true

# Privileged mode required (for iptables, ipset operations)
# Specify cap_add: NET_ADMIN in docker-compose.yml
# For host-side iptables manipulation, privileged: true is required

# Expose Web UI port. 22 (git relay) / 8420 (relay API) / 443 (relay passthrough) are
# documentation only: agents reach them over internal-net; do not publish them to the host.
EXPOSE 8080 22 8420 443

# #743: what a plugin can ask of this gateway, read without running it: the sidecar protocol
# versions it speaks and the optional features it offers (relay/src/forge/sidecar.rs, a test
# holds them to the code)
LABEL io.sekimore.protocols="1" io.sekimore.features="targets,rule"

# Entrypoint (ulogd2, the relay and the Web UI, the gateway's core)
CMD ["/app/entrypoint.sh"]
