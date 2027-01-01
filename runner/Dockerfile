# The self-hosted runner image.
#
# The crate lives at the repository root and not in this directory, so the
# build context is the repository and the file is selected explicitly:
#
#     docker build -f runner/Dockerfile -t proton-pass-nix-runner .
#
# Only the files the entrypoint build needs are copied into the build stage.

FROM ghcr.io/nixos/nix:2.36.0@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470 AS nix

# The entrypoint binary is built inside the image, against the nixpkgs revision
# the tests already pin, so no binary is ever copied from a host. The build goes
# through the repository's package.nix, so the image and the flake cannot drift
# when the package's version or build flags change. The build is static: the
# Ubuntu stage below runs it without carrying a toolchain or a libc of its own
# along.
FROM ghcr.io/nixos/nix:2.36.0@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470 AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock package.nix ./
COPY tests/nixpkgs.nix ./tests/nixpkgs.nix
COPY src ./src

# `src` is the fileset the flake builds, and not this stage directory. The stage
# also holds package.nix and tests/nixpkgs.nix, which the crate does not build:
# passing the whole directory would give the source a store hash the flake does
# not give, and would put a tests directory in Cargo's crate root, where Cargo
# would look for integration tests the fileset does not carry. The build context
# admits the crate's files under `src` one by one, and nothing else, so an
# untracked file in that directory cannot change this source either.
#
# The Nix build runs without its sandbox and without build users: it already
# runs inside a container, where the sandbox has no privileges to set up.
RUN set -eu; \
    build='let pkgs = import ./tests/nixpkgs.nix { }; in pkgs.pkgsStatic.callPackage ./package.nix { src = pkgs.lib.fileset.toSource { root = ./.; fileset = pkgs.lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./src ]; }; }'; \
    nix --extra-experimental-features 'nix-command flakes' --option sandbox false \
        --option build-users-group '' \
        build --impure --no-link --print-out-paths --expr "$build" > /entrypoint-path; \
    cp "$(cat /entrypoint-path)/bin/runner-entrypoint" /runner-entrypoint

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

ARG RUNNER_VERSION=2.338.2
ARG TARGETARCH

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash ca-certificates curl git libicu74 libkrb5-3 liblttng-ust1t64 libssl3t64 unzip zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 runner \
    && useradd --uid 10001 --gid runner --create-home --shell /bin/bash runner \
    && install -d -o runner -g runner /opt/actions-runner /etc/nix \
    && printf '%s\n' \
        'experimental-features = nix-command flakes' \
        'build-users-group =' \
        'sandbox = false' \
        'system-features = nixos-test benchmark big-parallel' > /etc/nix/nix.conf

COPY --from=nix --chown=10001:10001 /nix/ /nix/

ENV HOME=/home/runner \
    NIX_REMOTE=local \
    NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/nix/var/nix/profiles/default/bin

WORKDIR /opt/actions-runner
USER runner

RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) arch=x64; sha=baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40 ;; \
        arm64) arch=arm64; sha=670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945 ;; \
        *) echo "Supported runner architectures: amd64 and arm64" >&2; exit 1 ;; \
    esac \
    && archive="actions-runner-linux-$arch-$RUNNER_VERSION.tar.gz" \
    && curl -fsSL --retry 3 -o "$archive" "https://github.com/actions/runner/releases/download/v$RUNNER_VERSION/$archive" \
    && printf '%s  %s\n' "$sha" "$archive" | sha256sum -c - \
    && tar --no-same-owner -xzf "$archive" \
    && rm "$archive" \
    && ./bin/Runner.Listener --version \
    && nix --version

COPY --from=build --chmod=0755 /runner-entrypoint /usr/local/bin/runner-entrypoint
ENTRYPOINT ["/usr/local/bin/runner-entrypoint"]
