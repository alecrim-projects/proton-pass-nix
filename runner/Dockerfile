FROM ghcr.io/nixos/nix:2.36.0@sha256:746280551ddc1c72177d1a597c05eacac86dfaa18d5d649bf86411278bcd5470 AS nix

FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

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

COPY --chmod=0755 entrypoint.sh /usr/local/bin/runner-entrypoint
ENTRYPOINT ["/usr/local/bin/runner-entrypoint"]
