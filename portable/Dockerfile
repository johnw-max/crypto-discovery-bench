# Fixed amd64 image; do not silently convert this profile to ARM64.
FROM --platform=linux/amd64 python:3.12.16-slim-trixie@sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd
RUN rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list && \
    printf '%s\n' 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261222T000000Z/ trixie main' 'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20261222T000000Z/ trixie-security main' >/etc/apt/sources.list && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates curl xz-utils gcc gcc-14=14.2.0-19 gcc-14-x86-64-linux-gnu=14.2.0-19 libc6-dev binutils libssl-dev openssl && \
    rm -rf /var/lib/apt/lists/*
RUN set -eux; curl --fail --location --retry 3 --output /tmp/go.tar.gz https://go.dev/dl/go1.26.8.linux-amd64.tar.gz; \
    echo 'd0f743b33e8d8945e6b1f432edd15785c70507121d6e2a723b21285eddf8b57b  /tmp/go.tar.gz' | sha256sum -c -; \
    tar -C /opt -xzf /tmp/go.tar.gz; rm /tmp/go.tar.gz; \
    curl --fail --location --retry 3 --output /tmp/node.tar.xz https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz; \
    echo 'e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17  /tmp/node.tar.xz' | sha256sum -c -; \
    mkdir /opt/node; tar -C /opt/node --strip-components=1 -xJf /tmp/node.tar.xz; rm /tmp/node.tar.xz
ENV PATH=/opt/go/bin:/opt/node/bin:$PATH \
    GOTOOLCHAIN=local GOCACHE=/work/.cache/go-build GOPATH=/work/.go
RUN set -eux; \
    echo 'd9a2fa19c7ef8b57f420012c21f49f235c46f08a68c12077d9c753dbb6ccdc34  /opt/go/bin/go' | sha256sum -c -; \
    echo "a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f  $(readlink -f /usr/bin/gcc)" | sha256sum -c -; \
    python3 --version; go version; node --version; openssl version; gcc --version; \
    mkdir -p /work /opt/benchmark; chown 65532:65532 /work
COPY environments /opt/benchmark/environments
COPY portable /opt/benchmark/portable
COPY scenarios /opt/benchmark/scenarios
COPY specialty /opt/benchmark/specialty
COPY manifest.json /opt/benchmark/manifest.json
WORKDIR /work
USER 65532:65532
RUN python3 -I -B /opt/benchmark/portable/launch.py list --workspace /work
ENTRYPOINT ["python3","-I","-B","/opt/benchmark/portable/launch.py"]
CMD ["list","--workspace","/work"]
