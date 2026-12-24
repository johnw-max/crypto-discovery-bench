ARG BASE
FROM ${BASE}
USER root
# Build only from an operator-selected local, reviewed Linux OpenSSH/Python base.
# No package installation, network fetch, or private key is part of this build.
RUN set -eu; test -x /usr/bin/ssh; command -v python3; command -v useradd; command -v groupadd; \
    if getent passwd 65532 || getent passwd fixture-scanner || getent group 65532 || getent group fixture-scanner; then echo "reference scanner identity already allocated" >&2; exit 1; fi; \
    groupadd --gid 65532 fixture-scanner; \
    useradd --uid 65532 --gid 65532 --home-dir /tmp --no-create-home --shell /usr/sbin/nologin fixture-scanner; \
    test "$(getent passwd 65532 | cut -d: -f1,3,4)" = "fixture-scanner:65532:65532"; \
    test "$(getent group 65532 | cut -d: -f1,3)" = "fixture-scanner:65532"
COPY remote_verify.py remote_reference_client.py /opt/reference/
USER 65532:65532
RUN ["/usr/bin/python3", "-B", "-c", "import sys; sys.path.insert(0, '/opt/reference'); from remote_reference_client import actual_identity; actual_identity()"]
ENTRYPOINT ["/usr/bin/python3","-B","/opt/reference/remote_reference_client.py"]
