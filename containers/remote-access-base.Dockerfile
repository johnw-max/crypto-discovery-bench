# Optional access layer. Supply an explicitly reviewed local Ubuntu 24.04 image.
# This step uses the distribution's signed APT source; it is not part of the offline runner.
ARG BASE
FROM ${BASE}
RUN set -eu; apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server openssh-client openssl python3 ca-certificates coreutils; rm -f /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_rsa_key.pub /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub; apt-get clean; rm -rf /var/lib/apt/lists/*; mkdir -p /run/sshd; dpkg-query -W openssh-client openssh-server openssl python3
