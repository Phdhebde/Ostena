# syntax=docker/dockerfile:1
# Tools of the test environment (compose.yaml at the root of the repository,
# ADR-0027): the ostena binary of the core image, a shell and OpenSSH. One
# image for the preparation, the Linux gateway agent and the SSH target.
# Tests only: never published, never for production, where the agent is
# installed on its own machine.
ARG OSTENA_CORE_IMAGE=ghcr.io/phdhebde/ostena-core:main
ARG BASE_IMAGE=docker.io/library/ubuntu:24.04
FROM ${OSTENA_CORE_IMAGE} AS core

FROM ${BASE_IMAGE}
# The same uids as the images of the core and of PostgreSQL (peer
# authentication on the shared socket), and the account of the SSH target.
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      iproute2 openssh-server qrencode \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && groupadd --gid 10000 ostena_db \
 && useradd --uid 10001 --gid 10000 --no-create-home --shell /usr/sbin/nologin ostena \
 && useradd --create-home --shell /bin/bash --password '*' testeur \
 && install -d -m 0755 /etc/ostena /run/sshd /lab \
 && install -d -m 0700 /ceremony \
 && install -d -o ostena -g ostena_db -m 0700 /etc/ostena/keys /var/lib/ostena-agent
COPY --from=core /usr/local/bin/ostena /usr/local/bin/ostena
COPY --chmod=0555 test-lab.sh /usr/local/bin/test-lab
ENTRYPOINT ["/usr/local/bin/test-lab"]
