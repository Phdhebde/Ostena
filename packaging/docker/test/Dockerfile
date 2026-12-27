# syntax=docker/dockerfile:1
# Tools of the test environment (compose.yaml at the root of the repository,
# ADR-0027): the ostena binary of the core image, a shell and OpenSSH. One
# image (lab) for the preparation, the Linux gateway agent, the SSH target
# and the test bench of the web applications; another (browser) for the
# isolated browser of the agent, ten times larger; a third (desktop) for the
# VNC target. Tests only: never
# published, never for production, where the agent is installed on its own
# machine.
ARG OSTENA_CORE_IMAGE=ghcr.io/phdhebde/ostena-core:main
ARG BASE_IMAGE=docker.io/library/ubuntu:24.04
ARG BROWSER_BASE_IMAGE=docker.io/library/debian:12-slim
FROM ${OSTENA_CORE_IMAGE} AS core

# The service of the isolated browser (ADR-0013), under its own account.
FROM ${BROWSER_BASE_IMAGE} AS browser
USER root
# A base image that already has Chromium spares the network.
RUN if [ ! -x /usr/lib/chromium/chromium ]; then \
      apt-get update -qq \
      && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends chromium fonts-dejavu-core \
      && rm -rf /var/lib/apt/lists/*; \
    fi \
 && groupadd --gid 10000 ostena_db \
 && useradd --uid 10001 --gid 10000 --no-create-home --shell /usr/sbin/nologin ostena \
 && useradd --uid 10003 --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin ostena-web \
 && install -d /etc/ostena \
 && install -d -o ostena-web -g ostena-web -m 0711 /run/ostena-webiso \
 && install -d -o ostena -g ostena_db -m 0711 /run/ostena-egress
COPY --from=core /usr/local/bin/ostena /usr/local/bin/ostena
COPY --chmod=0444 webiso.toml /etc/ostena/webiso.toml
USER ostena-web
ENTRYPOINT ["/usr/local/bin/ostena", "webiso", "run"]

FROM ${BASE_IMAGE} AS lab
# The same uids as the images of the core and of PostgreSQL (peer
# authentication on the shared socket), and the account of the SSH target.
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      curl iproute2 openssh-server openssl python3 qrencode sudo \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && groupadd --gid 10000 ostena_db \
 && useradd --uid 10001 --gid 10000 --no-create-home --shell /usr/sbin/nologin ostena \
 && useradd --uid 10003 --user-group --no-create-home --shell /usr/sbin/nologin ostena-web \
 && useradd --create-home --shell /bin/bash --password '*' testeur \
 && useradd --create-home --shell /bin/bash --password '*' exploit \
 && useradd --create-home --shell /bin/bash --password '*' operateur \
 && useradd --create-home --shell /bin/sh --password '*' ostena-rotation \
 && echo 'ostena-rotation ALL=(root) NOPASSWD: /usr/sbin/chpasswd ""' > /etc/sudoers.d/ostena-rotation \
 && chmod 0440 /etc/sudoers.d/ostena-rotation \
 && install -d -m 0755 /etc/ostena /run/sshd /lab /vault /etc/ssh/principals \
 && ln -s /vault/vault.toml /etc/ostena/vault.toml \
 && install -d -m 0700 /ceremony \
 && install -d -o ostena -g ostena_db -m 0700 /etc/ostena/keys /var/lib/ostena-agent \
 && install -d -o ostena-web -g ostena-web -m 0711 /run/ostena-webiso \
 && install -d -o ostena -g ostena_db -m 0711 /run/ostena-egress
COPY --from=core /usr/local/bin/ostena /usr/local/bin/ostena
COPY --chmod=0555 test-lab.sh /usr/local/bin/test-lab
COPY --chmod=0555 accounts.py bench.py bench.html server-console.py /opt/ostena-test/
ENTRYPOINT ["/usr/local/bin/test-lab"]

# The directory of a company (OpenLDAP), for the accounts that are not Ostena's.
FROM lab AS directory
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends ldap-utils slapd \
 && rm -rf /var/lib/apt/lists/* /var/lib/ldap/* /etc/ldap/slapd.d \
 && install -d -o openldap -g openldap -m 0755 /var/run/slapd

# A Linux desktop behind VNC.
FROM lab AS desktop
RUN apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
      fonts-dejavu-core galculator icewm mousepad pcmanfm tigervnc-standalone-server tigervnc-tools xterm \
 && rm -rf /var/lib/apt/lists/* \
 && install -d -m 1777 /tmp/.X11-unix
