# syntax=docker/dockerfile:1
# Image of the Ostena core (ADR-0027): the static musl release binary, the
# portal embedded in it, and nothing else. No shell, no package manager, no
# libc: the base is `scratch`. Built without network access from a binary
# built beforehand (packaging/docker/build-image.sh).
#
# The binary carries the file capability cap_linux_immutable, permitted and
# not effective (set by build-image.sh): the only one the core needs, for
# write-once sealed files (core.audit.worm, ADR-0012), raised by the core
# only on the thread that sets the attributes. It is granted only if the
# container keeps the capability in its bounding set (cap_add) and runs
# without no-new-privileges; otherwise the binary runs without it, and the
# core refuses to start with worm = "required" (REC-E006).
FROM scratch

ARG OSTENA_VERSION=0.0.0
ARG OSTENA_REVISION=unknown
ARG SOURCE_DATE_EPOCH=0

# The whole file system in one archive made by build-image.sh, so that its
# owners, modes, times and the file capability of the binary are exact
# (COPY would apply --chmod and --chown to the parent directories too):
#   /usr/local/bin/ostena   root 0555, cap_linux_immutable=p
#   /etc/passwd, /etc/group root 0444: names for the uids, the same as in
#                           the PostgreSQL image, so that peer authentication
#                           on the shared socket names them (ADR-0011)
#   /etc/ostena             root 0755: the configuration, mounted read-only
#   /etc/ostena/keys        ostena 0700: the private keys (a volume or secrets)
#   /var/lib/ostena         ostena 0700: the state (transcripts, recordings)
#   /tmp                    1777
# A named volume mounted on a directory of the image takes its owner and mode.
ADD rootfs.tar /

LABEL org.opencontainers.image.title="ostena" \
      org.opencontainers.image.description="Ostena core and web portal (no agent)" \
      org.opencontainers.image.source="https://github.com/Phdhebde/Ostena" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.version="${OSTENA_VERSION}" \
      org.opencontainers.image.revision="${OSTENA_REVISION}"

# 8443 tunnel of the agents (UDP QUIC and TCP fallback), 8444 enrollment
# (UDP), 8445 ostena login, 8446 portal and REST API.
EXPOSE 8443/udp 8443/tcp 8444/udp 8445/tcp 8446/tcp
USER 10001:10000
WORKDIR /var/lib/ostena
ENTRYPOINT ["/usr/local/bin/ostena"]
CMD ["core", "run", "--config", "/etc/ostena/ostena.toml"]
