# syntax=docker/dockerfile:1
# Test collector of the laboratory SIEM (plan M3, line 12; ADR-0012,
# docs/exploitation/siem.md): an RFC 5425 syslog over TLS listener that
# keeps what the core sends, for `ostena audit verify-siem`. Not part of the
# product, never shipped to a site: it stands for the customer's SIEM.
#
# The static musl build of the example siem_collector of ostena-audit, and
# nothing else: no shell, no libc, base `scratch`. Built without network
# access by packaging/docker/build-image.sh siem <binary>.
FROM scratch

ARG OSTENA_REVISION=unknown

# The whole file system in one archive made by build-image.sh:
#   /usr/local/bin/siem-collector  root 0555
#   /etc/siem                      root 0755: certificate and key (a volume)
#   /var/lib/siem                  10003:10000 0750: what was received (a
#                                  volume, which takes this owner and mode)
ADD rootfs.tar /

LABEL org.opencontainers.image.title="ostena-siem-lab" \
      org.opencontainers.image.description="Laboratory SIEM collector of Ostena (tests only, not the product)" \
      org.opencontainers.image.source="https://github.com/Phdhebde/Ostena" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later" \
      org.opencontainers.image.revision="${OSTENA_REVISION}"

EXPOSE 6514/tcp
USER 10003:10000
WORKDIR /var/lib/siem
ENTRYPOINT ["/usr/local/bin/siem-collector"]
CMD ["--listen", "0.0.0.0:6514", "--certificate", "/etc/siem/siem.pem", "--key", "/etc/siem/siem.key", "--out", "/var/lib/siem/received.syslog"]
