# syntax=docker/dockerfile:1
# PostgreSQL 16 for Ostena (ADR-0027): the official Alpine image, pinned by
# digest, with only what the core needs added:
#   - the system accounts of the core with the uids of the Ostena image,
#     so that peer authentication on the shared socket names them;
#   - a pg_hba.conf with peer on the Unix socket only, and no TCP listener.
# The digest is the multi-architecture index of postgres:16-alpine.
ARG POSTGRES_IMAGE=docker.io/library/postgres:16-alpine@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d
FROM ${POSTGRES_IMAGE}

# Same uids and gid as packaging/docker/ostena/passwd and group. The
# accounts have no shell, no home and no password: they only give a name to
# a uid. Written directly (not adduser), so that /etc/shadow keeps no date
# and the image stays reproducible.
RUN printf 'ostena_db:x:10000:postgres,ostena,ostena_admin\n' >> /etc/group \
 && printf 'ostena:x:10001:10000:Ostena service:/nonexistent:/sbin/nologin\n' >> /etc/passwd \
 && printf 'ostena_admin:x:10002:10000:Ostena migrations:/nonexistent:/sbin/nologin\n' >> /etc/passwd \
 && rm -rf /docker-entrypoint-initdb.d /usr/local/bin/docker-entrypoint.sh /usr/local/bin/docker-ensure-initdb.sh \
 && install -d -m 0755 /etc/postgresql-ostena \
 && install -d -o postgres -g ostena_db -m 0750 /var/run/postgresql

COPY --chmod=0444 pg_hba.conf /etc/postgresql-ostena/pg_hba.conf
COPY --chmod=0555 entrypoint.sh /usr/local/bin/postgres-ostena

ENV PGDATA=/var/lib/postgresql/data
USER postgres
VOLUME ["/var/lib/postgresql/data", "/var/run/postgresql"]
STOPSIGNAL SIGINT
ENTRYPOINT ["/usr/local/bin/postgres-ostena"]
