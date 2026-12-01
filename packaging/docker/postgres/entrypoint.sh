#!/bin/sh
# Entrypoint of the PostgreSQL image of Ostena (ADR-0027).
#
# Creates the cluster on first start, then runs the server on the Unix
# socket only (no TCP listener), with the pg_hba.conf of the image: peer
# authentication only. The account names of the clients are resolved
# here, in /etc/passwd of this image: the uids of the Ostena image must
# be the same (ostena 10001, ostena_admin 10002).
set -eu

: "${PGDATA:=/var/lib/postgresql/data}"

if [ "$(id -u)" = 0 ]; then
    echo "postgres-ostena: refuse to run as root" >&2
    exit 1
fi

if [ ! -s "$PGDATA/PG_VERSION" ]; then
    initdb --pgdata="$PGDATA" --username=postgres \
        --auth-local=peer --auth-host=reject \
        --encoding=UTF8 --locale=C.UTF-8 --data-checksums >/dev/null
    echo "postgres-ostena: cluster created in $PGDATA"
fi

exec postgres \
    -c listen_addresses='' \
    -c unix_socket_directories=/var/run/postgresql \
    -c unix_socket_group=ostena_db \
    -c unix_socket_permissions=0770 \
    -c hba_file=/etc/postgresql-ostena/pg_hba.conf \
    -c log_connections=on \
    -c log_disconnections=on \
    "$@"
