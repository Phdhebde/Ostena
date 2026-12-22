#!/usr/bin/env bash
# Builds the container images of Ostena (ADR-0027), without network access
# for the core image.
#
#   packaging/docker/build-image.sh core <static musl binary> [--oci <file>]
#   packaging/docker/build-image.sh postgres [--oci <file>]
#   packaging/docker/build-image.sh siem <static musl binary> [--oci <file>]
#
# core: the image `ostena/core:<version>`, FROM scratch, with the given
#   binary (the release artifact ostena-x86_64-unknown-linux-musl, portal
#   embedded). The script refuses a binary that is not static. It sets the
#   file capability cap_linux_immutable=p on the copy put in the image (needs
#   setcap and root, or sudo).
# postgres: the image `ostena/postgres:16`, from the official image pinned
#   by digest in postgres/Dockerfile (to be loaded beforehand in an
#   isolated environment: `docker load`).
# siem: the image `ostena/siem-lab:lab` of the laboratory SIEM collector
#   (tests only, never shipped), FROM scratch, with the static musl build of
#   `cargo build --release -p ostena-audit --example siem_collector`.
#
# Reproducible: the timestamps of the layers and of the image config are set
# to SOURCE_DATE_EPOCH (default: date of the last commit), so two builds of
# the same inputs give the same image digest.
#
# Variables:
#   OSTENA_IMAGE_TAG   tag of the images (default: version of the binary for
#                      core, 16 for postgres, lab for siem)
#   POSTGRES_IMAGE     base image of postgres (default: the pinned digest)
#   SOURCE_DATE_EPOCH  timestamp of the image (Unix seconds)
#
# Exit codes: 0 image built, 1 build refused or failed, 2 usage.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
usage() { sed -n '4,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
die() { echo "build-image: $*" >&2; exit 1; }

[ $# -ge 1 ] || usage
kind="$1"; shift
binary=""
if [ "$kind" = core ] || [ "$kind" = siem ]; then
  [ $# -ge 1 ] || usage
  binary="$1"; shift
fi
oci=""
while [ $# -gt 0 ]; do
  case "$1" in
    --oci) [ $# -ge 2 ] || usage; oci="$2"; shift 2 ;;
    *) usage ;;
  esac
done

command -v docker >/dev/null || die "docker absent"
: "${SOURCE_DATE_EPOCH:=$(git -C "$repo" log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH
revision="$(git -C "$repo" rev-parse HEAD 2>/dev/null || echo unknown)"

# The output: loaded in the local store, or an OCI archive (needs a builder
# that exports OCI: the containerd image store, or a docker-container
# builder).
outputs=(--output "type=docker,rewrite-timestamp=true")
if [ -n "$oci" ]; then
  outputs=(--output "type=oci,dest=$oci,rewrite-timestamp=true")
fi

ctx="$(mktemp -d "${TMPDIR:-/tmp}/ostena-image.XXXXXX")"
trap 'rm -rf "$ctx"' EXIT

case "$kind" in
  core)
    [ -f "$binary" ] || die "binaire absent : $binary"
    # A static binary only: the image has no libc and no loader.
    info="$(file -b "$binary")"
    case "$info" in
      *"static-pie linked"*|*"statically linked"*) ;;
      *) die "binaire non statique ($info) : construisez la cible x86_64-unknown-linux-musl" ;;
    esac
    version="$("$binary" --version | awk '{print $2}')"
    tag="${OSTENA_IMAGE_TAG:-$version}"
    # The file system of the image (see ostena/Dockerfile).
    root="$ctx/root"
    install -d -m 0755 "$root/etc/ostena" "$root/usr/local/bin" "$root/var/lib"
    install -d -m 0700 "$root/etc/ostena/keys" "$root/var/lib/ostena"
    install -d -m 1777 "$root/tmp"
    install -m 0555 "$binary" "$root/usr/local/bin/ostena"
    install -m 0444 "$here/ostena/passwd" "$here/ostena/group" "$root/etc/"
    # The only capability of the core (core.audit.worm, ADR-0012), as a file
    # capability: Docker gives no ambient capability to a non-root user.
    SUDO=""
    [ "$(id -u)" -eq 0 ] || SUDO="sudo"
    command -v setcap >/dev/null || die "setcap absent (paquet libcap2-bin)"
    $SUDO setcap cap_linux_immutable=p "$root/usr/local/bin/ostena"
    getcap "$root/usr/local/bin/ostena" | grep -q cap_linux_immutable \
      || die "capacité non posée sur le binaire"
    # Deterministic archive: sorted names, fixed times and owners, no atime
    # or ctime, the capability kept as an extended attribute.
    tar_opts=(--format=pax --sort=name --mtime="@$SOURCE_DATE_EPOCH" --numeric-owner
      --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime
      --xattrs --xattrs-include=security.capability -C "$root")
    tar "${tar_opts[@]}" --owner=0 --group=0 --no-recursion -cf "$ctx/rootfs.tar" \
      etc etc/group etc/ostena etc/passwd tmp usr usr/local usr/local/bin \
      usr/local/bin/ostena var var/lib
    tar "${tar_opts[@]}" --owner=10001 --group=10000 --no-recursion -rf "$ctx/rootfs.tar" \
      etc/ostena/keys var/lib/ostena
    $SUDO rm -rf "$root"
    cp "$here/ostena/Dockerfile" "$ctx/"
    touch -d "@$SOURCE_DATE_EPOCH" "$ctx/Dockerfile" "$ctx/rootfs.tar"
    docker buildx build --network none --platform linux/amd64 \
      --build-arg "OSTENA_VERSION=$version" \
      --build-arg "OSTENA_REVISION=$revision" \
      --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
      --tag "ostena/core:$tag" "${outputs[@]}" "$ctx"
    echo "image ostena/core:$tag (binaire $version, révision $revision)"
    ;;
  postgres)
    tag="${OSTENA_IMAGE_TAG:-16}"
    cp "$here/postgres/Dockerfile" "$here/postgres/pg_hba.conf" "$here/postgres/entrypoint.sh" "$ctx/"
    find "$ctx" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
    build_args=(--build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH")
    [ -z "${POSTGRES_IMAGE:-}" ] || build_args+=(--build-arg "POSTGRES_IMAGE=$POSTGRES_IMAGE")
    docker buildx build --platform linux/amd64 "${build_args[@]}" \
      --tag "ostena/postgres:$tag" "${outputs[@]}" "$ctx"
    echo "image ostena/postgres:$tag"
    ;;
  siem)
    [ -f "$binary" ] || die "binaire absent : $binary"
    info="$(file -b "$binary")"
    case "$info" in
      *"static-pie linked"*|*"statically linked"*) ;;
      *) die "binaire non statique ($info) : construisez la cible x86_64-unknown-linux-musl" ;;
    esac
    tag="${OSTENA_IMAGE_TAG:-lab}"
    root="$ctx/root"
    install -d -m 0755 "$root/etc/siem" "$root/usr/local/bin" "$root/var/lib"
    install -d -m 0750 "$root/var/lib/siem"
    install -m 0555 "$binary" "$root/usr/local/bin/siem-collector"
    tar_opts=(--format=pax --sort=name --mtime="@$SOURCE_DATE_EPOCH" --numeric-owner
      --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime -C "$root")
    tar "${tar_opts[@]}" --owner=0 --group=0 --no-recursion -cf "$ctx/rootfs.tar" \
      etc etc/siem usr usr/local usr/local/bin usr/local/bin/siem-collector var var/lib
    tar "${tar_opts[@]}" --owner=10003 --group=10000 --no-recursion -rf "$ctx/rootfs.tar" \
      var/lib/siem
    rm -rf "$root"
    cp "$here/siem/Dockerfile" "$ctx/"
    touch -d "@$SOURCE_DATE_EPOCH" "$ctx/Dockerfile" "$ctx/rootfs.tar"
    docker buildx build --network none --platform linux/amd64 \
      --build-arg "OSTENA_REVISION=$revision" \
      --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH" \
      --tag "ostena/siem-lab:$tag" "${outputs[@]}" "$ctx"
    echo "image ostena/siem-lab:$tag (collecteur SIEM du laboratoire, révision $revision)"
    ;;
  *) usage ;;
esac
