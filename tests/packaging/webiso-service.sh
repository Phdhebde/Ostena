#!/usr/bin/env bash
# The isolated browser service as installed by the ostena-agent package
# (ADR-0013), in a container whose PID 1 is systemd: run by
# tests/packaging/debian-install.sh, once the package is installed.
#
#   tests/packaging/webiso-service.sh <container> <browser>
#
# <browser>: its path in the container. Checks, under the hardened unit:
# disabled until configured; a browser in its sandbox, whose only way out is
# the socket of the agent; nobody but the agent is served; the limits of a
# session in a cgroup of its own, and a session that takes too much memory
# ended alone; nothing left behind; no listening port. Needs cgroup v2,
# unless OSTENA_WEBISO_UNBOUNDED=1 (then in development mode, without the
# checks of the limits).
set -euo pipefail

NAME=${1:?container}
BROWSER=${2:?path of the browser in the container}
here=$(cd "$(dirname "$0")" && pwd)
UNIT=ostena-webiso.service
unbounded=${OSTENA_WEBISO_UNBOUNDED:-}

dx() { docker exec "$NAME" "$@"; }
fail() {
    echo "::error::[ostena-webiso] $*"
    dx journalctl -u "$UNIT" --no-pager -n 60 2>/dev/null || true
    exit 1
}
# Not in /tmp: Debian 13 mounts a tmpfs there, over what docker copies.
script=/usr/local/lib/webiso-check.py
check() { dx runuser -u "$1" -- python3 "$script" "$2"; }

docker cp -q "$here/webiso-check.py" "$NAME:$script"
dx chmod 755 "$script"
dx getent passwd ostena-web | grep -q ':/nonexistent:/usr/sbin/nologin$' || fail "system user ostena-web"
[ "$(dx stat -c '%U:%G %a' /run/ostena-egress)" = "ostena:ostena 711" ] || fail "/run/ostena-egress"
[ "$(dx systemctl is-enabled $UNIT || true)" = disabled ] || fail "enabled by the package"
dx systemd-analyze verify "/usr/lib/systemd/system/$UNIT" || fail "unit refused by systemd"

mode=production
[ -z "$unbounded" ] || mode=development
dx sed -e "s/^mode = .*/mode = \"$mode\"/" -e "s|^#browser_path = .*|browser_path = \"$BROWSER\"|" \
    -e 's/^#memory_max_mib = .*/memory_max_mib = 768/' \
    /usr/share/ostena/webiso.toml.example | docker exec -i "$NAME" tee /etc/ostena/webiso.toml >/dev/null
dx chmod 644 /etc/ostena/webiso.toml
dx systemctl enable --now "$UNIT" || fail "the service does not start"
[ "$(dx systemctl is-active $UNIT)" = active ] || fail "the service is not active"

check ostena page || fail "no browser for the agent"
check ostena page || fail "no browser for the agent, the second time"
check nobody refused || fail "another account"
if [ -z "$unbounded" ]; then
    group=/sys/fs/cgroup$(dx systemctl show -p ControlGroup --value "$UNIT")
    check ostena memory || fail "limit of memory"
    [ "$(dx systemctl is-active $UNIT)" = active ] || fail "the service ended with a session"
    check ostena page || fail "no browser after a session ended for its memory"
    for _ in $(seq 1 20); do
        left=$(dx find "$group" -mindepth 1 -maxdepth 1 -type d -name 'session-*')
        [ -z "$left" ] && break
        sleep 0.2
    done
    [ -z "$left" ] || fail "cgroup left behind: $left"
fi
pid=$(dx systemctl show -p MainPID --value "$UNIT")
[ "$(dx ps -o pid= -u ostena-web | tr -d ' ')" = "$pid" ] || fail "processes left behind: $(dx ps -fu ostena-web)"
if dx ss -Hltnp | grep "pid=$pid,"; then fail "the service listens on TCP"; fi
dx systemd-analyze security --no-pager "$UNIT" | tail -1
echo "OK (ostena-webiso)"
