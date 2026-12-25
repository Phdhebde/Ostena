#!/usr/bin/env bash
# The Authorization header of the agent for an RD Gateway of the customer
# (ADR-0049, section 2), against a real domain controller (Samba) and an
# independent acceptor (MIT Kerberos): the ticket is accepted under the right
# channel binding, refused under another one.
#
# As in Active Directory, the account is a `user@realm` and the gateway only
# has the service name of its computer (`HOST/`), which covers `HTTP/`.
#
# Needs samba, samba-ad-dc, samba-ad-provision and python3-gssapi. The controller runs as root
# (through sudo if needed), the rest as the caller; everything lives in a
# temporary directory.
set -euo pipefail
cd "$(dirname "$0")/../.."
PATH="$PATH:/usr/sbin"
# The interpreter that the packages of the system are for.
python=
for candidate in python3 /usr/bin/python3.*[0-9]; do
  "$candidate" -c 'import gssapi, samba' 2>/dev/null && python=$candidate && break
done
[ -n "$python" ] || { echo "python3-gssapi ou python3-samba absent" >&2; exit 1; }

dir=$(mktemp -d)
root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -- "$@"; fi
}
cleanup() {
  [ ! -s "$dir/kdc.pid" ] || root kill "$(cat "$dir/kdc.pid")" 2>/dev/null || true
  root rm -rf "$dir"
}
trap cleanup EXIT

port=${OSTENA_TEST_KDC_PORT:-18888}
gateway=rdgw.corp.example.test
export OSTENA_TEST_PASSWORD=Gateway-Test-Password-1
export KRB5_KTNAME="FILE:$dir/gateway.keytab" KRB5RCACHENAME=none:
tool() {
  root "$python" /usr/bin/samba-tool "$@" >> "$dir/log" 2>&1 || {
    cat "$dir/log"
    exit 1
  }
}
tool domain provision --realm=CORP.EXAMPLE.TEST --domain=CORP --host-name=kdc \
  --host-ip=127.0.0.1 --server-role=dc --dns-backend=NONE --targetdir="$dir/dc" \
  --function-level=2008_R2 --adminpass="$OSTENA_TEST_PASSWORD"
config="--configfile=$dir/dc/etc/smb.conf"
tool user create agent "$OSTENA_TEST_PASSWORD" "$config"
tool computer create rdgw "$config"
tool spn add "HOST/$gateway" 'rdgw$' "$config"
# What a computer that joined a domain declares: AES.
root "$python" -I - "$dir/dc/etc/smb.conf" <<'EOF'
import sys

import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB

lp = LoadParm(filename_for_non_global_lp=sys.argv[1])
db = SamDB(lp=lp, session_info=system_session(lp))
[computer] = db.search(expression="(sAMAccountName=rdgw$)", attrs=["dn"])
change = ldb.Message(computer.dn)
name = "msDS-SupportedEncryptionTypes"
change[name] = ldb.MessageElement("24", ldb.FLAG_MOD_REPLACE, name)
db.modify(change)
EOF
tool user setpassword 'rdgw$' --newpassword="$OSTENA_TEST_PASSWORD" "$config"
tool domain exportkeytab "$dir/gateway.keytab" --principal="HTTP/$gateway" "$config"
root chown "$(id -u)" "$dir/gateway.keytab"
# shellcheck disable=SC2016 # expanded by the inner shell
root sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$dir/kdc.pid" \
  "$(command -v samba)" --foreground --no-process-group --model=single --configfile="$dir/dc/etc/smb.conf" \
  --option="server services = kdc" --option="krb5 port = $port" \
  --option="interfaces = lo" --option="bind interfaces only = yes" >> "$dir/log" 2>&1 &
for _ in $(seq 50); do
  (exec 3<> "/dev/tcp/127.0.0.1/$port") 2>/dev/null && break
  sleep 0.1
done

export OSTENA_TEST_KDC_PORT=$port OSTENA_TEST_BINDING=tls-server-end-point:test
export OSTENA_TEST_HEADER="$dir/header"
cargo test --locked -p ostena-rdp --test gateway_ticket -- --ignored --quiet || {
  cat "$dir/log"
  exit 1
}

"$python" -I - "$dir/header" "$OSTENA_TEST_BINDING" <<'EOF'
import base64
import sys

import gssapi
from gssapi.raw import ChannelBindings

header, binding = open(sys.argv[1]).read(), sys.argv[2]
scheme, token = header.split(" ")
assert scheme == "Negotiate", scheme
token = base64.b64decode(token, validate=True)


def accept(data):
    context = gssapi.SecurityContext(
        usage="accept", channel_bindings=ChannelBindings(application_data=data)
    )
    context.step(token)
    # The library keeps the error of a step for the next use of the context.
    assert context.complete, "one token must be enough"
    return context


context = accept(binding.encode())
assert str(context.initiator_name) == "agent@CORP.EXAMPLE.TEST", context.initiator_name
try:
    accept(b"tls-server-end-point:another")
except gssapi.exceptions.GSSError as error:
    assert "hannel binding" in str(error), error
else:
    raise SystemExit("a ticket bound to another certificate was accepted")
print("ticket de la passerelle : accepté, lié à son certificat")
EOF
