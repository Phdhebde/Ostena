# shellcheck shell=bash
# What the benches of the portal need besides the tests (docs/bancs.md),
# sourced by tests/portal/e2e.sh with OSTENA_E2E_BENCH, once the core, the
# agent and the SSH target run:
#
# - the WebSocket echo of the direct path;
# - the scripted VNC target of the benches, in the network namespace of the
#   target, and its resource bench-vnc;
# - with OSTENA_E2E_BENCH_LAB, the Windows agent and the RDP target
#   (lab/bench-rdp-agent.sh);
# - with OSTENA_E2E_BENCH_ENDURANCE (seconds), the limits of an all-in-one
#   node around the core, the agent and PostgreSQL;
# - the resources, the users and the native SSH configurations of the load
#   (tests/bench/load.mjs), written to $work/load.json.
#
# Uses the variables and functions of e2e.sh; fills bench_env.
# shellcheck disable=SC2154

node "$repo/tests/bench/ws-echo.mjs" > "$work/echo.port" &
bench_pids+=($!)
for _ in $(seq 1 50); do [ -s "$work/echo.port" ] && break; sleep 0.1; done
[ -s "$work/echo.port" ] || die "l'écho WebSocket du banc n'a pas démarré"

bench_env=(OSTENA_E2E_BENCH="$bench" OSTENA_E2E_BENCH_ECHO="$(cat "$work/echo.port")"
  OSTENA_E2E_BENCH_CORE_PID="$core_pid" OSTENA_E2E_BENCH_AGENT_PID="$agent_pid")
load_ssh=() load_vnc=() load_rdp=()
# Longer than the endurance, if that is the bench.
session_mins=$((${OSTENA_E2E_BENCH_ENDURANCE:-0} / 60 + 60))

# The core, the agent and PostgreSQL within the machine of an all-in-one
# node (ADR-0032): 2 processors and 3 GiB for the three. The targets, the
# load and the browser stay outside.
if [ -n "${OSTENA_E2E_BENCH_ENDURANCE:-}" ]; then
  node_group="/sys/fs/cgroup/ostena-bench-$$"
  [ -f /sys/fs/cgroup/cgroup.controllers ] || die "cgroup v2 absent : le nœud ne peut pas être borné"
  echo "+cpu +memory" | $SUDO tee /sys/fs/cgroup/cgroup.subtree_control > /dev/null
  $SUDO mkdir "$node_group"
  echo "200000 100000" | $SUDO tee "$node_group/cpu.max" > /dev/null
  echo 3G | $SUDO tee "$node_group/memory.max" > /dev/null
  [ ! -f "$node_group/memory.swap.max" ] || echo 0 | $SUDO tee "$node_group/memory.swap.max" > /dev/null
  postmaster="$(pgrep -o -u postgres postgres)" || die "PostgreSQL introuvable"
  # shellcheck disable=SC2034 # cleanup of e2e.sh
  node_home="$(sed -n 's/^0:://p' "/proc/$postmaster/cgroup")"
  # The connections of the server, then those it opens later with it.
  for pid in "$postmaster" $(pgrep -P "$postmaster") "$core_pid" "$agent_pid"; do
    echo "$pid" | $SUDO tee "$node_group/cgroup.procs" > /dev/null || true
  done
  for pid in "$postmaster" "$core_pid" "$agent_pid"; do
    grep -q "^$pid$" "$node_group/cgroup.procs" || die "processus $pid hors du nœud borné"
  done
  bench_env+=(OSTENA_E2E_BENCH_NODE="$node_group")
fi

if [ -n "${OSTENA_E2E_BENCH_LAB:-}" ]; then
  # shellcheck source=lab/bench-rdp-agent.sh
  . "$repo/lab/bench-rdp-agent.sh"
else
  vnc_bench_port=5901
  vnc_bench_bin="${OSTENA_BENCH_VNC_TARGET:?cible VNC des bancs (cargo xtask bench portal la construit)}"
  [ -x "$vnc_bench_bin" ] || die "cible VNC des bancs absente : $vnc_bench_bin"
  $SUDO ip netns exec "$ns" ${SUDO:+sudo -u "$target_user"} "$vnc_bench_bin" \
    "$target_host:$vnc_bench_port" > "$work/target/vnc-bench.log" 2>&1 &
  bench_pids+=($!)
  for _ in $(seq 1 50); do grep -q listening "$work/target/vnc-bench.log" && break; sleep 0.1; done
  grep -q listening "$work/target/vnc-bench.log" || die "la cible VNC des bancs n'a pas démarré"

  vnc_resource() {
    core resource add "$1" --host "$target_host" --group e2e --vnc-port "$vnc_bench_port" \
      --vnc-security legacy --vnc-legacy none --vnc-credentials none > /dev/null
    core account add --resource "$1" console > /dev/null
  }
  vnc_rule() {
    core rule create --user "$1" --account "console@$2" --protocol vnc --days 1 \
      --max-session-mins "$session_mins" > /dev/null
  }
  vnc_resource bench-vnc
  vnc_rule e2e-chromium-17 bench-vnc
  # load.spec.ts measures the terminal and the desktop in one login session.
  core right grant --user e2e-chromium-17 --resource srv-e2e --account "$target_user" \
    --days 1 --max-session-mins "$session_mins" > /dev/null
  bench_env+=(OSTENA_E2E_BENCH_VNC=bench-vnc)
fi

# The load, within the default limits of an agent (docs/bancs.md): 8
# sessions of one user and 8 towards one resource at most, 64 in all.
if [ -n "${OSTENA_E2E_BENCH_LOAD:-}" ]; then
  for tool in ssh ssh-keygen jq; do
    command -v "$tool" > /dev/null || die "outil absent : $tool"
  done
  if [ -z "${OSTENA_E2E_BENCH_LAB:-}" ]; then
    for i in $(seq 1 8); do
      core resource add "load-ssh-$i" --host "$target_host" --port "$target_port" --group e2e \
        --host-key "$work/target/ssh_host_ecdsa_key.pub" > /dev/null
      core account add --resource "load-ssh-$i" "$target_user" > /dev/null
      load_ssh+=("load-ssh-$i")
    done
    for i in $(seq 1 4); do
      vnc_resource "load-vnc-$i"
      load_vnc+=("load-vnc-$i")
    done
  fi
  load_users="[]"
  for i in $(seq 1 12); do
    name="load-$i"
    password="mot de passe de charge $i $RANDOM$RANDOM"
    core user add "$name" --display-name "Charge $i" > /dev/null
    printf '%s\n' "$password" | core user set-password "$name" --stdin > /dev/null
    secret="$(core user totp-enroll "$name" | sed -n 's/^ *clé : //p')"
    node "$repo/portal/e2e/tests/totp.mjs" "$secret" \
      | core user totp-enroll "$name" --confirm --stdin > /dev/null
    for r in "${load_ssh[@]}"; do
      core right grant --user "$name" --resource "$r" --account "$target_user" \
        --days 1 --max-session-mins "$session_mins" > /dev/null
    done
    for r in "${load_vnc[@]}"; do vnc_rule "$name" "$r"; done
    for r in "${load_rdp[@]}"; do rdp_rule "$name" "$r"; done
    # The certificate of the native client, for the whole run. The code of
    # the confirmation is used up: the next step, accepted at ±30 s.
    printf '%s\n%s\n' "$password" "$(node "$repo/portal/e2e/tests/totp.mjs" "$secret" 1)" \
      | "$bin" login --core "127.0.0.1:$((port + 3))" --root "$work/root.pem" --user "$name" \
          --dir "$work/$name" --stdin > /dev/null
    sed "s/^@cert-authority [^ ]* /@cert-authority bastion.e2e /" "$work/$name/known_hosts" \
      > "$work/$name/known_hosts.bench"
    cat > "$work/$name/bench_config" <<EOF
Host bastion.e2e
    HostName 127.0.0.1
    Port $((port + 4))
    HostKeyAlias bastion.e2e
    UserKnownHostsFile $work/$name/known_hosts.bench
    BatchMode yes
    IgnoreUnknown ObscureKeystrokeTiming
    ObscureKeystrokeTiming no
    LogLevel ERROR
Include "$work/$name/ssh_config"
EOF
    load_users="$(jq -c --arg n "$name" --arg p "$password" --arg s "$secret" \
      --arg c "$work/$name/bench_config" --argjson after "$(($(date +%s) / 30 + 1))" \
      '. + [{name: $n, password: $p, secret: $s, ssh_config: $c, used_step: $after}]' \
      <<< "$load_users")"
  done
  # Both native configurations turn off ObscureKeystrokeTiming: OpenSSH 9.5
  # and later send a key at the next multiple of 20 ms, which would hide
  # what the bastion adds.
  # The direct path of the native client: the same OpenSSH client and the
  # same sshd, without the bastion.
  ssh-keygen -q -t ecdsa -b 256 -N "" -C bench-direct -f "$work/target/direct_key"
  cat "$work/target/direct_key.pub" >> "$work/target/authorized_keys"
  cat > "$work/target/direct_config" <<EOF
Host direct
    HostName $target_host
    Port $target_port
    User $target_user
    HostKeyAlias target
    IdentityFile $work/target/direct_key
    IdentitiesOnly yes
    UserKnownHostsFile $work/target/known_hosts
    BatchMode yes
    IgnoreUnknown ObscureKeystrokeTiming
    ObscureKeystrokeTiming no
    LogLevel ERROR
EOF
  printf 'target %s\n' "$(cut -d' ' -f1,2 "$work/target/ssh_host_ecdsa_key.pub")" \
    > "$work/target/known_hosts"
  jq -n --argjson users "$load_users" --arg account "$target_user" \
    --arg direct "$work/target/direct_config" --arg origin "$origin" --arg rdp "${rdp_user:-}" \
    --args '{origin: $origin, account: $account, direct_config: $direct, users: $users,
      ssh: ($ARGS.positional | map(select(startswith("load-ssh-")))),
      vnc: ($ARGS.positional | map(select(startswith("load-vnc-")))),
      rdp: ($ARGS.positional | map(select(startswith("load-rdp-")))), rdp_account: $rdp}' \
    "${load_ssh[@]}" "${load_vnc[@]}" "${load_rdp[@]}" > "$work/load.json"
  chmod 600 "$work/load.json"
  bench_env+=(OSTENA_E2E_BENCH_LOAD="$work/load.json" NODE_EXTRA_CA_CERTS="$work/root.pem")
fi
