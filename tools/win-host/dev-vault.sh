#!/bin/sh
# A development vault on loopback for the Windows host tests (docs/m5-plan.md
# W3, W4): init (2 of 3, admins alice and bob), serve on 127.0.0.1:$PORT,
# unseal, and leave it running. The Windows host reaches it through an ssh
# reverse tunnel; nothing listens beyond loopback.
#   sh tools/win-host/dev-vault.sh start [BIN]   # prints the env to source
#   sh tools/win-host/dev-vault.sh restart [BIN] # new binaries, same data
#   sh tools/win-host/dev-vault.sh stop
set -eu
W=${DEV_VAULT_DIR:-$HOME/.cache/openvault-build/dev-vault}
PORT=${DEV_VAULT_PORT:-7443}
# Under $HOME, which an unprivileged user may not reach: the children stay root.
VU=${OV_USER:-root}
SUDO=doas; command -v doas >/dev/null || SUDO=sudo
serve() { # BIN; in $W with the env sourced
    $SUDO sh -c "echo \$\$ > $W/serve.pid; exec $1/vaultd serve -d $W/data -l 127.0.0.1:$PORT -u $VU -g -N" \
        >> "$W/serve.log" 2>&1 < /dev/null &
    sleep 2
    for i in 1 2; do
        grep '^share' "$W/init.out" | sed -n ${i}p | sed 's/^share [0-9]*: //' | "$1/vaultctl" unseal
    done
    "$1/vaultctl" status
    echo "running; . $W/env"
}

case ${1:-} in
start)
    B=$(cd "${2:-target/release}" && pwd)
    [ -e "$W" ] && { echo "$W exists: stop first" >&2; exit 1; }
    mkdir -p "$W" && cd "$W"
    "$B/vaultctl" keygen alice >/dev/null
    "$B/vaultctl" keygen bob >/dev/null
    $SUDO "$B/vaultd" init -d "$W/data" -k 2 -n 3 -s localhost \
        -a alice=alice.spki -a bob=bob.spki -o "$W/out" > init.out
    $SUDO chown -R "$(id -u)" "$W/out" init.out
    cat > env <<E
export OPENVAULT_ADDR=127.0.0.1:$PORT OPENVAULT_NAME=localhost OPENVAULT_CA=$W/out/ca.crt
export OPENVAULT_CERT=$W/out/alice.crt OPENVAULT_KEY=$W/alice.key
E
    . ./env
    serve "$B"
    ;;
restart)
    # New binaries, same data: stop vaultd, serve again, unseal.
    B=$(cd "${2:-target/release}" && pwd)
    $SUDO kill -TERM "$(cat "$W/serve.pid")" 2>/dev/null || true
    sleep 2
    $SUDO rm -f "$W/serve.log"
    cd "$W" && . ./env
    serve "$B"
    ;;
stop)
    [ -f "$W/serve.pid" ] && $SUDO kill -TERM "$(cat "$W/serve.pid")" 2>/dev/null || true
    sleep 1
    $SUDO rm -rf "${W:?}"
    echo stopped
    ;;
*) echo "usage: dev-vault.sh start [BIN] | restart [BIN] | stop" >&2; exit 2 ;;
esac
