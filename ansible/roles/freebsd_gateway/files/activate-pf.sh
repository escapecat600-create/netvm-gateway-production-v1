#!/bin/sh
# FreeBSD only. This file lives inside a fresh, root-only backup directory.
set -eu
export LC_ALL=C
umask 077
cd "$(dirname "$0")"

connection() {
    sockets=$(sockstat -4 -c -q -P tcp) || return 1
    printf '%s\n' "$sockets" | awk -v local_addr="$1" -v peer_addr="$2" '
        $3 ~ /^[0-9]+$/ && $6 == local_addr && $7 == peer_addr { found=1 }
        END { print found ? "open" : "closed" }'
}

enabled() {
    status=$(pfctl -si)
    printf '%s\n' "$status" | grep -q '^Status: Enabled'
}

case "$1" in
    prepare)
        test ! -e checked.conf
        cp /etc/pf.conf checked.conf
        pfctl -nf checked.conf
        read -r client sport server dport <<EOF
${SSH_CONNECTION:?SSH session required}
EOF
        test "$dport" = 22
        local_addr="$server:$dport"
        peer_addr="$client:$sport"
        state=$(connection "$local_addr" "$peer_addr")
        test "$state" = open
        # Return to SSH immediately. Never wait for our own channel in the foreground.
        daemon -f -P /var/run/netvm-pf.pid -o "$PWD/activation.log" \
            timeout -k 1 10 /bin/sh "$PWD/activate-pf.sh" worker "$local_addr" "$peer_addr"
        ;;
    worker)
        while :; do
            state=$(connection "$2" "$3")
            test "$state" = closed && break
            sleep 1
        done
        cmp checked.conf /etc/pf.conf
        pfctl -f checked.conf
        status=$(pfctl -si)
        if printf '%s\n' "$status" | grep -q '^Status: Disabled'; then
            pfctl -e
        fi
        enabled
        touch activated
        ;;
    verify)
        if [ ! -f activated ]; then
            echo "PF activation not confirmed. Guest backup $PWD" >&2
            if [ -f activation.log ]; then cat activation.log >&2; fi
            exit 1
        fi
        cmp checked.conf /etc/pf.conf
        enabled
        ;;
    *) exit 2 ;;
esac
