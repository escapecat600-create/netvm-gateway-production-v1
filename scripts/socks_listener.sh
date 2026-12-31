# Shared by inventory and the guest-side transaction. Return 1 when the
# expected listener is absent/ambiguous, 2 when inspection itself failed.
socks_listener() (
    system=$1 owner=$2 ip=$3 port=$4
    case "$system" in
        # The NetBSD rc script finds the process without -x. Bind that PID
        # to an exact 3proxy socket below, never trust a substring by itself.
        NetBSD) set -- -u "$owner" 3proxy ;;
        FreeBSD|OpenBSD) set -- -x -u "$owner" 3proxy ;;
        *) exit 2 ;;
    esac
    pid=$(pgrep "$@") || exit "$?"
    case "$pid" in ''|0*|*[!0-9]*) exit 1 ;; esac
    case "$system" in
        OpenBSD)
            table=$(netstat -an -f inet) || exit 2
            printf '%s\n' "$table" | awk -v ep="$ip.$port" '
                $1 ~ /^tcp4?$/ && $4==ep && $6=="LISTEN" {ok++}
                END {exit ok!=1}' || exit 1
            sockets=$(fstat -n -u _netvmproxy) || exit 2
            printf '%s\n' "$sockets" | awk -v ep="$ip:$port" -v pid="$pid" '
                $2=="3proxy" && $3==pid && /[[:space:]]tcp[[:space:]]/ && !/-->|<--/ {
                    n++; if ($NF==ep) ok++
                }
                END {exit !(n==1 && ok==1)}'
            ;;
        FreeBSD|NetBSD)
            if test "$system" = NetBSD; then
                sockets=$(sockstat -46nl) || exit 2
            else
                sockets=$(sockstat -4 -l) || exit 2
            fi
            printf '%s\n' "$sockets" | awk -v ip="$ip" -v port="$port" -v pid="$pid" '
                $2=="3proxy" && $5 ~ /^tcp4?$/ {
                    n++
                    if ($3==pid && ($6==ip":"port || $6==ip"."port)) ok++
                }
                END {exit !(n==1 && ok==1)}'
            ;;
    esac
)
