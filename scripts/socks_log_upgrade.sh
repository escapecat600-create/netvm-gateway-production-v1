#!/bin/sh
# Called over pinned SSH in a private staging directory. Never print guest data.
set -eu
umask 077
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
exec 3>&1 >/dev/null 2>&1
cfg=/usr/local/etc/3proxy.cfg
log=/var/log/netvm-socks/socks.log
result=FAILED
tmp=
changed=no

control() {
    case "$os" in
        # FreeBSD timeout otherwise adopts the daemon and kills it 20s after start.
        freebsd) timeout -f 20 service 3proxy "one$1" 3>&- ;;
        openbsd)
            if test "$1" = status; then set -- check; fi
            rcctl -f "$1" netvmproxy 3>&- ;;
        netbsd) /etc/rc.d/netvmproxy "$1" 3>&- ;;
    esac
}

. ./socks_listener.sh
listening() {
    control status && socks_listener "$system" "$uid" "$ip" "$port"
}

restart() {
    if control status; then control stop || return 1; fi
    control start || return 1
    for wait in 1 2 3 4 5; do
        sleep 1
        if listening; then return 0; fi
    done
    return 1
}

finish() {
    trap - EXIT
    set +e
    trap '' HUP INT TERM PIPE
    if test "$changed" = yes; then
        result=FAILED
        if mv -f "$tmp/old" "$cfg" && sync && restart; then result=ROLLED_BACK; fi
    fi
    if test -n "$tmp"; then
        rm -f "$tmp/new" "$tmp/old"
        rmdir "$tmp"
    fi
    printf '%s\n' "$result" >&3
    case "$result" in FAILED|ROLLED_BACK) exit 1 ;; *) exit 0 ;; esac
}
trap finish EXIT
trap 'exit 1' HUP INT TERM

os=$1 ip=$2 port=$3
case "$#:${4-}" in 3:|4:--check) ;; *) exit 1 ;; esac
test "$(id -u)" = 0
test "$(stat -f '%u:%Lp' .)" = 0:700
system=$(uname -s)
case "$os:$system" in
    freebsd:FreeBSD) uid=0 gid=0 mode=600 ;;
    openbsd:OpenBSD|netbsd:NetBSD)
        uid=$(id -u _netvmproxy)
        gid=$(id -g _netvmproxy)
        test "$uid" -gt 0
        test "$gid" -gt 0
        mode=640
        grep -q '^# Managed by NetVM\.' /etc/rc.d/netvmproxy
        ;;
    *) exit 1 ;;
esac
# The installed NetBSD rc script checks the boot policy on every start.
# Test these prerequisites before stopping a working service.
if test "$os" = netbsd; then
    digest=$(sha256 -q /etc/npf.conf)
    grep -Fq "= '$digest'" /etc/rc.d/netvmproxy
    policy=$(npfctl show)
    printf '%s\n' "$policy" | grep -Eq '^# filtering:[[:space:]]+active[[:space:]]*$'
    printf '%s\n' "$policy" | grep -Fq netvm_normalize
fi
test -f "$cfg"
test ! -L "$cfg"
test "$(stat -f '%u:%g:%l:%Lp' "$cfg")" = "0:$gid:1:$mode"
# Recognise only the managed service and an exact, contiguous logging block.
# Unknown directives (including custom log destinations and includes) fail closed.
state=$(awk -v ip="$ip" -v port="$port" -v logpath="$log" '
    FILENAME=="logging.conf" {
        if ((FNR==1 && $0!="log " logpath " H") || (FNR==2 && $0!~/^rotate [1-9][0-9]*$/) ||
            (FNR==3 && $0!~/^logformat "Gv1( %[tNpECcRrOID])+ %1-1T"$/)) bad=1
        block[FNR]=$0; lines++; next
    }
    /^$/ {next}
    {line++}
    $0=="daemon" {daemon++; start=line; next}
    $1=="log" || $1=="rotate" || $1=="logformat" {
        logs++
        if (!daemon || line!=start+logs || $0!=block[logs]) bad=1
        next
    }
    /^nserver [0-9.]+$/ || /^nscache [0-9]+$/ || /^timeouts [0-9 ]+$/ {next}
    /^users "[A-Za-z0-9_.-]+:CL:.*"$/ {user++; next}
    /^auth (iponly|strong)$/ {auth++; strong=($2=="strong"); next}
    /^deny \* \* [a-z0-9.\/-]+ \* CONNECT$/ {next}
    /^allow [*A-Za-z0-9_.-]+ 10\.137\.0\.2 \* \* CONNECT$/ {allow++; next}
    $0=="deny *" {deny++; next}
    $1=="socks" {
        socks++
        if ($NF!~/^-e[0-9.]+$/ || $0!="socks " (strong?"-u2 ":"") "-p"port" -i"ip" "$NF) bad=1
        next
    }
    $0=="flush" {next}
    {bad=1}
    END {
        if (bad || lines!=3 || daemon!=1 || socks!=1 || auth!=1 || user+0!=strong ||
            allow!=1 || deny!=1 || (logs && logs!=lines)) exit 1
        print logs ? "installed" : "pending"
    }' logging.conf "$cfg")
sh socks_log_dir.sh --check
listening
active_log() {
    current="$log.$(date +%Y.%m.%d-%H)"
    test -f "$current" && test ! -L "$current"
}
if test "$state" = installed; then
    active_log
    result=UNCHANGED
    exit 0
fi
if test "$#" -eq 4; then result=READY; exit 0; fi

# Keep a private backup and prepare both atomic renames on the config filesystem.
sh socks_log_dir.sh
tmp=$(mktemp -d "$cfg.netvm.XXXXXXXX")
(set -C; cat "$cfg" >old-3proxy.cfg)
cp -p "$cfg" "$tmp/old"
sed '/^daemon$/r logging.conf' "$tmp/old" >"$tmp/new"
chown "0:$gid" "$tmp/new"
chmod "$mode" "$tmp/new"
sync
cmp -s "$cfg" old-3proxy.cfg
changed=yes
mv -f "$tmp/new" "$cfg"
restart
sh socks_log_dir.sh --check
active_log
sync
changed=no
result=APPLIED
