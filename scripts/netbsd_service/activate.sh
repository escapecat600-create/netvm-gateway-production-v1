#!/bin/sh
# Independent rollback survives loss of the initiating SSH transport.
set -eu
umask 077
export PATH=/sbin:/bin:/usr/sbin:/usr/bin LC_ALL=C
lock=/var/run/netvmproxy.lock
rc=/etc/rc.d/netvmproxy
binary=/usr/local/sbin/3proxy
config=/usr/local/etc/3proxy.cfg
policy=/etc/npf.conf
was_running=no
changed=no
committed=no
# Claim a stale lock only if its one recorded process is gone. Removing
# the exact PID directory elects one reclaimer. Ambiguous locks fail closed.
acquire() {
    if ! mkdir "$lock" 2>/dev/null; then
        test -d "$lock" && test ! -L "$lock" || exit 1
        set -- "$lock"/*
        test "$#" -eq 1
        owner=${1##*/}
        case "$owner" in ''|0*|*[!0-9]*) exit 1 ;; esac
        if kill -0 "$owner" 2>/dev/null; then exit 1; fi
        rmdir "$lock/$owner"
        rmdir "$lock"
        mkdir "$lock"
    fi
    mkdir "$lock/$$"
}
acquire

publish() {
    # Never overwrite a fixed scratch name left by an interrupted worker.
    tmp=$(mktemp "$2.netvm-new.XXXXXXXX") &&
        install -o root -g "$3" -m "$4" "$1" "$tmp" &&
        mv -f "$tmp" "$2"
}

begin_install() {
    # Preserve the old and new hashes until the rc script is durable. A rebuild
    # can differ, and rollback may put the previous verified files back.
    tmp=$(mktemp "$marker.XXXXXXXX")
    echo 'NetVM first install' >"$tmp"
    for src in 3proxy 3proxy.cfg "$binary" "$config"; do
        if test -f "$src"; then
            digest=$(sha256 -q "$src")
            printf '%s %s\n' "${src##*/}" "$digest" >>"$tmp"
        fi
    done
    mv -f "$tmp" "$marker"
    sync
}

restore() {
    if test -f "old-${1##*/}"; then
        tmp=$(mktemp "$1.netvm-new.XXXXXXXX") &&
            cp -p "old-${1##*/}" "$tmp" && mv -f "$tmp" "$1"
    else
        rm -f "$1"
    fi
}

finish() {
    result=$?
    trap - EXIT INT TERM
    if test "$committed" = no; then
        if test "$changed" = yes; then
            failure=0
            npfctl reload old-npf.conf || failure=1
            if test -x "$rc"; then "$rc" stop || failure=1; fi
            if sockets=$(sockstat -46nl); then
                printf '%s\n' "$sockets" | awk '$2=="3proxy" {exit 1}' || failure=1
            else
                failure=1
            fi
            for file in "$policy" "$config" "$binary" "$rc"; do
                restore "$file" || failure=1
            done
            if test "$was_running" = yes; then "$rc" start || failure=1; fi
            sync
            if test "$failure" -ne 0; then
                echo "Rollback incomplete"
                touch rollback-incomplete
            else
                echo "Rollback complete"
            fi
        fi
        touch failed
    fi
    rmdir "$lock/$$"
    rmdir "$lock"
    exit "$result"
}
trap finish EXIT
trap 'exit 1' INT TERM
marker="$config.netvm-install"
test ! -L "$marker"
if test -e "$marker"; then
    test -f "$marker"
    test "$(stat -f '%u:%l:%Lp' "$marker")" = 0:1:600
    test "$(head -n 1 "$marker")" = 'NetVM first install'
fi
if test -f "$rc"; then
    grep -Fq '# Managed by NetVM.' "$rc"
    test -f "$binary" && test -f "$config" || exit 1
fi
if test ! -f "$rc" || test -f "$marker"; then
    for file in "$binary" "$config"; do
        if test -e "$file"; then
            test ! -L "$file"
            test -f "$file"
            test -f "$marker"
            digest=$(sha256 -q "$file")
            grep -Fxq "${file##*/} $digest" "$marker"
        fi
    done
fi
for file in "$policy" "$config" "$binary" "$rc"; do
    test ! -L "$file"
    if test -e "$file"; then
        test -f "$file"
        test "$(stat -f '%u:%l' "$file")" = 0:1
        test "$((0$(stat -f %Lp "$file") & 022))" = 0
        cp -p "$file" "old-${file##*/}"
    fi
done
if test -e "$rc"; then
    if "$rc" status; then was_running=yes; else test "$?" -eq 1; fi
fi
npfctl validate old-npf.conf
npfctl validate npf.conf
sync
if test ! -e "$rc" || test -f "$marker"; then begin_install; fi
changed=yes
if test "$was_running" = yes; then "$rc" stop; fi
npfctl reload npf.conf
publish 3proxy "$binary" wheel 755
publish 3proxy.cfg "$config" _netvmproxy 640
publish netvmproxy "$rc" wheel 755
# Leave the on-disk boot policy alone until a fresh SSH login and HTTPS work.
"$rc" start "$PWD/npf.conf"
sleep 1
listener() {
    pid=$(pgrep -u "$(id -u _netvmproxy)" 3proxy)
    sockets=$(sockstat -46nl)
    printf '%s\n' "$sockets" | awk -v pid="$pid" -v ip="$1" -v port="$2" '
        $2=="3proxy" {
            n++
            if ($3==pid && ($5=="tcp" || $5=="tcp4") &&
                ($6==ip"."port || $6==ip":"port)) ok++
        }
        END { exit !(n==1 && ok==1) }'
}
listener "$1" "$2"
touch ready
waited=0
while test ! -f confirmed; do
    test ! -f cancel
    waited=$((waited+1))
    test "$waited" -le 70
    sleep 1
done
listener "$1" "$2"
publish npf.conf "$policy" wheel 600
sync
touch committed
committed=yes
rm -f "$marker"
