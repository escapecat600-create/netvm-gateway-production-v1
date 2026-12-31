#!/bin/sh
# Shared by all deployments. Never open or change files in a daemon-owned directory as root.
set -eu
export PATH=/bin:/sbin:/usr/bin:/usr/sbin LC_ALL=C
umask 077
case "$#:${1-}" in 0:|1:--check) ;; *) exit 2 ;; esac
test "$(id -u)" = 0
case "$(uname -s)" in
    FreeBSD) uid=0 gid=0 ;;
    OpenBSD|NetBSD)
        uid=$(id -u _netvmproxy)
        gid=$(id -g _netvmproxy)
        test "$uid" -gt 0 && test "$gid" -gt 0 || exit 1
        test "$(id -gn _netvmproxy)" = _netvmproxy
        ;;
    *) exit 1 ;;
esac
for parent in /var /var/log; do
    test ! -L "$parent"
    test -d "$parent"
    test "$(stat -f %u "$parent")" = 0
    mode=$(stat -f %Lp "$parent")
    test "$((0$mode & 022))" = 0
done

dir=/var/log/netvm-socks
test ! -L "$dir"
if test ! -e "$dir"; then
    if test "$#" -eq 1; then exit 0; fi
    mkdir -m 700 "$dir"
fi
test -d "$dir"
owner=$(stat -f '%u:%g:%Lp' "$dir")
for file in "$dir"/* "$dir"/.[!.]* "$dir"/..?*; do
    test ! -L "$file"
    test -e "$file" || continue
    case "${file##*/}" in
        socks.log.[0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9]-[0-9][0-9]) ;;
        *) exit 1 ;;
    esac
    test "$owner" = "$uid:$gid:700"
    test -f "$file"
    test "$(stat -f '%u:%l' "$file")" = "$uid:1"
done
if test "$owner" != "$uid:$gid:700"; then
    # Also recover an empty directory left by interruption just after mkdir.
    case "$owner" in 0:*:700) ;; *) exit 1 ;; esac
    if test "$#" -eq 0; then
        chown "$uid:$gid" "$dir"
        test "$(stat -f '%u:%g:%Lp' "$dir")" = "$uid:$gid:700"
    fi
fi
