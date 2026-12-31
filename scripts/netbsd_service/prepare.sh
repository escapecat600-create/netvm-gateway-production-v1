#!/bin/sh
# Run in a private root directory on NetBSD. Build only the pinned core.
set -eu
umask 077
export PATH=/sbin:/bin:/usr/sbin:/usr/bin LC_ALL=C
test "$(uname -s)" = NetBSD
test "$(uname -r)" = '@RELEASE@'
test "$(id -u)" = 0
test "$(sha256 -q 3proxy.tar.gz)" = '@SOURCE@'
test "$(sha256 -q npf.conf)" = '@POLICY@'
test "$(sha256 -q 3proxy.cfg)" = '@CONFIG@'
test "$(sha256 -q socks_log_dir.sh)" = '@LOGDIR@'
for tool in npfctl sockstat pgrep pkill useradd chroot timeout make cc; do
    command -v "$tool" >/dev/null
done
npfctl validate /etc/npf.conf
npfctl validate npf.conf
sh -n netvmproxy
sh -n activate.sh
tar -xzf 3proxy.tar.gz
(
    cd 3proxy-@VERSION@/src
    mkdir -p ../bin
    timeout 400 make -f Makefile.inc BUILDDIR=../bin/ OBJSUFFICS=.o DEFINEOPTION=-D \
        CC=cc LN=cc COUT=-o LNOUT=-o LDFLAGS=-pthread \
        CFLAGS='-O2 -c -pthread -fno-strict-aliasing -DWITH_POLL -DWITH_UN' ../bin/3proxy
) >build.log 2>&1
test -s 3proxy-@VERSION@/bin/3proxy
mv 3proxy-@VERSION@/bin/3proxy 3proxy
rm -rf 3proxy-@VERSION@
rm 3proxy.tar.gz
user=_netvmproxy
if ! id "$user" >/dev/null 2>&1; then
    useradd -g '=uid' -d /nonexistent -s /sbin/nologin "$user"
fi
uid=$(id -u "$user")
test "$uid" -gt 0
test "$(id -G "$user")" = "$uid"
test "$(id -gn "$user")" = "$user"
awk -F: -v u="$user" -v n="$uid" '
    $1==u && $3==n && $4==n && $6=="/nonexistent" && $7=="/sbin/nologin" { ok++ }
    $3==n || $4==n { count++ }
    END { exit !(count==1 && ok==1) }
' /etc/passwd
awk -F: -v u="$user" '$1==u && ($4=="" || $4==u) {ok++} END {exit !(ok==1)}' /etc/group
sh socks_log_dir.sh
for dir in /usr/local /usr/local/etc /usr/local/sbin; do
    test ! -L "$dir"
    if test ! -e "$dir"; then mkdir -m 755 "$dir"; fi
    test -d "$dir"
    test "$(stat -f %u "$dir")" = 0
    test "$((0$(stat -f %Lp "$dir") & 022))" = 0
done
