#!/bin/sh
set -eu
trap 'echo LAB_EXIT_$?; echo LAB_DONE' EXIT
echo LAB_START
cd /
read -r proxy_ip proxy_port denied_ip < /mnt/test/endpoint
tar -xOf /mnt/test/proxy.pkg /usr/local/bin/3proxy >/tmp/3proxy
chmod 0755 /tmp/3proxy
sh /mnt/test/socks_log_dir.sh
ifconfig lo0 inet 10.137.0.2/32 alias
ifconfig lo0 inet "$denied_ip/32" alias
ifconfig lo0 inet 192.0.2.10/32 alias
ifconfig lo0 inet 192.0.2.11/32 alias
ifconfig lo0 inet 198.51.100.42/32 alias
# Require the password method even when no credentials are offered.
/tmp/3proxy /mnt/test/auth.cfg
sleep 1
printf '\005\001\000' | nc -w 4 -s 10.137.0.2 "$proxy_ip" "$proxy_port" >/tmp/response
test "$(od -An -tx1 -N2 /tmp/response | tr -d ' \n')" = 05ff
echo LAB_AUTH_REQUIRED
auth_probe() {
    { cat "/mnt/test/$1" "/mnt/test/${3:-CONNECT}"
      sleep 1
      printf 'AUTH_REQUEST\n'; } |
        nc -w 4 -s "$2" "$proxy_ip" "$proxy_port" >/tmp/response
    reply=$(od -An -tx1 -N6 /tmp/response | tr -d ' \n')
    echo "LAB_AUTH_REPLY_$reply"
}
# The initial method reply alone does not establish that CONNECT was allowed.
auth_probe wrong 10.137.0.2
test "$reply" = 050201000502
echo LAB_AUTH_WRONG
auth_probe other 10.137.0.2
test "$reply" = 050201000502
echo LAB_AUTH_OTHER
auth_probe valid "$denied_ip"
test "$reply" = 050201000502
echo LAB_AUTH_SOURCE
# Require successful authentication followed by SOCKS REP=02, not an
# unreachable destination, a rejected password, a DNS error or a timeout.
for target in DOMAIN IP RESOLVED CIDR; do
    auth_probe valid 10.137.0.2 "$target"
    test "$reply" = 050201000502
    echo "LAB_AUTH_DENY_$target"
done
for target in CONNECT NUMERIC; do
    { sleep 1; echo AUTH_RESPONSE; sleep 4; } | nc -l 192.0.2.10 8088 >/tmp/auth-received &
    listener=$!
    sleep 1
    auth_probe valid 10.137.0.2 "$target"
    test "$reply" = 050201000500
    grep -aq AUTH_RESPONSE /tmp/response
    grep -q AUTH_REQUEST /tmp/auth-received
    wait "$listener"
    echo "LAB_AUTH_$target"
done
pkill -TERM -x 3proxy
sleep 2
sh /mnt/test/socks_log_dir.sh --check
grep -q '^v1 ' /var/log/netvm-socks/socks.log.*
/tmp/3proxy /mnt/test/proxy.cfg
sleep 1
echo LAB_STARTED
{ sleep 1; echo TEST_RESPONSE; sleep 4; } | nc -l 192.0.2.10 8088 >/tmp/received &
sleep 1
probe() {
    { printf '\005\001\000'; sleep 1
      if [ "$1" = 003 ]; then
          printf '\005\003\000\001\000\000\000\000\000\000'
      else
          printf "\\005\\$1\\000\\003\\010lab.test\\037\\230"
      fi
      sleep 1; printf 'TEST_REQUEST\n'; } |
        nc -w 4 -s "$2" "$proxy_ip" "$proxy_port" > /tmp/response
    reply=$(od -An -tx1 -N4 /tmp/response | tr -d ' \n')
    echo "LAB_REPLY_$reply"
}
probe 001 10.137.0.2
if [ "$reply" = 05000500 ] && grep -aq TEST_RESPONSE /tmp/response && grep -q TEST_REQUEST /tmp/received; then echo LAB_CONNECT; fi
probe 002 10.137.0.2
case "$reply" in 05000502) echo LAB_BIND;; esac
probe 003 10.137.0.2
echo LAB_UDP_REPLY_$reply
probe 001 "$denied_ip"
case "$reply" in 05000502) echo LAB_SOURCE;; esac

# 3proxy 0.9.5 logs denied UDPMAP after the 30 s STRING_S timeout.
sleep 38
pkill -TERM -x 3proxy
sleep 2
sed 's/^/LAB_LOG_/' /tmp/proxy.log
