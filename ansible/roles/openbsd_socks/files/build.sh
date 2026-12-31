#!/bin/sh
# Run from the private staging directory. Never execute files from /var.
set -eu
umask 077
test ! -e 3proxy-@VERSION@
test ! -e 3proxy
test "$(sha256 -q 3proxy.tar.gz)" = '@SOURCE@'
tar -xzf 3proxy.tar.gz
(
    cd 3proxy-@VERSION@/src
    mkdir -p ../bin
    # Use the release's object list and portable recipes with the base BSD make.
    # No plugin, web server, transparent interception or package auto-detection.
    make -f Makefile.inc BUILDDIR=../bin/ OBJSUFFICS=.o DEFINEOPTION=-D \
        CC=cc LN=cc COUT=-o LNOUT=-o LDFLAGS=-pthread \
        CFLAGS='-O2 -c -pthread -fno-strict-aliasing -DWITH_POLL -DWITH_UN' ../bin/3proxy
)
test -s 3proxy-@VERSION@/bin/3proxy
mv 3proxy-@VERSION@/bin/3proxy 3proxy
rm -rf 3proxy-@VERSION@
rm 3proxy.tar.gz
