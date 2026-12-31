#!/bin/sh
# Disposable QEMU guest only. No physical NIC or external network.
set -eu
umask 077
test -e /etc/netvm-isolated-radio-test
test ! -e /sys/class/net/wlan0
modprobe mac80211_hwsim radios=3
for i in $(seq 1 15); do
    if [ -e /sys/class/net/wlan1 ] && [ -e /sys/class/net/wlan2 ] && [ -S /run/wpa_supplicant/wlan0 ] && wpa_cli -i wlan0 ping | grep -qx PONG; then break; fi
    sleep 1
done
wpa_cli -i wlan0 ping | grep -qx PONG
echo NETVM_LATE_RADIO_OK
# Observe the client before either AP exists. hwsim itself supplies a locally
# administered address, so the bit test alone cannot establish that it changed.
radio=/sys/class/net/wlan0
permanent=$(cat "$radio/phy80211/macaddress")
session=$(cat "$radio/address")
printf '%s\n' "$permanent" | grep -Eq '^([0-9a-f]{2}:){5}[0-9a-f]{2}$'
printf '%s\n' "$session" | grep -Eq '^[0-9a-f][26ae](:[0-9a-f]{2}){5}$'
test "$session" != "$permanent"
echo NETVM_MAC_RANDOM_OK

check_station() {
    test "$(cat "$radio/address")" = "$session"
    iw dev "$1" station dump > /run/netvm-ap.stations
    awk -v mac="$session" '$1=="Station" {seen++; if ($2==mac) matched++}
        END {exit !(seen==1 && matched==1)}' /run/netvm-ap.stations
    awk -v mac="$session" -v ip="$2" '$3==ip {seen++; if ($2==mac) matched++}
        END {exit !(seen==1 && matched==1)}' /run/netvm-ap.leases
}

ip addr add 192.0.2.1/24 dev wlan1
ip link set wlan1 up
ip addr add 198.51.100.1/24 dev wlan2
ip link set wlan2 up
cat > /run/netvm-ap.conf <<'AP'
interface=wlan1
driver=nl80211
ssid=NetVM-Lab
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=NetvmLabTestOnly
AP
sed -e 's/^interface=wlan1$/interface=wlan2/' \
    -e 's/^ssid=NetVM-Lab$/ssid=NetVM-Second/' \
    -e 's/^channel=6$/channel=1/' \
    -e 's/^wpa_passphrase=.*/wpa_passphrase=NetvmLabSecondOnly/' \
    /run/netvm-ap.conf > /run/netvm-ap2.conf
hostapd -B /run/netvm-ap.conf
hostapd -B /run/netvm-ap2.conf
dnsmasq --conf-file=/dev/null --interface=wlan1 --interface=wlan2 --bind-interfaces --port=0 \
    --dhcp-leasefile=/run/netvm-ap.leases \
    --dhcp-range=set:first,192.0.2.10,192.0.2.20,255.255.255.0,5m --dhcp-option=tag:first,3,192.0.2.1 \
    --dhcp-range=set:second,198.51.100.10,198.51.100.20,255.255.255.0,5m --dhcp-option=tag:second,3,198.51.100.1
# DEPRECATED — retired HTTP panel
# python3 - <<'PY'
# import http.client
# client=http.client.HTTPConnection('10.137.1.1',8080,timeout=12)
# client.request('POST','/cgi-bin/wifi_admin.cgi',body='custom_ssid=NetVM-Lab&psk=NetvmLabTestOnly',
#                headers={'Host':'127.0.0.1:8080','Origin':'http://127.0.0.1:8080','Content-Type':'application/x-www-form-urlencoded'})
# response=client.getresponse()
# if response.status!=303:
#     raise SystemExit('HTTP '+str(response.status))
# PY
cat > /root/lab_submit.py <<'PY'
import json
from pathlib import Path
import subprocess
import sys

def saved_profile():
    path = Path('/etc/wpa_supplicant/wpa_supplicant.conf')
    st = path.stat()
    return st.st_ino, st.st_ctime_ns, path.read_bytes()

request = {}
if len(sys.argv) > 1:
    ap = dict(line.split('=', 1) for line in Path(sys.argv[1]).read_text().splitlines())
    request = {'ssid': ap['ssid'], 'password': ap['wpa_passphrase']}
    if sys.argv[1] == '/run/netvm-ap.conf':
        request['security'] = 'wpa2-ccmp'
expected = 'NETVM_WIFI_OK WPA2 CCMP\n' if 'security' in request else 'NETVM_WIFI_OK\n'
reject = sys.argv[2:] == ['--wrong-password']
if reject:
    request['password'] = '!' + request['password']
    original = saved_profile()
ssh = ['ssh', '-F', '/dev/null', '-T', '-i', '/root/lab_identity',
       '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
       '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=/root/lab_known_hosts',
       '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlgorithms=ssh-ed25519',
       '-o', 'ConnectTimeout=5', 'alpine@10.137.1.1', 'doas -n /usr/local/sbin/netvm-wifi']
result = subprocess.run(ssh, input=json.dumps(request)+'\n', text=True, capture_output=True, timeout=90)
# Keep guest output out of the host log. Report the failing stage only.
if result.returncode == 255:
    raise SystemExit('NETVM_ERROR_SSH')
if (result.stderr or '').startswith('doas:'):
    raise SystemExit('NETVM_ERROR_DOAS')
if reject:
    # Accept only the helper's explicit association failure after recovery.
    if (result.returncode != 1 or result.stdout
            or result.stderr != 'Wi-Fi association not confirmed\n'):
        raise SystemExit('NETVM_ERROR_REJECT')
    if saved_profile() != original:
        raise SystemExit('NETVM_ERROR_PROFILE')
elif result.returncode or result.stdout != expected:
    if result.returncode:
        raise SystemExit('NETVM_ERROR_HELPER')
    raise SystemExit('NETVM_ERROR_REPLY')
PY
python3 -I /root/lab_submit.py /run/netvm-ap.conf
echo NETVM_SUBMIT_OK
for i in $(seq 1 35); do
    if ip -4 addr show wlan0 | grep -q 'inet 192.0.2.'; then break; fi
    sleep 1
done
wpa_cli -i wlan0 status | grep -qx 'wpa_state=COMPLETED'
wpa_cli -i wlan0 status | grep -Fxq 'ssid=NetVM-Lab'
wpa_cli -i wlan0 status | grep -Fxq 'key_mgmt=WPA2-PSK'
wpa_cli -i wlan0 status | grep -Fxq 'pairwise_cipher=CCMP'
grep -Fxq '    proto=RSN' /etc/wpa_supplicant/wpa_supplicant.conf
grep -Fxq '    pairwise=CCMP' /etc/wpa_supplicant/wpa_supplicant.conf
echo NETVM_ASSOCIATED_OK
ip -4 addr show wlan0 | grep -Eq 'inet 192[.]0[.]2[.](1[0-9]|20)/24 '
ip route show default | grep -q 'via 192.0.2.1 dev wlan0'
ip -4 addr show eth0 | grep -q 'inet 10.137.1.1/24 '
for i in $(seq 1 5); do
    if test -s /run/netvm-lease; then break; fi
    sleep 1
done
read -r lease gateway < /run/netvm-lease
test "$gateway" = 192.0.2.1
ip -4 addr show wlan0 | grep -Fq "inet $lease/"
# DEPRECATED — retired HTTP panel
# wget -T 12 -qO- http://10.137.1.1:8080/cgi-bin/wifi_admin.cgi | grep -Fq '<meta name="netvm-associated" content="yes">'
echo NETVM_LEASE_OK
check_station wlan1 "$lease"
echo NETVM_MAC_FIRST_OK
python3 -I /root/lab_submit.py
echo NETVM_CLI_STATUS_OK
python3 -I /root/lab_submit.py /run/netvm-ap.conf
check_station wlan1 "$lease"
echo NETVM_REAPPLY_OK
python3 -I - <<'PY'
from pathlib import Path
import subprocess
import time

# DEPRECATED import http.client
# DEPRECATED — retired HTTP panel
# def post(body):
#     client=http.client.HTTPConnection('10.137.1.1',8080,timeout=12)
#     client.request('POST','/',body=body,headers={'Host':'127.0.0.1:8080','Origin':'http://127.0.0.1:8080','Content-Type':'application/x-www-form-urlencoded'})
#     if client.getresponse().status!=303:
#         raise SystemExit('Wi-Fi action failed')
#     client.close()
#
def change(action):
    if subprocess.check_output(['wpa_cli','-i','wlan0',action], text=True).strip() != 'OK':
        raise SystemExit('wpa_cli command failed')

def status():
    return dict(x.split('=',1) for x in subprocess.check_output(['wpa_cli','-i','wlan0','status'],text=True).splitlines() if '=' in x)

def wait(connected):
    for i in range(25):
        routes=subprocess.check_output(['ip','route','show','default'],text=True)
        if connected:
            if (status().get('wpa_state')=='COMPLETED' and 'via 192.0.2.1 dev wlan0' in routes
                    and Path('/run/netvm-lease').is_file()):
                return
        elif (status().get('wpa_state')=='DISCONNECTED' and not routes.strip()
              and not Path('/run/netvm-lease').exists()):
            return
        time.sleep(1)
    raise SystemExit('Unexpected DHCP or association state')

# DEPRECATED nid=status()['id']
# post('action=disconnect')
change('disconnect')
wait(False)
print('NETVM_OFFLINE_OK',flush=True)
# DEPRECATED post('action=select&id='+nid)
change('reconnect')
wait(True)
PY
python3 -I /root/lab_submit.py
wpa_cli -i wlan0 status | grep -Fxq 'ssid=NetVM-Lab'
read -r rejoined router < /run/netvm-lease
check_station wlan1 "$rejoined"
echo NETVM_REJOIN_OK
python3 -I /root/lab_submit.py /run/netvm-ap2.conf
wpa_cli -i wlan0 status | grep -Fxq 'ssid=NetVM-Second'
wpa_cli -i wlan0 status | grep -qx 'wpa_state=COMPLETED'
ip -4 addr show wlan0 | grep -Eq 'inet 198[.]51[.]100[.](1[0-9]|20)/24 '
ip route show default | grep -Fq 'via 198.51.100.1 dev wlan0'
read -r lease gateway < /run/netvm-lease
test "$gateway" = 198.51.100.1
ip -4 addr show wlan0 | grep -Fq "inet $lease/"
check_station wlan2 "$lease"
echo NETVM_MAC_SECOND_OK
python3 -I /root/lab_submit.py
python3 -I /root/no_web.py
echo NETVM_SWITCH_OK
# Try the first AP with a valid-length but incorrect password. Check the
# recovered association independently of the helper's own success criteria.
python3 -I /root/lab_submit.py /run/netvm-ap.conf --wrong-password
python3 -I /root/lab_submit.py
wpa_cli -i wlan0 status | grep -Fxq 'ssid=NetVM-Second'
wpa_cli -i wlan0 status | grep -qx 'wpa_state=COMPLETED'
read -r restored router < /run/netvm-lease
test "$lease" = "$restored" && test "$gateway" = "$router" || exit 1
ip -4 addr show wlan0 | grep -Fq "inet $restored/"
ip route show default | grep -Fq "via $router dev wlan0"
check_station wlan2 "$restored"
echo NETVM_ROLLBACK_OK
