"""Management-only boot policy and checks for a NetBSD guest."""
from ipaddress import IPv4Address

import endpoint
from gateway_nodes import ADDITIONAL
from pci_audit import require

NODE, = (node for node in ADDITIONAL if node.name=='sys-netbsd')
DNS = '9.9.9.9'
NONPUBLIC = ('0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, '
             '172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, '
             '198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4')


def _check(ip):
    require(type(ip) is str and IPv4Address(ip) in endpoint.NETWORK.hosts() and ip!=endpoint.HOST,
            'Недопустимый IPv4 узла NetBSD')


def npf_policy(lan_ip, port=None, *, node=NODE):
    """Until service installation, only the pinned management path is reachable."""
    _check(lan_ip)
    rules = []
    if port is not None:
        endpoint.validated(lan_ip,port)
        rules.append('$nonpublic = { '+NONPUBLIC+' }')
    rules += ['procedure "netvm_normalize" {', '    normalize: "random-id"', '}', 'group default {']
    ingress = (f'    pass stateful in final on vioif0 family inet4 proto tcp '
               f'from {endpoint.HOST} to {lan_ip} port ')
    outgoing = '    pass stateful out final on vioif1 family inet4 proto '
    apply = ' apply "netvm_normalize"'
    rules.append(ingress+'22'+apply)
    if port is not None:
        rules += [ingress+str(port)+apply,
                  '    block out final on vioif1 family inet4 from any to $nonpublic']
        for proto in ('udp','tcp'):
            rules.append(outgoing+f'{proto} from {node.address} to {DNS} port 53'+apply)
        rules += ['    block out final on vioif1 family inet4 proto tcp from any to any port 53',
                  outgoing+f'tcp from {node.address} to any'+apply]
    return '\n'.join(rules+['    block all','}',''])


def login_checks(ip, *, node=NODE):
    """Read-only preflight for a pinned, non-multiplexed SSH session."""
    _check(ip)
    # NetBSD ifconfig can print the prefix length or a hexadecimal mask.
    return f"""set -eu
export LC_ALL=C PATH=/sbin:/bin:/usr/sbin:/usr/bin
test "$(uname -s)" = NetBSD
test "$(uname -r)" = 11.1
test "$(id -u)" = 0
test "$(hostname -s)" = {node.name}
set -- $SSH_CONNECTION
test "$#" = 4 && test "$1" = {endpoint.HOST} && test "$3" = {ip} && test "$4" = 22 || exit 1
check_if() {{
    data=$(ifconfig "$1")
    printf '%s\\n' "$data" | awk -v ip="$2" -v prefix="$3" -v mask="$4" '
        $1=="inet" {{ n++; if ($2==ip"/"prefix || ($2==ip && $3=="netmask" && $4==mask)) ok=1 }}
        $1=="inet6" {{ ipv6++ }}
        END {{ exit !(n==1 && ok==1 && !ipv6) }}'
}}
check_if vioif0 {ip} {endpoint.NETWORK.prefixlen} {hex(int(endpoint.NETWORK.netmask))}
check_if vioif1 {node.address} {node.network.prefixlen} {hex(int(node.network.netmask))}
route_data=$(route -n get default)
printf '%s\\n' "$route_data" | awk '$1=="gateway:" {{print $2}}' | grep -Fxq {node.gateway}
test "$(sysctl -n net.inet.ip.forwarding)" = 0
test "$(sysctl -n net.inet6.ip6.forwarding)" = 0
test "$(awk '$1=="nameserver" {{print $2}}' /etc/resolv.conf)" = {DNS}
npf_status=$(npfctl show)
printf '%s\\n' "$npf_status" | grep -Eq '^# filtering:[[:space:]]+active[[:space:]]*$'
printf '%s\\n' "$npf_status" | grep -Fq 'netvm_normalize'
"""
