"""One bounded read of the host journal. Return only aggregate event counts."""
from collections import Counter, defaultdict
import json
import re
import subprocess

import gateway_nodes as registry
import pci_audit as pci
import profiles
import sleep_history as sleep

ROLES = {registry.UPLINK:'uplink', registry.PRIMARY:'primary',
         **{node.name:node.role for node in registry.ADDITIONAL}}
LIMIT = 8192
FIELDS = 'MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_SYSTEMD_UNIT,_TRANSPORT,_AUDIT_TYPE_NAME,_COMM,_UID'
DAEMONS = ('virtqemud','libvirtd','virtnetworkd','virtlogd','virtproxyd')
MATCHES = ('_TRANSPORT=kernel','_AUDIT_TYPE_NAME=VIRT_CONTROL','_COMM=mtp-probe',
           'SYSLOG_IDENTIFIER=systemd-sleep','SYSLOG_IDENTIFIER=systemd-journald',
           '_COMM=qemu-system-x86','_COMM=qemu-kvm',
           *(f'_SYSTEMD_UNIT={name}.service' for name in DAEMONS))
CONTROL = re.compile(r'\bop=(start|stop) reason=([a-z_-]+) vm="([a-z][a-z0-9-]*)" .*?\bres=(success|failed|failure)\b')
ERROR = re.compile(r'\b(?:fail(?:ed|ure)?|error|fatal|fault|timeout|timed out|panic|hung|'
                   r'unresponsive|unexpectedly|not responding|aborted|crash(?:ed)?|stalled)\b')
KERNEL = {
    'vfio':re.compile(r'\bvfio'),
    'xhci':re.compile(r'\bxhci'),
    'iommu':re.compile(r'\b(?:iommu|amd-vi|dmar)\b'),
    'bridge':re.compile(r'\b(?:virbr[\w-]*|vnet\d+|bridge)\b'),
    'hardware':re.compile(r'\b(?:hardware error|machine check|mce|edac|aer|data fabric sync flood)\b'),
    'qemu':re.compile(r'\b(?:qemu|kvm|virtqemud|libvirtd)\b'),
}

def _usb_probe(row, message, counts, gaps):
    """Use only the full PCI path. Bus numbers alone can be reused."""
    if (row.get('_UID')!='0' or row.get('_COMM')!='mtp-probe'
            or row.get('_SYSTEMD_UNIT','systemd-udevd.service')!='systemd-udevd.service'):
        return
    try:
        profile = profiles.current_entry()
        device = (pci.PCI/profile['USB_PCI_BDF']).resolve(strict=True)
        pci.require(pci.identity(device)==(profile['USB_PCI_ID'],profile['USB_PCI_PATH']),
                    'Изменился профиль контроллера')
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        gaps['uplink_usb_profile'] = 1
        return
    pattern = (r'checking bus ([1-9][0-9]*), device [1-9][0-9]*: "'
               + re.escape(str(device)) + r'/usb\1/\1-[1-9][0-9]*"')
    if re.fullmatch(pattern,message):
        counts['uplink_usb_attach_warning'] = 1  # Multiple reports may describe one attachment.


def _audit(msg, roles, gaps):
    event = CONTROL.search(msg)
    if not event:
        gaps['audit_format'] += 1
        return
    action, reason, name, result = event.groups()
    if name not in ROLES:
        return
    if result!='success':
        action += '_failed'
    elif action=='stop' and reason!='shutdown':
        action = {'destroyed':'forced_stop', 'crashed':'crash', 'failed':'failed_stop'}.get(reason,'other_stop')
    roles[ROLES[name]][action] += 1


def _event(row, counts, roles, gaps):
    msg, origin = row.get('MESSAGE'), row.get('SYSLOG_IDENTIFIER')
    if not isinstance(msg,str):
        gaps['unreadable_message'] += 1
        return
    source = row.get('_TRANSPORT')
    if source=='syslog' and origin=='mtp-probe':
        _usb_probe(row,msg,counts,gaps)
        return
    if source=='audit' and row.get('_AUDIT_TYPE_NAME')=='VIRT_CONTROL' and msg.startswith('VIRT_CONTROL '):
        _audit(msg,roles,gaps)
        return
    lower = msg.lower()
    error = row.get('PRIORITY') in ('0','1','2','3') or ERROR.search(lower)
    if source=='kernel' and origin=='kernel':
        cycle = sleep.PM.fullmatch(msg)
        if cycle:
            counts['kernel_sleep' if cycle[2]=='entry' else 'kernel_wake'] += 1
        elif msg.startswith('PM: ') and error:
            counts['kernel_sleep_error'] += 1
        elif re.match(r'^vfio-pci .*: resetting(?: device)?$',msg):
            counts['vfio_reset_begin'] += 1
        elif sleep.RESET.match(msg):
            counts['vfio_reset_done'] += 1
        elif sleep.RESET_REASON.fullmatch(msg) and sleep.SYNC_FLOOD in lower:
            counts['hardware_sync_flood'] += 1
        elif 'callbacks suppressed' in lower or 'messages dropped' in lower:
            gaps['kernel_dropped'] += 1
        elif error or row.get('PRIORITY')=='4':
            for key,pattern in KERNEL.items():
                if pattern.search(lower):
                    counts[key+('_error' if error else '_warning')] += 1
    elif origin=='systemd-sleep' and sleep.sleep_unit(row):
        op = sleep.OPERATION.fullmatch(msg)
        if op:
            counts['sleep' if op[1].startswith('Performing') else 'wake'] += 1
        elif error:
            counts['sleep_error'] += 1
    elif origin=='systemd-journald' and row.get('_SYSTEMD_UNIT')=='systemd-journald.service':
        if lower.startswith(('suppressed ', 'missed ', 'dropped ')):
            gaps['journal_dropped'] += 1
        if 'corrupted or uncleanly shut down' in lower:
            counts['unclean_journal'] += 1
    elif error and row.get('_COMM') in ('qemu-system-x86','qemu-kvm'):
        counts['qemu_error'] += 1
    elif error and row.get('_SYSTEMD_UNIT') in tuple(name+'.service' for name in DAEMONS):
        counts['libvirt_error'] += 1


def collect(since: int, until: int) -> dict:
    """Unix seconds [since, until). An empty interval of evidence does not prove uptime."""
    if type(since) is not int or type(until) is not int or not 0<=since<until:
        raise ValueError('Неверные границы чтения системного журнала')
    counts, roles, gaps = Counter(), defaultdict(Counter), Counter()
    args = ['journalctl','--system','--no-pager','--output=json','--output-fields='+FIELDS,
            f'--since=@{since}',f'--until=@{until}',f'--lines=+{LIMIT+1}']
    for match in MATCHES:
        if match!=MATCHES[0]:
            args.append('+')
        args.append(match)
    try:
        result = subprocess.run(args,capture_output=True,stdin=subprocess.DEVNULL,timeout=12)
    except (OSError,subprocess.TimeoutExpired):
        gaps['journal_unavailable'] = 1
        return {'counts':dict(counts),'roles':{},'gaps':dict(gaps)}
    if result.returncode or result.stderr.strip():
        gaps['journal_incomplete'] += 1
    for index,line in enumerate(result.stdout.splitlines()):
        if index>=LIMIT:
            gaps['limit'] += 1
            break
        try:
            row = json.loads(line)
            stamp = row['__REALTIME_TIMESTAMP']
            if not isinstance(stamp,str) or not stamp.isdecimal():
                raise ValueError
            # journalctl --until includes the upper endpoint.
            if since*10**6 <= int(stamp) < until*10**6:
                _event(row,counts,roles,gaps)
        except (ValueError,TypeError,KeyError):
            gaps['invalid_record'] += 1
    return {'counts':dict(counts),'roles':{k:dict(v) for k,v in roles.items()},'gaps':dict(gaps)}
