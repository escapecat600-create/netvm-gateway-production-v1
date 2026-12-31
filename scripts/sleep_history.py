"""Read retained system journal evidence for host sleep and NetVM activity.

One row is a systemd sleep phase. A staged service may perform several phases.
Missing evidence does not establish a crash or a cause. No host state is changed.
"""
import argparse
from collections import Counter
from datetime import datetime
import hashlib
import json
import re
import subprocess
import sys
from uuid import UUID

if __name__ == '__main__':
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import gateway_nodes as registry

MODES = ('suspend', 'hibernate', 'hybrid-sleep', 'suspend-then-hibernate')
OPERATIONS = {
    'suspend': ('suspend',),
    'hibernate': ('hibernate',),
    'hybrid-sleep': ('hybrid-sleep', 'suspend'),
    'suspend-then-hibernate': ('suspend-then-hibernate', 'suspend', 'hibernate'),
}
OPERATION = re.compile(r"(Performing sleep operation|System returned from sleep operation) "
                       r"'(" + '|'.join(MODES) + r")'(?:\.{1,3}|…)?")
MACHINE = re.compile(r'(New machine|Machine) qemu-(\d+)-([a-z][a-z0-9-]*)( terminated)?\.')
CONTROL = re.compile(r'\bop=(start|stop) .*?vm="([a-z][a-z0-9-]*)".*?res=success\b')
IDENTITY = re.compile(r'^VIRT_(?:RESOURCE|CONTROL) pid=(\d+) .*?vm="([a-z][a-z0-9-]*)" '
                      r'uuid=([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}) ')
PCI = re.compile(r'\bbus=pci device="([0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7])"')
REQUEST = re.compile(r"([a-z-]+) requested from client PID \d+ \('([^']+)'\) \(unit [^)]+\)\.\.\.")
REQUESTERS = ('systemctl', 'cosmic-applet-p')
RESET_REASON = re.compile(r'x86/amd: Previous system reset reason \[(0x[0-9a-f]{8})\]: (.+)')
SYNC_FLOOD = 'an uncorrected error caused a data fabric sync flood event'
RESET = re.compile(r'vfio-pci [0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]: reset done\b')
PM = re.compile(r'PM: (suspend|hibernation: hibernation) (entry|exit)(?: \((s2idle|deep|shallow)\))?')
PATTERN = (r"^Performing sleep operation |^System returned from sleep operation |"
           r"^Failed to put system to sleep|^Failed to perform sleep operation|"
           r"^PM: (suspend |hibernation: hibernation |.*failed)|"
           r"^(New machine|Machine) qemu-[0-9]+-|^VIRT_CONTROL |^VIRT_RESOURCE .*bus=pci |"
           r"^vfio-pci .*: reset done|^x86/amd: Previous system reset reason |"
           rf"^({'|'.join(MODES)}) requested from client PID |"
           r"^/dev/.*: recovering journal|system\.journal corrupted or uncleanly shut down")
FIELDS = 'MESSAGE,SYSLOG_IDENTIFIER,_TRANSPORT,_AUDIT_TYPE_NAME,_SYSTEMD_UNIT,_SYSTEMD_INVOCATION_ID,_BOOT_ID,SLEEP'


def journal(*args, empty=False):
    result = subprocess.run(['journalctl', '--no-pager', '--system', '--output=json', *args],
                            capture_output=True, text=True, timeout=90)
    # journalctl --grep returns 1 for an empty selection. A warning about
    # inaccessible files or truncated input must not look like a clean history.
    if empty and result.returncode == 1 and not result.stdout.strip() and not result.stderr.strip():
        return ''
    if result.returncode or result.stderr.strip():
        raise ValueError('Не удалось полностью прочитать системный журнал. Проверьте доступ к journalctl.')
    return result.stdout


def records():
    rows = json.loads(journal('--list-boots'))
    if not isinstance(rows, list) or not rows:
        raise ValueError('В журнале нет доступных загрузок.')
    for row in sorted(rows, key=lambda b: int(b['index'])):
        boot = UUID(row['boot_id']).hex
        raw = journal('--boot=' + boot, '--grep=' + PATTERN, '--output-fields=' + FIELDS, empty=True)
        yield row, (json.loads(line) for line in raw.splitlines() if line.strip())


def date_arg(s):
    date = datetime.fromisoformat(s)
    return date.timestamp()  # Naive input uses the host's local zone on that date.


def iso(seconds):
    return datetime.fromtimestamp(seconds).astimezone().isoformat(timespec='seconds')


def guest_context(active, audited):
    scopes = sorted(set(active.values()))
    audit = sorted(audited)
    if scopes != audit or len(scopes) != len(active):
        return scopes, audit, 'conflict'
    return scopes, audit, 'observed' if registry.UPLINK in audit else 'not-observed'


class PciAudit:
    """Keep only start-time assignments confirmed by the same libvirt process and VM UUID."""

    def __init__(self):
        self.pending = {}
        self.devices = {}

    def clear(self, name):
        self.pending.pop(name, None)
        self.devices.pop(name, None)

    def resource(self, msg, active):
        device = PCI.search(msg)
        if not device or not re.search(r'\bres=success\b', msg):
            return
        bdf = device[1]
        # A detach, a second claimant or an unknown PCI operation invalidates
        # the previous evidence. Never infer ownership from a VFIO reset.
        conflict = False
        for by_name in (self.pending, self.devices):
            for entries in by_name.values():
                if bdf in entries:
                    del entries[bdf]
                    conflict = True
        identity = IDENTITY.match(msg)
        if (not conflict and identity and ' resrc=dev reason=start ' in msg
                and list(active.values()).count(identity[2]) == 1):
            self.pending.setdefault(identity[2], {})[bdf] = identity.groups()

    def control(self, msg, action):
        name = action[2]
        pending = self.pending.pop(name, {})
        self.devices.pop(name, None)
        identity = IDENTITY.match(msg)
        if action[1] == 'start' and identity:
            self.devices[name] = {bdf: owner for bdf, owner in pending.items() if owner == identity.groups()}

    def snapshot(self, roles, scopes, context):
        if context == 'conflict':
            return {}
        return {roles[name]: sorted(self.devices[name]) for name in scopes if self.devices.get(name)}


def monotonic_us(event):
    value = event.get('__MONOTONIC_TIMESTAMP')
    return int(value) if isinstance(value, str) and value.isdecimal() else None


def requester(requests, event, service):
    """Report a single recent logind request for the service, never arbitrary client text."""
    now = monotonic_us(event)
    if now is None:
        return None
    recent = [(mode, client) for stamp, mode, client in requests if 0 <= now-stamp <= 15_000_000]
    if len(recent) == 1 and recent[0][0] == service and recent[0][1] in REQUESTERS:
        return recent[0][1]
    return None


def sleep_unit(event):
    unit = event.get('_SYSTEMD_UNIT', '')
    return next((mode for mode in MODES if unit == f'systemd-{mode}.service'), None)


def phase_event(phase, msg):
    """Match one kernel cycle. A different entry cannot supply a missing exit."""
    if 'failed' in msg.lower():
        phase['failed'] = True
        return
    match = PM.fullmatch(msg)
    if not match:
        return
    family = 'suspend' if match[1] == 'suspend' else 'hibernate'
    if match[2] == 'entry':
        if phase['entry'] or phase['systemd_return']:
            phase['ambiguous'] = True
            return
        phase['entry'] = family
        phase['state'] = match[3]
    elif phase['entry'] == family:
        phase['exit'] = True
    else:
        phase['ambiguous'] = True


def outcome(phase):
    if phase['failed']:
        return 'failed'
    if phase['ambiguous']:
        return 'incomplete'
    entry = phase['entry']
    mode = phase['operation']
    expected = {'suspend': ('suspend',), 'hibernate': ('hibernate',),
                'hybrid-sleep': ('hibernate',), 'suspend-then-hibernate': ('suspend', 'hibernate')}
    if entry in expected[mode] and phase['exit'] and phase['systemd_return']:
        return 'returned'
    return 'incomplete'


def analyze(source, since=float('-inf'), until=float('inf')):
    boots, attempts = [], []
    roles = {registry.UPLINK: 'uplink', registry.PRIMARY: 'primary',
             **{node.name: node.role for node in registry.ADDITIONAL}}
    for row, events in source:
        uid = UUID(row['boot_id']).hex
        # Match run_log.boot_tag(), which hashes the hyphenated /proc boot ID.
        tag = hashlib.sha256(str(UUID(uid)).encode()).hexdigest()[:12]
        boot = dict(tag=tag, first=int(row['first_entry'])/1e6, last=int(row['last_entry'])/1e6,
                    unclean=False, replay=False, ignored=0, resets=[])
        boots.append(boot)
        active, audited = {}, set()
        pci = PciAudit()
        requests = []
        reset = False
        phase = invocation = None
        for event in events:
            msg = event.get('MESSAGE')
            if event.get('_BOOT_ID') != uid or not isinstance(msg, str):
                boot['ignored'] += 1
                continue
            origin = event.get('SYSLOG_IDENTIFIER')
            kernel = origin == 'kernel' and event.get('_TRANSPORT') == 'kernel'
            if origin == 'systemd-logind' and event.get('_SYSTEMD_UNIT') == 'systemd-logind.service':
                request = REQUEST.fullmatch(msg)
                stamp = monotonic_us(event)
                if request and stamp is not None:
                    requests.append((stamp, request[1], request[2]))
            if kernel and (reason := RESET_REASON.fullmatch(msg)):
                kind = ' data-fabric-sync-flood' if reason[2] == SYNC_FLOOD else ''
                boot['resets'].append(reason[1] + kind)
            if origin == 'systemd-machined' and event.get('_SYSTEMD_UNIT') == 'systemd-machined.service':
                machine = MACHINE.fullmatch(msg)
                if not machine or machine[3] not in roles:
                    continue
                if machine[1] == 'New machine' and not machine[4]:
                    pci.clear(active.get(machine[2]))
                    pci.clear(machine[3])
                    active[machine[2]] = machine[3]
                    if machine[3] == registry.UPLINK:
                        reset = False
                elif machine[4] and active.get(machine[2]) == machine[3]:
                    pci.clear(machine[3])
                    del active[machine[2]]
            if origin == 'audit' and event.get('_TRANSPORT') == 'audit':
                kind = event.get('_AUDIT_TYPE_NAME')
                if kind == 'VIRT_RESOURCE' and msg.startswith('VIRT_RESOURCE '):
                    pci.resource(msg, active)
                if kind == 'VIRT_CONTROL' and msg.startswith('VIRT_CONTROL '):
                    action = CONTROL.search(msg)
                    if action and action[2] in roles:
                        pci.control(msg, action)
                        (audited.add if action[1] == 'start' else audited.discard)(action[2])
            if kernel and RESET.match(msg) and registry.UPLINK in active.values():
                # Any VFIO device may cause a reset. Never attribute it to a
                # particular controller or VM from timing alone.
                reset = True
            if msg.startswith('/dev/') and 'recovering journal' in msg and 'fsck' in (origin or ''):
                boot['replay'] = True
            if 'system.journal corrupted or uncleanly shut down' in msg and origin == 'systemd-journald':
                boot['unclean'] = True

            if kernel and phase and msg.startswith('PM: '):
                phase_event(phase, msg)
                if phase['systemd_return'] and phase['exit']:
                    phase = None
            if origin != 'systemd-sleep':
                continue
            action = OPERATION.fullmatch(msg)
            unit = sleep_unit(event)
            call = event.get('_SYSTEMD_INVOCATION_ID')
            if action and action[1].startswith('Performing'):
                # New starts always close the previous phase, even when the
                # current service metadata is incomplete.
                invocation = call
                scopes, audit, context = guest_context(active, audited)
                phase = dict(boot=tag, stamp=int(event['__REALTIME_TIMESTAMP'])/1e6, operation=action[2],
                             service=unit, guests=scopes, audit=audit, sys_net=context,
                             requester=requester(requests, event, unit), pci=pci.snapshot(roles, scopes, context),
                             vfio_reset_in_net_scope=reset and registry.UPLINK in scopes,
                             entry=None, state=None, exit=False, systemd_return=False, failed=False,
                             ambiguous=action[2] not in OPERATIONS.get(unit, ())
                             or event.get('SLEEP', action[2]) != action[2]
                             or (call is not None and (not isinstance(call, str) or not call)))
                requests.clear()
                attempts.append((len(boots)-1, phase))
            elif phase and call == invocation and unit == phase['service']:
                if msg.startswith(('Failed to put system to sleep', 'Failed to perform sleep operation')):
                    phase['failed'] = True
                elif (action and action[2] == phase['operation'] and phase['entry']
                      and event.get('SLEEP', action[2]) == action[2]):
                    phase['systemd_return'] = True
            # Journal delivery can put the systemd reply ahead of PM exit.
            if phase and phase['systemd_return'] and phase['exit']:
                phase = None

    selected = []
    for pos, (index, phase) in enumerate(attempts):
        if not since <= phase['stamp'] < until:
            continue
        phase['time'] = iso(phase.pop('stamp'))
        phase['outcome'] = outcome(phase)
        # A later sleep attempt in this boot rules out attributing the next
        # boot's evidence to this phase, even outside the requested window.
        last = pos + 1 == len(attempts) or attempts[pos+1][0] != index
        if last and phase['outcome'] != 'returned' and index+1 < len(boots):
            following = boots[index+1]
            phase['next_boot'] = {key: following[key] for key in ('tag', 'unclean', 'replay')}
            reasons = following['resets']
            phase['next_boot']['reset_reason'] = reasons[0] if len(reasons) == 1 else None
        selected.append(phase)
    counts = Counter(item['outcome'] for item in selected)
    return dict(boots=len(boots), first=iso(min(b['first'] for b in boots)) if boots else None,
                last=iso(max(b['last'] for b in boots)) if boots else None,
                ignored=sum(b['ignored'] for b in boots), roles=roles, attempts=selected,
                counts={key: counts[key] for key in ('returned', 'incomplete', 'failed')})


def display(result):
    roles = result['roles']
    def labels(names):
        return ','.join(role for name, role in roles.items() if name in names) or '-'

    print(f"Доступный журнал {result['first']} — {result['last']} | загрузок {result['boots']} | "
          f"пропущено записей {result['ignored']}")
    print('Время хоста | загрузка | служба / операция | клиент logind | состояние | роли ВМ | аудит | PCI при запуске | '
          'вход / выход PM / возврат systemd | результат | следующая загрузка (unclean/replay, причина сброса)')
    for item in result['attempts']:
        following = item.get('next_boot')
        device_list = ','.join(f'{role}={bdf}' for role, devices in item['pci'].items() for bdf in devices)
        next_info = ('{tag} {unclean}/{replay} '.format(**following) + (following['reset_reason'] or '-')
                     if following else '-')
        print(item['time'], item['boot'], (item['service'] or '?')+'/'+item['operation'],
              item['requester'] or '-', item['state'] or '-', labels(item['guests']), labels(item['audit']),
              device_list or '-',
              f"{item['entry'] or '-'}/{int(item['exit'])}/{int(item['systemd_return'])}", item['outcome'],
              next_info, sep=' | ')
    totals = result['counts']
    print(f"Фаз {len(result['attempts'])} | возврат подтверждён {totals['returned']} | "
          f"свидетельств недостаточно {totals['incomplete']} | явная ошибка {totals['failed']}")
    for state in ('observed', 'not-observed', 'conflict'):
        group = Counter(x['outcome'] for x in result['attempts'] if x['sys_net'] == state)
        print(f"uplink {state} | returned {group['returned']} | incomplete {group['incomplete']} | failed {group['failed']}")
    print('Клиент указан для единственного известного запроса logind за 15 с до сна. PCI указан по аудиту запуска ВМ.')
    print('Если ядро указало причину сброса при следующей загрузке, она приведена в отчёте. Связь со сном требует проверки.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--since', type=date_arg, default=float('-inf'), help='ISO start, inclusive, host time by default')
    parser.add_argument('--until', type=date_arg, default=float('inf'), help='ISO end, exclusive, host time by default')
    parser.add_argument('--json', action='store_true', help='machine-readable report')
    args = parser.parse_args(argv)
    if args.since >= args.until:
        parser.error('--since must precede --until')
    try:
        result = analyze(records(), args.since, args.until)
    except (ValueError, KeyError, TypeError, OSError, OverflowError, subprocess.SubprocessError):
        sys.exit('Не удалось получить историю сна. Проверьте доступ к системному журналу и формат journalctl --list-boots.')
    if args.json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        display(result)


if __name__ == '__main__':
    main()
