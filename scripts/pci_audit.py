"""Read-only inventory and compatibility entry point for profile enrollment."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import sys

PCI = Path('/sys/bus/pci/devices')
BDF = r'[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]'


def require(test, message):
    if not test:
        raise ValueError(message)


def confirm_controller(bdf, question):
    require(re.fullmatch(BDF, bdf), 'Некорректный адрес PCI')
    print(f'[PCI] Проверен USB-контроллер {bdf}. {question}', flush=True)
    for attempt in range(3):
        answer = input('Подтвердить? д или y — да, Enter — отмена. ').strip().casefold()
        if answer in ('д', 'да', 'y', 'yes'):
            return
        require(answer not in ('', 'н', 'нет', 'n', 'no'), 'Операция отменена пользователем')
        require(not re.fullmatch(BDF, answer), 'Адрес не является подтверждением. Операция отменена')
        if attempt < 2:
            print('[WARN] Введите д или y для подтверждения. Enter отменяет действие.')
    raise ValueError('Действие с USB-контроллером не подтверждено за три попытки')


def identity(device):
    path = device.resolve(strict=True)
    # Keep upstream slot/function numbers, independent of downstream bus numbers.
    slots = [p.split(':')[-1] for p in path.parts if re.fullmatch(BDF, p)]
    root = next(p for p in path.parts if p.startswith('pci') and ':' in p)
    fields = [(device / k).read_text().strip().removeprefix('0x')
              for k in ('vendor', 'device', 'subsystem_vendor', 'subsystem_device')]
    require(all(re.fullmatch('[0-9a-f]{4}', f) for f in fields), 'Invalid PCI ID')
    return ':'.join(fields[:2]), '/'.join([root, *slots, ':'.join(fields[2:])])


def kernel_safety():
    cmdline = Path('/proc/cmdline').read_text()
    require(not re.search(r'(?:^|\s)(pcie_acs_override|vfio[-_]pci\.ids)=', cmdline),
            'Unsafe ACS override or legacy global VFIO binding')
    for flag in ('vfio/parameters/enable_unsafe_noiommu_mode',
                 'vfio_iommu_type1/parameters/allow_unsafe_interrupts'):
        parameter = Path('/sys/module') / flag
        if parameter.exists():
            require(parameter.read_text().strip() in ('0', 'N'), f'Unsafe VFIO setting: {flag}')


def check_ports(roots):
    """Refuse internal ports and companion ports owned by another function."""
    ports = {}
    for root in roots:
        bus = root.name[3:]
        hub = root / f'{bus}-0:1.0'
        visible = [port for port in hub.iterdir()
                   if re.fullmatch(r'usb[0-9]+-port[0-9]+', port.name)]
        expected = int((root / 'maxchild').read_text())
        require(expected > 0 and len(visible) == expected, f'{root.name}: incomplete port inventory')
        for port in visible:
            kind = (port / 'connect_type').read_text().strip()
            require(kind in ('hotplug', 'not used', 'unknown'),
                    f'{port.name}: internal or unsupported port ({kind})')
            ports[port.resolve(strict=True)] = kind
    require(any(kind != 'not used' for kind in ports.values()), 'No usable USB ports')
    for port, kind in ports.items():
        peer = port / 'peer'
        if peer.is_symlink():
            other = peer.resolve(strict=True)
            require(other != port and other in ports and
                    (other / 'peer').resolve(strict=True) == port,
                    f'{port.name}: companion port outside controller or inconsistent')
        elif kind != 'not used':
            print(f'  {port.name}: нет данных о парном порте, проверить USB 2 и USB 3 отдельно')
        if kind == 'unknown':
            print(f'  {port.name}: назначение неизвестно, требуется физическая проверка')


def check_reset(device):
    methods = (device / 'reset_method').read_text().split()
    local = {'flr', 'af_flr', 'pm', 'device_specific'}
    require(methods and methods[0] in local,
            f'First reset method must be independent: {methods}')
    require(set(methods) <= local | {'bus'}, f'Unknown reset scope: {methods}')
    if 'bus' in methods:
        # A failed function reset may fall back to resetting the secondary bus.
        # IOMMU group boundaries do not describe the scope of a bus reset.
        target = device.resolve(strict=True)
        bridge = target.parent
        require(re.fullmatch(BDF, bridge.name) and
                re.fullmatch('0x0604[0-9a-f]{2}', (bridge/'class').read_text().strip()),
                'Cannot verify upstream bridge for bus reset')
        functions = [p for p in bridge.iterdir() if re.fullmatch(BDF, p.name)]
        require(functions == [target],
                f'Bus reset could affect other functions: {[p.name for p in functions]}')


def inspect(device, running=False):
    require(re.fullmatch(BDF, device.name), 'Invalid BDF')
    kernel_safety()
    require((device / 'class').read_text().strip() == '0x0c0330', 'Not xHCI')
    pci_id, location = identity(device)
    info = subprocess.check_output(['lspci', '-Dnnk', '-s', device.name], text=True)
    require(info.startswith(device.name + ' ') and f'[{pci_id}]' in info.splitlines()[0],
            'lspci/sysfs mismatch')
    group = (device / 'iommu_group').resolve(strict=True)
    members = list((group / 'devices').iterdir())
    require(group.name.isdecimal() and len(members) == 1 and
            members[0].name == device.name and members[0].samefile(device),
            f'IOMMU {group.name}: {[p.name for p in members]}')
    driver = (device / 'driver').resolve(strict=True).name
    print(device.name, pci_id, location, 'IOMMU', group.name, driver)
    if running:
        require(driver == 'vfio-pci', 'Running VM requires vfio-pci')
    else:
        require(driver == 'xhci_hcd', 'USB inventory unavailable, refuse assignment')
        roots = [p for p in device.iterdir() if re.fullmatch('usb[0-9]+', p.name)]
        require(roots, 'No visible USB root hubs')
        busy = []
        for root in roots:
            for child in root.iterdir():
                if re.fullmatch(r'[0-9]+-[0-9]+', child.name):
                    busy.append(child.name)
        require(not busy, f'USB devices attached: {busy}')
        check_ports(roots)
        check_reset(device)
    return dict(USB_PCI_BDF=device.name, USB_PCI_ID=pci_id,
                USB_IOMMU_GROUP=group.name, USB_PCI_PATH=location)


def check(config, running=False):
    bdf = config['USB_PCI_BDF']
    require(bdf, 'Контроллер не выбран. Проверьте порты перед --select.')
    require(re.fullmatch(BDF, bdf), 'Invalid BDF')
    actual = inspect(PCI / bdf, running)
    for k, v in actual.items():
        require(config.get(k) == v, f'{k} changed or absent. Repeat physical port verification.')
    return actual


def enroll(bdf):
    from profiles import execute
    execute('enroll', 'pci-' + re.sub(r'[:.]', '-', bdf), bdf)


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--select')
    group.add_argument('--check-only', action='store_true')
    group.add_argument('--running', action='store_true')
    group.add_argument('--list', action='store_true')
    args = parser.parse_args()
    if args.select:
        enroll(args.select)
    elif args.check_only or args.running:
        check(os.environ, args.running)
    else:
        available = 0
        for device in sorted(PCI.iterdir()):
            if (device / 'class').read_text().strip() != '0x0c0330':
                continue
            try:
                inspect(device)
                print('  Пуст при осмотре. Требуется проверка физических портов.')
                available += 1
            except (ValueError, OSError, subprocess.SubprocessError) as e:
                print(device.name, 'ОТКАЗ', e)
        require(available, 'No eligible empty xHCI controllers')


if __name__ == '__main__':
    try:
        main()
    except (EOFError, ValueError, KeyError, OSError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
