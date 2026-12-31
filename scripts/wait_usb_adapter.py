"""Find one newly inserted interface without touching existing network devices."""
from pathlib import Path
import sys
import time

from wifi_adapter import USB, interfaces

NET = Path("/sys/class/net")


def added(before, rows):
    new = [row for row in rows if (row[0], row[1]) not in before]
    if not new:
        return None
    wifi = [row for row in new if row[3] and any(
        (NET / name / 'phy80211').exists() for name in row[3])]
    choices = wifi or new
    if len(choices) != 1 or len({row[0].split(':')[0] for row in new}) != 1:
        raise ValueError('Несколько USB-интерфейсов. Укажите нужный из ./install.sh --list-adapters')
    return choices[0]


def stable(probe, message):
    """Some radios disconnect and enumerate again while switching USB mode."""
    previous = last_poll = None
    end = time.monotonic()+90
    while True:
        now = time.monotonic()
        # A change first seen during the 90 s window still gets its full
        # three seconds of observation. Never start a new window after expiry.
        if now >= end and previous is None:
            raise ValueError(message)
        try:
            current = probe()
        except FileNotFoundError:
            # A device vanished while enumerating sysfs. Restart the quiet period.
            current = None
        now = time.monotonic()
        gap = last_poll is not None and now-last_poll > 1.5
        last_poll = now
        changed = current is None or current != previous or gap
        if now >= end and (changed or now > end+3):
            raise ValueError('Не подтверждено стабильное состояние USB. Проверьте адаптер и повторите.')
        if changed:
            previous, since = current, now
        elif now-since >= 3:
            return current
        time.sleep(0.5)


def wait():
    before = {(port, alias) for port, alias, *_ in interfaces()}
    print('Подключите новый USB Wi-Fi адаптер. Текущий не отключайте. Ожидание до 90 с.',file=sys.stderr)

    def inserted():
        row = added(before, list(interfaces()))
        if row:
            return row, (USB/row[0].split(':')[0]/'devnum').read_text()

    result, _ = stable(inserted, 'Новый адаптер не появился. Для подключённого укажите интерфейс явно.')
    print(f'Новый интерфейс {result[0]}, USB ID {result[2]}',file=sys.stderr)
    return result[0]


def removed(port, root):
    device = root/port.split(':')[0]
    def absent():
        try:
            device.lstat()
        except FileNotFoundError:
            return True
    stable(absent, 'Не удалось подтвердить извлечение адаптера за 90 с. Передача запрещена.')


if __name__ == '__main__':
    try:
        print(wait())
    except (ValueError, OSError) as exc:
        sys.exit(f'[FAIL] {exc}')
