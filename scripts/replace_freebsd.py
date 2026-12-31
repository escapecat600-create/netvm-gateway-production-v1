"""One reviewed replacement of the failed FreeBSD first boot."""
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from xml.etree import ElementTree as ET

import yaml
import backup_freebsd as cold
from development import development
from service_state import setup_lock
import check_freebsd as guest
import review_freebsd as review
from review_freebsd import plan, deploy, lan, require, virsh
from trace_freebsd import RECEIPT

BUILD = plan.ROOT/'build'


def backup_digest(folder, text):
    matches = re.findall(r'^\[OK\] Проверенная автономная копия (\S+)\nSHA-256 ([0-9a-f]{64})$', text, re.M)
    require(len(matches) == 1 and matches[0][0] == str(folder/'standalone.qcow2')
            and '[FAIL]' not in text and text.rstrip().endswith('[OK] Прежняя ВМ запущена. Замена не выполнялась.'),
            'Нет успешной резервной копии для этого плана.')
    return matches[0][1]


def verify_copy(folder, digest):
    target = str(folder/'standalone.qcow2')
    plan.run('sudo','test','!', '-L',target)
    require(plan.run('sudo','sha256sum',target).split()[0] == digest, 'SHA-256 копии не совпадает.')
    info = json.loads(plan.run('sudo','qemu-img','info','--output=json',target))
    require(info['format']=='qcow2' and info['virtual-size']==8*1024**3 and not info.get('backing-filename'),
            'Нужна автономная копия 8 ГиБ.')
    plan.run('sudo','qemu-img','check','-f','qcow2',target)


def same_changes(old, fresh):
    def changes(data):
        return json.dumps(sorted(data['resource_changes'], key=lambda row: row['address']), sort_keys=True)
    require(changes(old) == changes(fresh), 'Свежий план отличается от проверенного. Замена отменена.')


def rehearse(folder):
    source = str(folder/'standalone.qcow2')
    restored = str(folder/'restore-test.qcow2')
    plan.run('sudo','test','!', '-e',restored)
    plan.run('sudo','qemu-img','convert','-f','qcow2','-O','qcow2','-B',plan.BASE,'-F','qcow2',source,restored)
    plan.run('sudo','qemu-img','check','-f','qcow2',restored)
    plan.run('sudo','qemu-img','compare','-f','qcow2','-F','qcow2',source,restored)
    print('[OK] Контрольный диск с исходной базой совпадает по содержимому с финальной копией.')


def wait_guest():
    mac = guest.guest()
    deadline = time.monotonic()+180
    while True:
        try:
            return guest.probe(mac, direct_arp=True)
        except guest.NotReady as exc:
            if time.monotonic() >= deadline:
                raise
            print(f'[WAIT] До конца ожидания {int(deadline-time.monotonic())} с. {exc}')
            time.sleep(8)


def replace(folder, digest, uuid, before, paths):
    xml = plan.run('sudo','cat',str(folder/'domain.xml'))
    def check():
        require(virsh('dumpxml',uuid,'--inactive') == xml and virsh('domuuid',cold.NAME)==uuid,
                'Изменилась ВМ.')
        require('sys-net' not in virsh('list','--all','--name').splitlines() and
                not virsh('snapshot-list',uuid,'--name'), 'Обнаружены sys-net или снимки.')
        require(not any(Path(p).exists() for p in ('/run/netvm-gateway.enabled','/etc/netvm-gateway.enabled')),
                'Требуется Development mode.')
        deploy.postcheck(before,paths)
        return cold.check_files(folder,digest)

    check()
    print('Будут выключены и заменены sys-firewall, её диск и ISO. Новая ВМ получит новые ключи SSH.')
    print('Каталог восстановления', folder)
    require(input('Для замены введите REPLACE sys-firewall: ') == 'REPLACE sys-firewall', 'Отмена.')
    check()
    require(cold.state(uuid)=='running','Изменилось состояние ВМ.')
    with cold.stopped(uuid,xml,'replace'):
        cold.backup(folder,uuid)
        rehearse(folder)
        path = check()
        require(cold.state(uuid)=='shut off','ВМ снова запущена.')
    try:
        print('[INFO] Начинается применение проверенного плана.',flush=True)
        subprocess.run([*deploy.TOFU,'apply','-input=false','-no-color',path], check=True)
        deploy.postcheck(before,paths)
        cold.finish_replacement(uuid)
    except BaseException:
        print('[WARN] Применение уже началось. Сохраните текущий state. Не повторяйте замену и не возвращайте старый state вручную.')
        raise
    print('[OK] Замена завершена. Повторять её нельзя. Для проверки используйте --verify-freebsd.')
    wait_guest()
    deploy.postcheck(before,paths)


def main():
    require(sys.stdin.isatty() and not os.getenv('SSH_CONNECTION'),'Нужен локальный терминал.')
    folder,digest = cold.receipt(review.report(BUILD,'review'))
    path = cold.check_files(folder,digest)
    verify_copy(folder,backup_digest(folder,review.report(BUILD,'backup')))
    require(shutil.disk_usage(folder.parent).free > 20*1024**3, 'Нужно 20 ГиБ свободного места.')
    require(plan.run('sudo','sha256sum',plan.BASE).split()[0] == RECEIPT.read_text().strip(),
            'Изменился базовый образ.')
    old = json.loads(plan.run(*deploy.TOFU,'show','-json',path))
    fresh, digest, uuid, data, before, paths = review.review()
    same_changes(old,data)
    require(cold.state(uuid)=='running', 'Нужна работающая исходная ВМ.')
    replace(fresh,digest,uuid,before,paths)


if __name__ == '__main__':
    try:
        with development(), setup_lock():
            main()
    except yaml.YAMLError:
        sys.exit('[FAIL] Ошибка YAML.')
    except (ValueError, KeyError, TypeError, OSError, EOFError, ET.ParseError, subprocess.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
