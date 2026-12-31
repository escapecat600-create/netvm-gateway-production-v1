"""Offline FFS repair or restoration of the registered sys-openbsd from its own base."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import firewall_os
import parallel_disk
import parallel_domain as runtime
import parallel_image
from parallel_profile import OPENBSD as node
from pci_audit import require
from prepare_openbsd import identity, privileged, verify_base
import qcow_recovery as qcow
import ssh_access as access
from state_file import write_json


def offline(profile):
    require(node.load()==profile and not runtime.present(profile) and not runtime.linked(profile),
            'Для восстановления нужна остановленная sys-openbsd без временной сети')
    binding = node.binding(profile)
    require(access.identity('sys-firewall')==binding['primary_uuid']
            and access.identity('sys-net')==binding['net_uuid']
            and not runtime.attached(profile,binding['net_uuid']),
            'Проверьте UUID основной пары и отсутствие дополнительной карты OpenBSD')
    return binding


def current(profile,*,configured=True,from_base=False):
    binding = offline(profile)
    require((firewall_os._read(node.CONFIGURED)[0]==binding if configured else not os.path.lexists(node.CONFIGURED)),
            'Запись настройки sys-openbsd не совпадает с регистрацией диска')
    peers = {k:binding[k] for k in ('net_uuid','primary_uuid','lan_peer','wan_peer')}
    require(parallel_disk.verify(profile,peers,running=False,allow_leaks=from_base)==binding,'Изменился диск OpenBSD')
    return binding


def clone(folder,profile,binding):
    source = node.DISK
    before = qcow.stamp(source)
    require(str(before[1])==binding['inode'],'Другой inode исходного диска OpenBSD')
    require(shutil.disk_usage(folder).free > 12*1024**3,'Для восстановления нужно 12 ГиБ рабочего места')
    candidate = folder/'disk.qcow2'
    with candidate.open('xb') as output:
        os.fchmod(output.fileno(),0o600)
        subprocess.run(['sudo','cat','--',str(source)],stdout=output,check=True,timeout=300)
        os.fsync(output.fileno())
    digest = qcow.digest(candidate)
    require(privileged('sha256sum',source).split()[0]==digest and qcow.stamp(source)==before
            and current(profile)==binding,'Не подтверждена копия рабочего диска OpenBSD')
    parallel_image.validate_image(candidate)
    return candidate,digest


def prepare(folder,profile,binding):
    from openbsd_rescue import rescue
    host_key = node.receipt(profile)[0]['host_key']
    candidate,digest = clone(folder,profile,binding)
    original = qcow.stamp(candidate)[:2]
    print('[STEP] Проверка и исправление FFS только на копии sys-openbsd в изолированной QEMU',flush=True)
    programs_ok = rescue(folder,profile,host_key)
    require(qcow.stamp(candidate)[:2]==original,'Подменена рабочая копия OpenBSD')
    parallel_image.validate_image(candidate)
    parallel_image.sync(candidate)
    require(current(profile)==binding and privileged('sha256sum',node.DISK).split()[0]==digest,
            'Исходный диск изменился во время проверки FFS')
    repaired = qcow.digest(candidate)
    require(repaired!=digest,'Копия не изменилась. Нет основания заменять рабочий диск')
    return candidate,digest,repaired,programs_ok


def pending():
    return node.DIRECTORY/'ffs-pending.json'


def publish_stage(record):
    """Only give a candidate its eventual backup name after a durable journal."""
    saved = node.DISK.parent/record['backup']
    candidate = saved.with_name(saved.name.replace('.before-', '.candidate-'))
    if identity(saved):
        return  # Includes older journals and already completed exchanges.
    expected = f"f:{record['inode']}:1"
    require(identity(candidate)==expected, 'Не подтверждён подготовленный диск OpenBSD')
    privileged('mv','-nT',candidate,saved)
    require(not identity(candidate) and identity(saved)==expected, 'Подмена резервного пути OpenBSD')
    privileged('sync',saved.parent)


def stage(profile,binding,candidate,before,after,*,from_base=False,configured=True):
    """Make a protected sibling. After exchange this name holds the original."""
    prefix = 'sys-openbsd.candidate-base.' if from_base else 'sys-openbsd.candidate-ffs.'
    path = Path(privileged('mktemp',node.DISK.parent/(prefix+'XXXXXXXX')))
    require(path.parent==node.DISK.parent and re.fullmatch(re.escape(prefix)+r'[a-zA-Z0-9]{8}',path.name),
            'Неожиданное имя резервной копии OpenBSD')
    staged = None
    try:
        privileged('install','-o','root','-g','qemu','-m','0640',candidate,path)
        match = re.fullmatch(r'f:([1-9][0-9]*):1',identity(path))
        require(match and match[1]!=binding['inode'],'Не подтверждён отдельный inode восстановленной копии')
        staged = match[0]
        privileged('restorecon',path)
        verify_base(after,path)
        privileged('sync',path,path.parent)
        require(current(profile,configured=configured,from_base=from_base)==binding
                and privileged('sha256sum',node.DISK).split()[0]==before and identity(path)==staged,
                'Рабочий диск OpenBSD изменился до сохранения журнала')
        saved = path.with_name(path.name.replace('.candidate-', '.before-'))
        require(not identity(saved),'Уже существует резервная копия OpenBSD с этим именем')
        record = dict(binding=binding,backup=saved.name,inode=match[1],before=before,after=after)
        if from_base and not configured:
            record['unconfigured'] = True
        write_json(pending(),record,replace=False)
        publish_stage(record)
        return record
    finally:
        # A failed directory fsync can leave a published journal. Such a pair
        # must stay intact for resume, as must any replacement of our file.
        if staged and not os.path.lexists(pending()) and identity(path)==staged:
            privileged('unlink',path)
            privileged('sync',path.parent)


def finish(profile,record):
    """Resume by checking both identities, never blindly repeat an exchange."""
    old = record['binding']
    configured = 'unconfigured' not in record
    fields = {'binding','backup','inode','before','after'}
    require((set(record)==fields or (set(record)==fields|{'unconfigured'} and record['unconfigured'] is True
             and record['backup'].startswith('sys-openbsd.before-base.'))) and
            re.fullmatch(r'sys-openbsd\.before-(?:ffs|base)\.[a-zA-Z0-9]{8}',record['backup'])
            and re.fullmatch('[1-9][0-9]*',record['inode']) and record['inode']!=old['inode']
            and record['before']!=record['after']
            and all(re.fullmatch('[0-9a-f]{64}',record[k]) for k in ('before','after')),
            'Проверьте журнал восстановления OpenBSD')
    new = dict(old,inode=record['inode'])
    saved = node.DISK.parent/record['backup']
    from_base = saved.name.startswith('sys-openbsd.before-base.')
    old_config = node.DIRECTORY/(saved.name+'.configured.json')
    if from_base:
        image,receipt = node.receipt(profile)
        require(image['sha256']==record['after'] and receipt==old['receipt'],
                'Контрольная сумма базы или привязка образа OpenBSD изменилась')
    def guard():
        binding = offline(profile)
        if not configured:
            valid = not os.path.lexists(old_config) and not os.path.lexists(node.CONFIGURED)
        elif from_base:
            archived = os.path.lexists(old_config)
            if archived:
                require(firewall_os._read(old_config)[0]==old,'Чужая архивная запись настройки OpenBSD')
            valid = (firewall_os._read(node.CONFIGURED)[0]==old if os.path.lexists(node.CONFIGURED)
                     else archived and binding==new)
        else:
            valid = firewall_os._read(node.CONFIGURED)[0] in (old,new)
        require(valid and firewall_os._read(pending())[0]==record and binding in (old,new),
                'Во время восстановления изменились записи OpenBSD')
    def files():
        return identity(node.DISK),identity(saved)
    pair = (f"f:{old['inode']}:1",f"f:{new['inode']}:1")
    guard()
    # On a retry the journal may be visible after an interrupted directory sync.
    qcow.sync_dir(node.DIRECTORY)
    publish_stage(record)
    if files()==pair:
        # A previous attempt may have completed the rename but not this sync.
        privileged('sync',saved.parent)
        verify_base(record['after'],saved)
        require(current(profile,configured=configured,from_base=from_base)==old
                and privileged('sha256sum',node.DISK).split()[0]==record['before'],
                'Оригинал OpenBSD изменился')
        print('[INFO] При переключении исходный диск останется по пути',saved,flush=True)
        guard()
        require(files()==pair,'Подмена перед переключением дисков OpenBSD')
        privileged('mv','--exchange','--no-copy','-T',saved,node.DISK)
    require(files()==pair[::-1],'Не подтверждено переключение дисков. Сохраните оба файла и журнал.')
    # Includes a resumed exchange whose first directory sync failed.
    privileged('sync',node.DISK.parent)
    verify_base(record['after'],node.DISK)
    require(privileged('sha256sum',saved).split()[0]==record['before'],'Не подтверждён оригинал OpenBSD')
    guard()
    require(files()==pair[::-1],'Диски изменились перед завершением регистрации')
    if firewall_os._read(node.BINDING)[0]==old:
        write_json(node.BINDING,new)
    if from_base:
        # A pristine disk has no proxy. Preserve the old marker with the old disk
        # and let the normal first start configure the service after SSH verification.
        if configured and not os.path.lexists(old_config):
            write_json(old_config,old,replace=False)
        guard()
        if configured and os.path.lexists(node.CONFIGURED):
            require(firewall_os._read(node.CONFIGURED)[0]==old,'Изменилась запись настройки OpenBSD')
            node.CONFIGURED.unlink()
            qcow.sync_dir(node.DIRECTORY)
    elif firewall_os._read(node.CONFIGURED)[0]==old:
        write_json(node.CONFIGURED,new)
    require(current(profile,configured=not from_base)==new,'Не подтверждена регистрация исправленной копии OpenBSD')
    archive = node.DIRECTORY/(saved.name+'.json')
    if not os.path.lexists(archive):
        write_json(archive,record,replace=False)
    require(firewall_os._read(archive)[0]==record and firewall_os._read(pending())[0]==record,
            'Проверьте журнал восстановления OpenBSD перед запуском')
    qcow.sync_dir(node.DIRECTORY)
    pending().unlink()
    qcow.sync_dir(node.DIRECTORY)
    print('[OK] Зарегистрирована проверенная копия. Оригинал сохранён',saved,flush=True)
    if from_base:
        print('[OK] Для установки 3proxy выполните ./netvm parallel start --node sys-openbsd --trace-boot')


def restore_base(profile,binding,*,configured):
    print('[STEP] Сверка исходного образа OpenBSD с сохранённым профилем, ключом и SHA-256',flush=True)
    image,receipt = parallel_image.verify_bundle(profile)
    require(receipt==binding['receipt'],'Исходный образ не соответствует зарегистрированному диску OpenBSD')
    before = privileged('sha256sum',node.DISK).split()[0]
    after = image['sha256']
    require(before!=after,'На рабочем диске уже находится исходный образ')
    print('[INFO] Базовый образ сохранит IP, порт и ключ SSH. Текущий диск будет сохранён отдельно.',flush=True)
    print('[INFO] Локальные изменения гостя останутся на старом диске. При следующем старте роль установит 3proxy заново.',flush=True)
    if input('Переключить sys-openbsd на копию базы? Введите SWITCH или Enter для отмены: ')!='SWITCH':
        print('[OK] Переключение отменено. Рабочий диск не менялся.')
        return
    require(current(profile,configured=configured,from_base=True)==binding and node.receipt(profile)==(image,receipt),
            'После проверки изменились записи OpenBSD')
    record = stage(profile,binding,node.BUNDLE/'base.qcow2',before,after,from_base=True,configured=configured)
    finish(profile,record)


def repair(profile,*,from_base=False):
    require(os.geteuid()!=0,'Запускайте восстановление от обычного пользователя')
    if os.path.lexists(pending()):
        record = firewall_os._read(pending())[0]
        require(isinstance(record.get('backup'),str) and
                re.fullmatch(r'sys-openbsd\.before-(?:ffs|base)\.[a-zA-Z0-9]{8}',record['backup']),
                'Проверьте журнал восстановления OpenBSD')
        needs_base = record['backup'].startswith('sys-openbsd.before-base.')
        require(from_base==needs_base,'Завершите прерванную операцию через ./netvm parallel repair --node sys-openbsd'
                +(' --from-base' if needs_base else ''))
        require(input('Завершить прерванное переключение диска sys-openbsd? Введите SWITCH: ')=='SWITCH',
                'Переключение отложено, журнал сохранён')
        finish(profile,record)
        return
    # A first installation can be interrupted before configured.json exists.
    # Remember that fact explicitly. Never infer it from a later disappearing marker.
    configured = not from_base or os.path.lexists(node.CONFIGURED)
    binding = current(profile,configured=configured,from_base=from_base)
    if from_base:
        return restore_base(profile,binding,configured=configured)
    with tempfile.TemporaryDirectory(prefix='ffs-',dir=node.DIRECTORY) as folder:
        candidate,before,after,programs_ok = prepare(Path(folder),profile,binding)
        print('[OK] Проверены FFS, адрес LAN, открытый ключ SSH и QCOW2 копии sys-openbsd.',flush=True)
        print('[INFO] Исправление могло затронуть повреждённые файлы. Оригинал пока на месте.',flush=True)
        if programs_ok:
            print('[OK] Проверены записи пользователей, sshd -t и наличие файлов 3proxy. Службы ещё не запущены.',flush=True)
        if not programs_ok or input('Ввести копию в работу с сохранением оригинала? SWITCH или Enter для сохранения только копии: ')!='SWITCH':
            target = node.DIRECTORY/(Path(folder).name+'.qcow2')
            os.link(candidate,target)
            qcow.sync_dir(target.parent)
            print('[OK] Рабочий диск не менялся. Закрытая копия',target)
            require(programs_ok,'Не прошла проверка программ OpenBSD. Переключение отменено. '
                    'Доступно восстановление через ./netvm parallel repair --node sys-openbsd --from-base')
            return
        record = stage(profile,binding,candidate,before,after)
        finish(profile,record)
