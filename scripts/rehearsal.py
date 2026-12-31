"""Crash and resume disk exchanges in a new private sandbox. No deployment entry point."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess as sp
import sys
import tempfile

import firewall_os
import gateway_nodes
from pci_audit import require
import qcow_recovery as qcow
from state_file import write_json

BUILD = Path(__file__).resolve().parents[1]/'build'
BINDINGS = ('uplink.json','disk.json','configured.json')
FOLDERS = ('disks','registrations','journal')


def directory(path):
    info = path.lstat()
    require(path.resolve(strict=True)==path and stat.S_ISDIR(info.st_mode)
            and info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700,
            'Нужен закрытый каталог репетиции')
    return [info.st_dev,info.st_ino]


def prepare(work):
    directory(work)
    require(not any(work.iterdir()),'Каталог репетиции должен быть пустым')
    for folder in FOLDERS:
        (work/folder).mkdir(mode=0o700)
    qcow.sync_dir(work)
    return work/'disks'


def encoded(data):
    # JSON booleans and numbers must not be interchangeable.
    return json.dumps(data,sort_keys=True,allow_nan=False).encode()


def private(path):
    stamp = qcow.stamp(path)
    require(path.stat().st_uid==os.getuid() and stat.S_IMODE(path.stat().st_mode)==0o600,
            'Проверьте владельца и права расходной копии')
    return stamp


def verified(path):
    before = private(path)
    sha = qcow.digest(path)
    require(private(path)==before,'Подмена при вычислении контрольной суммы')
    return before,sha


def read(path):
    before = private(path)
    require(before[2]<=65536,'Недопустимый размер служебной записи')
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),'rb') as stream:
        require(os.path.samestat(path.lstat(),os.fstat(stream.fileno())),'Подмена служебной записи')
        data = json.loads(stream.read(before[2]+1),object_pairs_hook=firewall_os._unique)
    require(isinstance(data,dict),'Нужен объект JSON')
    require(private(path)==before,'Служебная запись изменилась во время чтения')
    return data


def duplicate(source,target,expected):
    before = private(source)
    with source.open('rb') as src, target.open('xb') as out:
        os.fchmod(out.fileno(),0o600)
        require(os.path.samestat(source.lstat(),os.fstat(src.fileno())),'Подмена при открытии образа')
        shutil.copyfileobj(src,out,4<<20)
        out.flush()
        os.fsync(out.fileno())
    require(private(source)==before and verified(target)[1]==expected,'Не совпадает копия диска')


@contextmanager
def locked(work,identity):
    fd = os.open(work,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(os.path.samestat(identity,os.fstat(fd)) and work.resolve(strict=True)==work,
                'Другой рабочий каталог')
        yield
    finally:
        os.close(fd)


class Exchange:
    """Only two known images and two known registrations can exist in this trial."""
    def _paths(self,work,role,split):
        require(role in gateway_nodes.ROLES.values() and type(split) is bool,
                'Неизвестная роль или схема каталогов')
        self.work,self.root,self.role = work,work.lstat(),role
        self.names = ('uplink.json',) if role=='uplink' else (() if role=='primary' else BINDINGS[1:])
        self.manifest = work/'plan.json'
        # Existing small unit fixtures use one directory. The snapshot runner always separates all three.
        self.disks,self.registrations,log = (tuple(work/f for f in FOLDERS) if split else (work,)*3)
        self.journal = log/'operation.json'
        self.pair = self.disks/'active.qcow2',self.disks/'spare.qcow2'
        self.base = self.disks/'base.qcow2' if role=='primary' else None
        self.folders = {p:directory(p) for p in (work,self.disks,self.registrations,log)}
        require(len(self.folders)==len({tuple(key) for key in self.folders.values()}),
                'Совпадают каталоги репетиции')

    def _inventory(self,initial=False):
        paths = {*self.folders,*self.pair}
        if self.base:
            paths.add(self.base)
        if not initial:
            paths.update((self.manifest,self.journal))
            paths.update(self.registrations/name for name in self.names)
        for folder,identity in self.folders.items():
            require(directory(folder)==identity and set(folder.iterdir())=={p for p in paths if p.parent==folder},
                    'Изменился каталог или состав файлов репетиции')

    def _document(self):
        return dict(version=1,role=self.role,split=self.disks!=self.work,
                    folders={str(p):key for p,key in self.folders.items()},
                    files=self.files,base=self.base_id,records=self.reg)

    def _seal(self):
        return hashlib.sha256(encoded([private(self.manifest),self._document()])).hexdigest()

    def _validate(self):
        self._inventory()
        require(self.proof==self._seal() and encoded(read(self.manifest))==encoded(self._document()),
                'Изменился план репетиции')
        require(len(self.reg)==2 and all(set(r)==set(self.names) for r in self.reg)
                and len(self.files)==2 and self.files[0][:2]!=self.files[1][:2],
                'Не совпадает состав привязок или дисков')
        # Both sets of records refer to the original ordering even after exchange.
        for records,mark in zip(self.reg,self.files,strict=True):
            for name,row in records.items():
                if name=='uplink.json':
                    require(encoded(row.get('file'))==encoded(mark[:2]),'Неверная привязка uplink')
                else:
                    require(row.get('inode')==str(mark[1]),'Неверная привязка шлюза')

    def __init__(self, work, role, records, *, split=False):
        self._paths(work,role,split)
        with locked(work,self.root):
            self._inventory(initial=True)
            self.base_id = private(self.base) if self.base else None
            self.files = tuple(private(p)[:4] for p in self.pair)
            self.reg = records
            require(len(records)==2 and all(set(r)==set(self.names) for r in records),
                    'Не совпадает состав привязок')
            write_json(self.manifest,self._document(),replace=False)
            self.proof = self._seal()
            for name in self.names:
                write_json(self.registrations/name,records[0][name],replace=False)
            write_json(self.journal,self.state(0,False),replace=False)
            for path in self.folders:
                qcow.sync_dir(path)
            require(self.progress(0)=='complete','Не подтверждена исходная регистрация')

    @classmethod
    def resume(cls,work,proof):
        """Reopen by a pinned receipt only. Never infer the original order from current filenames."""
        directory(work)
        with locked(work,work.lstat()):
            doc = read(work/'plan.json')
            require(hashlib.sha256(encoded([private(work/'plan.json'),doc])).hexdigest()==proof,
                    'Изменился план репетиции')
            trial = cls.__new__(cls)
            trial._paths(work,doc['role'],doc['split'])
            trial.files = tuple(tuple(mark) for mark in doc['files'])
            trial.base_id = tuple(doc['base']) if doc['base'] else None
            trial.reg = tuple(doc['records'])
            trial.proof = proof
            trial._validate()
            journal = read(trial.journal)
            require(type(journal.get('target')) is int and journal['target'] in (0,1),
                    'Неизвестное направление обмена')
            trial.progress(journal['target'])
            return trial

    def state(self,target,pending):
        return dict(role=self.role,plan=self.proof,target=target,pending=pending)

    def layout(self):
        if self.base:
            require(private(self.base)==self.base_id,'Изменилась база цепочки')
        # An exchange changes ctime. Keep dev, ino, size and mtime fixed.
        actual = tuple(private(path)[:4] for path in self.pair)
        expected = tuple(st[:4] for st in self.files)
        require(actual in (expected,expected[::-1]),'Посторонний или изменённый диск')
        return int(actual!=expected)

    def progress(self, target):
        require(type(target) is int and target in (0,1),'Неизвестное направление обмена')
        self._validate()
        journal = encoded(read(self.journal))
        disk = self.layout()
        values = encoded({name:read(self.registrations/name) for name in self.names})
        if journal==encoded(self.state(disk,False)):
            require(values==encoded(self.reg[disk]),'Регистрация не совпадает с диском')
            return 'complete' if disk==target else 'begin'
        require(journal==encoded(self.state(target,True)),'Нельзя менять направление незавершённого обмена')
        # After the exchange, only an ordered prefix of the records can have moved.
        old = self.reg[1-target]
        allowed = [old]
        if disk==target:
            for name in self.names:
                allowed.append(dict(allowed[-1],**{name:self.reg[target][name]}))
        require(values in map(encoded,allowed),'Чужая привязка или недопустимый порядок записей')
        return 'continue'

    def apply(self,target,point):
        with locked(self.work,self.root):
            status = self.progress(target)
            if status=='complete':
                return
            for path in self.folders:
                qcow.sync_dir(path)
            if status=='begin':
                point('before-intent')
                require(self.progress(target)=='begin','Состояние изменилось перед записью намерения')
                write_json(self.journal,self.state(target,True))
                point('intent')
            if self.layout()!=target:
                point('before-exchange')
                require(self.progress(target)=='continue' and self.layout()!=target,
                        'Диски изменились перед обменом')
                sp.run(['/usr/bin/mv','--exchange','--no-copy','-T',*self.pair],check=True,
                       stdin=sp.DEVNULL,timeout=10)
                point('exchanged')
            require(self.progress(target)=='continue' and self.layout()==target,'Не подтверждён обмен')
            qcow.sync_dir(self.disks)
            point('sync')
            for name in self.names:
                path = self.registrations/name
                if read(path)!=self.reg[target][name]:
                    point('before-'+name)
                    require(self.progress(target)=='continue' and self.layout()==target,
                            'Изменились привязки перед записью')
                    write_json(path,self.reg[target][name])
                    point(name)
            point('before-complete')
            require(self.progress(target)=='continue' and self.layout()==target
                    and all(read(self.registrations/n)==self.reg[target][n] for n in self.names),
                    'Публикация привязок не подтверждена')
            write_json(self.journal,self.state(target,False))
            point('complete')

    def cuts(self):
        return ['before-intent','intent','before-exchange','exchanged','sync',
                *(part for n in self.names for part in ('before-'+n,n)),
                'before-complete','complete']

    def check_cut(self,target,cut):
        # Assert the exact prefix visible to a new reader independently of apply().
        order = self.cuts()
        def reached(step):
            return order.index(cut)>=order.index(step)
        active = target if reached('exchanged') else 1-target
        pending = reached('intent') and not reached('complete')
        expected = self.state(target if reached('intent') else 1-target,pending)
        self._validate()
        require(encoded(read(self.journal))==encoded(expected) and self.layout()==active,
                'После прерывания журнал или диск не соответствует этапу '+cut)
        for name in self.names:
            owner = target if reached(name) else 1-target
            require(encoded(read(self.registrations/name))==encoded(self.reg[owner][name]),
                    'После прерывания изменилась привязка '+name)


def _controller():
    """Private child of the fault injector, with no inherited Python objects or open files."""
    path,proof,task,target,cut = json.loads(sys.stdin.buffer.read(8192))
    work = Path(path)
    require(os.getuid()==os.geteuid()!=0 and work.name.startswith('tmp') and
            (work.parent==Path(tempfile.gettempdir()).resolve() or
             (work.parent.parent==BUILD and work.parent.name.startswith('exchange-'))),
            'Ожидался временный каталог репетиции')
    trial = Exchange.resume(work,proof)
    require(type(target) is int and target in (0,1),'Неизвестное направление обмена')
    if task=='repeat':
        def unexpected(point):
            raise ValueError('Повтор изменил завершённую операцию '+point)
        require(cut is None and trial.progress(target)=='complete','Операция не завершена')
        trial.apply(target,unexpected)
    else:
        require(cut in trial.cuts(),'Неизвестный шаг обмена')
        if task=='check':
            with locked(work,trial.root):
                trial.check_cut(target,cut)
        else:
            require(task=='interrupt','Неизвестная проверка')
            def stop(point):
                if point==cut:
                    os.write(1,b'!')
                    os.kill(os.getpid(),signal.SIGKILL)
            trial.apply(target,stop)
            raise ValueError('Нет ожидаемого прерывания')
    os.write(1,b'OK')


def _launch(work,proof,task,target,cut=None):
    command = 'import sys; sys.path.insert(0,sys.argv[1]); from rehearsal import _controller; _controller()'
    result = sp.run([sys.executable,'-I','-B','-c',command,str(Path(__file__).resolve().parent)],
                    input=encoded([str(work),proof,task,target,cut]),stdout=sp.PIPE,stderr=sp.DEVNULL,
                    timeout=30,close_fds=True)
    expected = (-signal.SIGKILL,b'!') if task=='interrupt' else (0,b'OK')
    require((result.returncode,result.stdout)==expected,
            f'Не подтверждён шаг репетиции {task} / {cut} (код {result.returncode})')


def interrupt(trial,target,cut):
    _launch(trial.work,trial.proof,'interrupt',target,cut)


def exercise(trial, hashes, save):
    """Only the test schedule and sealed plan reference survive across controller deaths."""
    work,proof,cuts = trial.work,trial.proof,trial.cuts()
    del trial
    for target,direction in ((1,'exchange'),(0,'rollback')):
        for cut in cuts:
            save(direction,cut,False)
            _launch(work,proof,'interrupt',target,cut)
            _launch(work,proof,'check',target,cut)
            save(direction,cut,True)
        _launch(work,proof,'repeat',target)
        current = Exchange.resume(work,proof)
        require(current.progress(target)=='complete' and current.layout()==target,'Операция не завершена')
        for path,expected in zip(current.pair,hashes[::-1] if target else hashes,strict=True):
            require(verified(path)[1]==expected,'Изменилось содержимое при обмене')
            qcow.image_info(path,current.base)
            qcow.check(path)
        save(direction,'verified',True)


def run(snapshot: Path):
    import rehearsal_bindings as bindings
    import rehearsal_chain as chain
    import rehearsal_sources as sources
    require(os.geteuid()!=0,'Репетиция выполняется обычным пользователем')
    snapshot = snapshot.absolute()
    require(BUILD.resolve(strict=True)==BUILD and BUILD.stat().st_uid==os.getuid()
            and not BUILD.stat().st_mode & 0o022 and snapshot.parent==BUILD,
            'Используйте закрытый снимок проекта в build')
    folder = Path(tempfile.mkdtemp(prefix='exchange-',dir=BUILD))
    print('[REPORT]',folder,flush=True)
    data = dict(status='INCOMPLETE',roles={},stage='inputs',controller='exec',directories=list(FOLDERS))
    def publish():
        write_json(folder/'summary.json',data,indent=2)
    publish()
    try:
        expected = sources.manifest(snapshot)
        data['stage'] = 'images'
        publish()
        images = sources.load(snapshot)
        data['stage'] = 'bindings'
        publish()
        identities = bindings.load(snapshot)
        require(set(images)==set(identities)==set(gateway_nodes.ROLES.values())
                and sources.manifest(snapshot)==expected,'Изменился состав снимка')
        for role in gateway_nodes.ROLES.values():
            print('[CHECK]',role,flush=True)
            data['stage'] = 'prepare'
            record = data['roles'][role] = dict(cuts=[],verified=[])
            publish()
            original,candidate = images[role]
            before = [private(p) for p in images[role]]
            checks = tuple(expected[role][stage]['sha256'] for stage in ('original','candidate'))
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                work = Path(tmp)
                disks = prepare(work)
                pair = disks/'active.qcow2',disks/'spare.qcow2'
                if role=='primary':
                    chain.prepare(snapshot,disks,original,candidate)
                    require(tuple(verified(p)[1] for p in images[role])==checks,
                            'Изменились исходные автономные диски')
                    checks = tuple(verified(p)[1] for p in pair)
                else:
                    for source,path,sha in zip(images[role],pair,checks,strict=True):
                        duplicate(source,path,sha)
                require(before==[private(p) for p in images[role]],'Подмена исходных дисков')
                trial = Exchange(work,role,tuple(bindings.bind(role,identities[role],p) for p in pair),
                                 split=True)
                def step(direction,cut,done):
                    data['stage'] = direction+' / '+cut
                    if done:
                        if cut=='verified':
                            record['verified'].append(direction)
                        else:
                            record['cuts'].append([direction,cut])
                    publish()
                exercise(trial,checks,step)
                require(before==[private(p) for p in images[role]],'Изменился входной снимок')
            print('[OK]',role,len(record['cuts']),'прерываний, обмен и откат подтверждены',flush=True)
        data['stage'] = 'final-check'
        publish()
        require(identities==bindings.load(snapshot) and expected==sources.manifest(snapshot),
                'Изменились привязки или манифест')
    except (OSError,ValueError,TypeError,RuntimeError,KeyError,sp.SubprocessError) as error:
        data.update(status='FAIL',error=type(error).__name__)
        publish()
        raise ValueError('Репетиция прервана на этапе '+data['stage']+' ('+type(error).__name__+')') from None
    data.update(status='PASS',stage='complete')
    publish()
    print('[OK] Все роли проверены на расходных копиях. Рабочие диски не менялись.')
    return 0
