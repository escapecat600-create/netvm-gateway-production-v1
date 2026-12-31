"""Run fault-injection suites in fresh processes and keep a durable, private result per trial."""
import argparse
import ctypes
from collections import Counter, defaultdict
from datetime import datetime, timezone
import importlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import tempfile
import time
import traceback
import unittest

ROOT = Path(__file__).resolve().parents[1]
if __name__ == '__main__':
    sys.path.insert(0, str(ROOT/'scripts'))

from run_log import boot_tag, clean
from state_file import write_json

REPORTS = ROOT/'build/resilience'
OFFLINE = ('primary','lifecycle','storage','test_parallel_journal',
           'test_pci_recovery','test_pci_sleep','test_sleep_history','test_sleep_probe',
           'test_disk_audit','test_check_alpine_fs','test_check_freebsd_fs',
           'test_check_openbsd_fs','test_check_netbsd_fs','test_rehearsal',
           'test_rehearsal_chain','test_rehearsal_sources','test_rehearsal_bindings')
SUITES = (*OFFLINE, 'power')
POWER_MODEL = 'qemu-process-pause-v1'
NAME = re.compile('[0-9]{8}T[0-9]{12}Z-[a-z0-9_]{8}')


def parent_watch():
    """Linux child hook for single-threaded test launchers, including a stopped QEMU."""
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl
    def watch():
        if prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)
    return watch


def emit(stream, **data):
    stream.write(json.dumps(data, ensure_ascii=False)+'\n')
    stream.flush()
    os.fsync(stream.fileno())


class Results(unittest.TestResult):
    def __init__(self, stream):
        super().__init__()
        self.stream = stream

    def startTest(self, test):
        super().startTest(test)
        emit(self.stream, event='start', case=test.id())
        self.started = time.monotonic()

    def end(self, test, outcome, error=None):
        detail = ''
        if error:
            cls, value, tb = error
            frames = traceback.extract_tb(tb)
            last = next((f for f in reversed(frames) if '/unittest/' not in f.filename), frames[-1])
            detail = clean(f'{Path(last.filename).name}:{last.lineno} {cls.__name__} {value}'.splitlines()[0])[:350]
        emit(self.stream, event='end', case=test.id(), outcome=outcome, detail=detail,
             seconds=round(time.monotonic()-getattr(self, 'started', time.monotonic()), 3))

    def addSuccess(self, test):
        self.end(test, 'PASS')

    def addFailure(self, test, err):
        self.end(test, 'FAIL', err)

    def addError(self, test, err):
        self.end(test, 'ERROR', err)

    def addSkip(self, test, reason):
        self.end(test, 'SKIP')

    def addUnexpectedSuccess(self, test):
        self.end(test, 'ERROR')

    def addExpectedFailure(self, test, err):
        self.end(test, 'FAIL', err)

    def addSubTest(self, test, subtest, err):
        if err:
            self.end(test, 'FAIL' if issubclass(err[0], AssertionError) else 'ERROR', err)


def worker(name):
    # The parent's stdout file receives only structured records. In particular,
    # neither test doubles nor descendants can accidentally log a guest console.
    with os.fdopen(os.dup(1), 'w') as stream, open(os.devnull, 'w') as null:
        os.dup2(null.fileno(), 1)
        os.dup2(null.fileno(), 2)
        sys.path[:0] = [str(ROOT/'tests/resilience'), str(ROOT/'tests')]
        suite = unittest.defaultTestLoader.loadTestsFromModule(importlib.import_module(name))
        count = suite.countTestCases()
        emit(stream, event='plan', count=count)
        suite.run(Results(stream))
        emit(stream, event='done')


def evaluate(events, code):
    """Anything short of a matched plan and a complete trial stays non-green."""
    started, ended = [], []
    results = []
    for row in events:
        if row['event'] == 'start':
            started.append(row['case'])
        if row['event'] == 'end':
            ended.append(row['case'])
            results.append(row)
    if (code or not started or started != ended or len(set(ended)) != len(ended)
            or events[0] != dict(event='plan', count=len(ended))
            or events[-1] != dict(event='done')):
        last = started[-1] if started else 'подготовка'
        results.append(dict(case='worker',outcome='INCOMPLETE',seconds=0,
                            detail=f'Код {code}, последний этап {last}'))
    return results


def trial(path, name):
    with path.open('xb') as output:
        proc = sp.Popen([sys.executable,'-I','-B',__file__,'_worker',name], cwd=ROOT,
                        stdin=sp.DEVNULL, stdout=output, stderr=sp.DEVNULL, start_new_session=True,
                        preexec_fn=parent_watch())
        try:
            code = proc.wait(timeout=900 if name == 'power' else 90)
        except BaseException as error:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait()
            if not isinstance(error, sp.TimeoutExpired):
                raise
            code = 'timeout'
    rows = []
    for line in path.read_bytes().splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            code = 'invalid'
            break
    return evaluate(rows, code)


def summary(rows, expected):
    by_case = defaultdict(Counter)
    for row in rows:
        by_case[row['case']][row['outcome']] += 1
    bad = {name:dict(count) for name,count in by_case.items() if count != Counter(PASS=expected)}
    return dict(passed=bool(rows) and not bad, checks=len(by_case),
                counts=dict(Counter(row['outcome'] for row in rows)), problems=bad)


def inspect_run(name=None):
    if not name:
        name = max((p.name for p in REPORTS.iterdir() if NAME.fullmatch(p.name)), default='')
    path = REPORTS/name
    if not NAME.fullmatch(name) or path.resolve(strict=True) != path:
        raise ValueError('Не найден отчёт')
    print('[REPORT]',path)
    if not (path/'summary.json').is_file():
        print('[INCOMPLETE] Нет подтверждённого итога. Прогон выполняется или прерван.')
        for part in sorted(path.glob('*.jsonl')):
            lines = part.read_text().splitlines()
            if not lines or '"done"' not in lines[-1]:
                print(part.name, clean(lines[-1]) if lines else 'нет результатов')
        return 2
    data = json.loads((path/'summary.json').read_text())
    if 'suites' in data:
        print('Серии', ', '.join(data['suites']), '×',data['repeat'])
        if 'power' not in data['suites']:
            print('[INFO] Без запуска QEMU. Физический сон хоста не проверялся.')
        elif data.get('power_model') == POWER_MODEL:
            print('[INFO] Пауза процесса QEMU и аварийный обрыв. Физический сон хоста не проверялся.')
        else:
            print('[INFO] Архивная серия со сном внутри гостя. Физический сон хоста не проверялся.')
    print('PASS' if data['passed'] else 'FAIL',data['checks'],'сценариев',data['counts'])
    for case, values in data['problems'].items():
        print(' ',case,values)
    return 0 if data['passed'] else 1


def run(suites, repeat):
    if os.geteuid() == 0:
        raise ValueError('Тесты запускаются без root')
    for folder in (REPORTS.parent,REPORTS):
        folder.mkdir(exist_ok=True, mode=0o700)
        if folder.resolve(strict=True) != folder or folder.stat().st_uid != os.getuid():
            raise ValueError('Проверьте каталог отчётов')
    date = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%fZ-')
    path = Path(tempfile.mkdtemp(dir=REPORTS, prefix=date))
    print('[REPORT]',path,flush=True)
    metadata = dict(boot=boot_tag(), kernel=os.uname().release, suites=suites, repeat=repeat)
    if 'power' in suites:
        metadata['power_model'] = POWER_MODEL
        print('[INFO] Пауза и обрыв отдельного процесса QEMU. Команда не усыпляет хост или гостя.',flush=True)
    try:
        def git(*args):
            return sp.check_output(['git', *args], cwd=ROOT, timeout=5, stderr=sp.DEVNULL, text=True).strip()
        metadata.update(head=git('rev-parse','HEAD'),dirty=bool(git('status','--porcelain')))
    except (OSError,sp.SubprocessError):
        pass
    write_json(path/'plan.json', metadata)
    results = []
    for i in range(1,repeat+1):
        for suite in suites:
            print(f'[{i}/{repeat}] {suite}',flush=True)
            data = trial(path/f'{i:03d}-{suite}.jsonl',suite)
            for row in data:
                row.update(cycle=i, suite=suite)
                if row['case'] == 'worker':
                    row['case'] = suite+'.worker'
                if row['outcome'] != 'PASS':
                    print(row['outcome'],row['case'],row['detail'],flush=True)
            results.extend(data)
    report = summary(results,repeat)
    write_json(path/'summary.json',dict(report,results=results,**metadata),indent=2,ensure_ascii=False)
    return inspect_run(path.name)


def main(args):
    parser = argparse.ArgumentParser(prog='./netvm resilience', allow_abbrev=False,
        description='Проверки не переводят Fedora в сон и не управляют рабочими ВМ.')
    commands = parser.add_subparsers(dest='command',required=True)
    group = commands.add_parser('run',allow_abbrev=False,help='проверки отказоустойчивости')
    group.add_argument('--suite',choices=('offline','all',*SUITES),default='offline',
                       help='offline по умолчанию. power и all проверяют паузу и обрыв QEMU на копии без сети, PCI и запроса сна')
    group.add_argument('--repeat',type=int,default=1)
    view = commands.add_parser('status',help='последний результат или выбранный каталог')
    view.add_argument('name',nargs='?')
    commands.add_parser('history',help='переходы в сон в системном журнале')
    commands.add_parser('guard',allow_abbrev=False,
                        help='временно запретить сон на 12 с через sudo и проверить снятие запрета без запуска ВМ')
    import gateway_nodes
    disk = commands.add_parser('disk',allow_abbrev=False,help='проверить файловые системы на автономной копии')
    disk.add_argument('--node',required=True,choices=tuple(gateway_nodes.ROLES.values()))
    disk.add_argument('--image',type=Path,required=True,help='закрытая копия QCOW2 в подкаталоге build')
    disk.add_argument('--sha256',required=True,help='ожидаемая SHA-256 автономной копии')
    disk.add_argument('--base',type=Path,help='отдельная проверенная загрузочная база для primary')
    exchange = commands.add_parser('rehearse',allow_abbrev=False,
                        help='испытать прерывание обмена дисков и отката только на расходных копиях')
    exchange.add_argument('--snapshot',type=Path,required=True,help='закрытый снимок build/offline-* с отчётами проверки')
    if args[:1] == ['history']:
        from sleep_history import main as history
        return history(args[1:])
    opt = parser.parse_args(args)
    if opt.command=='rehearse':
        import rehearsal
        return rehearsal.run(opt.snapshot)
    if opt.command=='disk':
        from disk_audit import audit
        return audit(ROOT/'build',opt.node,opt.image,opt.sha256,opt.base)
    if opt.command=='guard':
        from sleep_probe import run_probe
        return run_probe(ROOT/'build')
    if opt.command == 'status':
        return inspect_run(opt.name)
    if not 1 <= opt.repeat <= 100:
        parser.error('Введите от 1 до 100 повторов')
    suites = {'offline':OFFLINE,'all':SUITES}.get(opt.suite,(opt.suite,))
    return run(suites,opt.repeat)


if __name__ == '__main__':
    os.umask(0o077)
    try:
        if len(sys.argv)==3 and sys.argv[1]=='_worker' and sys.argv[2] in SUITES:
            worker(sys.argv[2])
        else:
            sys.exit(main(sys.argv[1:]))
    except (OSError,ValueError,sp.SubprocessError) as error:
        sys.exit(f'[FAIL] {error}')
