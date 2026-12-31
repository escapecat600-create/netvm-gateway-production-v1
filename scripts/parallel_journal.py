"""Crash boundary for a single additional gateway, under service_state.setup_lock.

The file is evidence of an unfinished operation, never permission to destroy
anything. The normal stop path revalidates the live guest, links and policy.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import os
import re
from uuid import uuid4

import firewall_os
from pci_audit import require
from run_log import boot_tag
from state_file import write_json

CURRENT = ContextVar('parallel_operation', default=None)
ACTIONS = ('start', 'configure', 'stop')
STEPS = ('provision','link','attach','create','enable','configure','commit','receipt',
         'shutdown','disable','detach','remove')
STAGES = {*STEPS, *(step+'-done' for step in STEPS), 'rollback-done'}


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def check(node, profile, action):
    path = node.DIRECTORY/'operation.json'
    if not os.path.lexists(path):
        return None
    data, _ = firewall_os._read(path)
    require(set(data) == {'version','node','profile','action','stage','binding','boot','id'}
            and data['version'] == 1 and data['node'] == node.NAME
            and data['profile'] == digest(profile) and data['action'] in ACTIONS
            and data['stage'] in STAGES
            and re.fullmatch('[0-9a-f]{32}', data['id'])
            and re.fullmatch('[0-9a-f]{12}', data['boot']),
            f'Не подтверждён журнал {path}. Сверьте профиль и диск вручную.')
    if data['binding'] is not None:
        require(digest(node.binding(profile)) == data['binding'],
                f'Изменился диск или основная пара с момента прерывания {node.NAME}.')
    require(action == 'stop' or action == data['action'] == 'configure',
            f'Прервано {node.NAME} {data["action"]}, этап {data["stage"]}, загрузка {data["boot"]}. '
            f'Сверьте состояние. Для завершения остановки выполните ./netvm parallel stop --node {node.NAME}')
    return data


@contextmanager
def operation(node, profile, action):
    pending = check(node, profile, action)
    if action not in ACTIONS:
        yield
        return
    boot = boot_tag()
    require(boot, 'Нет идентификатора загрузки Fedora')
    path = node.DIRECTORY/'operation.json'
    data = dict(version=1, node=node.NAME, action=action, profile=digest(profile),
                binding=pending['binding'] if pending else None,
                boot=boot, id=uuid4().hex, stage=None)
    token = CURRENT.set((path, data))
    try:
        try:
            yield
        except BaseException:
            if data['stage'] == 'rollback-done':
                clear(path)
            raise
        else:
            # Includes a verified idempotent stop with nothing left to remove.
            if pending or data['stage']:
                clear(path)
    finally:
        CURRENT.reset(token)


def clear(path):
    path.unlink()
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def bind(binding):
    if current := CURRENT.get():
        _, data = current
        value = digest(binding)
        require(data['binding'] in (None, value), 'Изменились привязки незавершённой операции')
        data['binding'] = value


def record(stage):
    current = CURRENT.get()
    if current is None:
        return
    path, data = current
    require(stage in STAGES, 'Неизвестный этап операции')
    write_json(path, dict(data, stage=stage))
    data['stage'] = stage
