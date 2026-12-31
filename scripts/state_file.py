"""Publish a small private JSON record within its destination directory."""
import json
import os
from pathlib import Path
import tempfile


def write_json(path, record, *, replace=True, **options):
    """Keep the original until the replacement is complete. Backups never overwrite."""
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        tmp = tempfile.NamedTemporaryFile('w', dir=path.parent, prefix='.netvm-state-', delete=False)
        staged = Path(tmp.name)
        original = os.fstat(tmp.fileno())
        try:
            with tmp:
                json.dump(record, tmp, **options)
                tmp.flush()
                os.fsync(tmp.fileno())
            if not os.path.samestat(original, staged.lstat()):
                raise ValueError('Временный файл состояния подменён')
            if replace:
                os.replace(staged, path)
            else:
                os.link(staged, path)
        finally:
            # Never remove an unrelated name or the published record on a later failure.
            try:
                pending = staged.lstat()
            except FileNotFoundError:
                pass
            else:
                if os.path.samestat(original, pending):
                    staged.unlink()
        os.fsync(directory)
    finally:
        os.close(directory)
