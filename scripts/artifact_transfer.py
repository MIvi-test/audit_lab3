"""Bounded transfer of explicitly selected fuzz inputs; no host paths in payloads."""

import base64
import hashlib
import os
from pathlib import Path
import re
import stat


MAX_FILE_BYTES = 16 * 1024
MAX_TOTAL_BYTES = 2 * 1024**2
MAX_FILES = 256
NAME = re.compile(r'(?:valid|malformed|[0-9a-f]{40}|(?:crash|leak|timeout|oom)-[0-9a-f]{40})\Z')


def read_input(directory_fd, name):
    """Read one regular, single-link file via a trusted directory descriptor."""
    if not NAME.fullmatch(name):
        raise ValueError('unexpected fuzz input name')
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory_fd)
    try:
        before = os.fstat(descriptor)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_size > MAX_FILE_BYTES):
            raise ValueError('unsupported fuzz input type or size')
        data = os.read(descriptor, MAX_FILE_BYTES + 1)
        after = os.fstat(descriptor)
        if (len(data) != before.st_size or len(data) > MAX_FILE_BYTES
                or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                    before.st_ctime_ns, before.st_nlink)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                    after.st_ctime_ns, after.st_nlink)):
            raise ValueError('fuzz input changed while reading')
        return data
    finally:
        os.close(descriptor)


def collect_inputs(scratch):
    """Return bounded records and explicit omissions from two fixed directories."""
    records, rejected, total = [], [], 0
    scratch_fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for category, directory in [('corpus', 'corpus'), ('crashes', 'artifacts')]:
            try:
                descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                     dir_fd=scratch_fd)
            except FileNotFoundError:
                continue
            try:
                for name in sorted(os.listdir(descriptor)):
                    if len(records) + len(rejected) >= MAX_FILES:
                        rejected.append({'category': category, 'reason': 'file count limit'})
                        break
                    try:
                        data = read_input(descriptor, name)
                        if total + len(data) > MAX_TOTAL_BYTES:
                            raise ValueError('total byte limit')
                        total += len(data)
                        records.append({'category': category, 'filename': name,
                                        'size': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                                        'base64': base64.b64encode(data).decode('ascii')})
                    except (OSError, ValueError) as error:
                        rejected.append({'category': category, 'filename': name,
                                         'reason': str(error)})
            finally:
                os.close(descriptor)
    finally:
        os.close(scratch_fd)
    return records, rejected


def save_input(output, record):
    """Validate payload independently before writing under a new report root."""
    if record['category'] not in ('corpus', 'crashes') or not NAME.fullmatch(record['filename']):
        raise ValueError('invalid artifact destination')
    if len(record['base64']) > 4 * ((MAX_FILE_BYTES + 2) // 3):
        raise ValueError('artifact payload too large')
    data = base64.b64decode(record['base64'], validate=True)
    if (len(data) > MAX_FILE_BYTES or len(data) != record['size']
            or hashlib.sha256(data).hexdigest() != record['sha256']):
        raise ValueError('artifact size or hash mismatch')
    directory = Path(output) / 'fuzz' / record['category']
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / record['filename']
    with path.open('xb') as stream:
        stream.write(data)
    return {'path': str(path.relative_to(output)), 'size': len(data),
            'sha256': record['sha256']}
