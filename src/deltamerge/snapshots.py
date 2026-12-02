"""Capture, reconstruct, and merge forward snapshot chains."""

import fnmatch
import hashlib
import os
import secrets
import stat
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from .codec import BLOCK_SIZE, FormatError
from .repository import ObjectWriter, PackWriter, sync_directory


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size]


def source_entries(root, excludes):
    entries = {}
    pending = ['.']
    while pending:
        name = pending.pop()
        path = root / name
        info = path.lstat()
        attributes = {'mode': stat.S_IMODE(info.st_mode), 'mtime_ns': info.st_mtime_ns}
        if stat.S_ISDIR(info.st_mode):
            entries[name] = dict(attributes, kind='dir')
            prefix = '' if name == '.' else name + '/'
            children = []
            with os.scandir(path) as iterator:
                for child in iterator:
                    relative = prefix + child.name
                    if not any(fnmatch.fnmatchcase(relative, pattern) for pattern in excludes):
                        children.append(relative)
            if stamp(info) != stamp(path.lstat()):
                raise ValueError(f'directory changed during capture: {name}')
            pending.extend(sorted(children, reverse=True))
        elif stat.S_ISREG(info.st_mode):
            entries[name] = dict(attributes, kind='file', size=info.st_size, stamp=stamp(info))
        elif stat.S_ISLNK(info.st_mode):
            entries[name] = dict(attributes, kind='link', link=os.readlink(path))
        else:
            raise ValueError(f'unsupported file type: {name}; use --exclude to skip it')
    return entries


def source_blocks(path, expected):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as source:
        if stamp(os.fstat(source.fileno())) != expected:
            raise ValueError(f'file changed before capture: {path}')
        while block := source.read(BLOCK_SIZE):
            yield block
        if stamp(os.fstat(source.fileno())) != expected:
            raise ValueError(f'file changed during capture: {path}')


def snapshot_state(points):
    state = {}
    parent = None
    for point in points:
        if point['parent'] != parent:
            raise FormatError('invalid predecessor in snapshot chain')
        for name in point['removed']:
            if name not in state:
                raise FormatError(f'tombstone refers to an absent path: {name}')
            del state[name]
        state.update(point['changed'])
        parent = point['id']
    return state


def file_blocks(repo, points, name, entry):
    layers = []
    initial = None
    for point in reversed(points):
        record = point['files'].get(name)
        if record is None:
            continue
        if 'full' in record:
            initial = record['full']
            break
        layers.append((point['pack'], record))
        if record['reset']:
            break
    else:
        raise FormatError(f'missing data for {name}')
    layers.reverse()
    source = repo.full_blocks(initial) if initial else (block for block in ())
    checksum = hashlib.sha256()
    with closing(source):
        for offset in range(0, entry['size'], BLOCK_SIZE):
            block = next(source, b'')
            number = str(offset // BLOCK_SIZE)
            for pack, record in layers:
                length = min(BLOCK_SIZE, max(0, record['size'] - offset))
                reference = record['blocks'].get(number)
                if reference is not None:
                    if pack is None:
                        raise FormatError(f'missing patch object for {name}')
                    frame = repo.patch_frame(pack, reference)
                    block = repo.zstd.decompress(frame, length, block if not record['reset'] else b'')
                else:
                    block = block[:length]
                if len(block) != length:
                    raise FormatError(f'invalid predecessor length for {name}')
            if len(block) != min(BLOCK_SIZE, entry['size'] - offset):
                raise FormatError(f'invalid decoded length for {name}')
            checksum.update(block)
            yield block
    if checksum.hexdigest() != entry['digest']:
        raise FormatError(f'file checksum mismatch: {name}')


def finish_entry(entry, checksum, length):
    digest = checksum.hexdigest()
    if entry['size'] != length or ('digest' in entry and entry['digest'] != digest):
        raise ValueError('file length or content changed while reading')
    return dict(entry, digest=digest)


def make_base(repo, fields, desired, read, previous=None):
    changes, files = {}, {}
    reusable = {}
    if previous is not None:
        reusable = {previous['changed'][name]['digest']: ref['full'] for name, ref in previous['files'].items()}
    for name, entry in sorted(desired.items()):
        if entry['kind'] != 'file':
            changes[name] = entry
            continue
        existing = reusable.get(entry.get('digest'))
        if existing:
            changes[name] = entry
            files[name] = {'full': existing}
            continue
        checksum = hashlib.sha256()
        length = 0
        with ObjectWriter(repo) as output, closing(read(name, entry)) as blocks:
            for block in blocks:
                checksum.update(block)
                length += len(block)
                output.write(block)
            changes[name] = finish_entry(entry, checksum, length)
            files[name] = {'full': output.finish()}
        reusable[changes[name]['digest']] = files[name]['full']
    return dict(fields, parent=None, changed=changes, removed=[], files=files, pack=None)


def make_delta(repo, fields, desired, read, points, reuse_stat=False):
    previous = snapshot_state(points)
    changes, files = {}, {}
    with PackWriter(repo) as pack:
        for name, target in sorted(desired.items()):
            before = previous.get(name)
            if target['kind'] != 'file':
                if target != before:
                    changes[name] = target
                continue
            if before and before['kind'] != 'file':
                before = None
            if before and reuse_stat and target['stamp'] == before.get('stamp'):
                target = dict(target, digest=before['digest'])
            if before and before['digest'] == target.get('digest'):
                if target != before:
                    changes[name] = target
                continue
            checksum = hashlib.sha256()
            length = 0
            refs = {}
            old = file_blocks(repo, points, name, before) if before else (block for block in ())
            with closing(old), closing(read(name, target)) as blocks:
                for index, block in enumerate(blocks):
                    predecessor = next(old, b'')
                    if block != predecessor[:len(block)]:
                        refs[str(index)] = pack.add(repo.zstd.compress(block, predecessor))
                    length += len(block)
                    checksum.update(block)
            entry = finish_entry(target, checksum, length)
            changes[name] = entry
            if not before or before['digest'] != entry['digest']:
                files[name] = {'reset': before is None, 'size': length, 'blocks': refs}
        pack_name = pack.finish()
    return dict(fields, parent=points[-1]['id'], changed=changes, removed=sorted(previous.keys() - desired.keys()),
                files=files, pack=pack_name)


def backup(repo, catalog, group, root, excludes, tags, read_all=False):
    if not root.is_dir():
        raise ValueError(f'backup source must be a directory: {root}')
    if root.is_relative_to(repo.root) or repo.root.is_relative_to(root):
        raise ValueError('backup source and repository must be separate directories')
    dataset = catalog['sets'].setdefault(group, {'source': str(root), 'snapshots': []})
    points = dataset['snapshots']
    fields = {'id': secrets.token_hex(16), 'time': datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'tags': list(tags), 'held': False, 'source': str(root)}
    entries = source_entries(root, excludes)

    def read(name, entry):
        return source_blocks(root / name, entry['stamp'])

    if points:
        reuse = not read_all and dataset['source'] == str(root)
        point = make_delta(repo, fields, entries, read, points, reuse_stat=reuse)
    else:
        point = make_base(repo, fields, entries, read)
    dataset['source'] = str(root)
    points.append(point)
    repo.commit(catalog)
    return point['id']


def group_points(catalog, group):
    dataset = catalog['sets'].get(group)
    if not dataset or not dataset['snapshots']:
        raise ValueError(f'backup set has no snapshots: {group}')
    return dataset['snapshots']


def select(points, name):
    if name == 'latest':
        return len(points) - 1
    matches = [index for index, point in enumerate(points) if point['id'].startswith(name)]
    if not name or len(matches) != 1:
        raise ValueError(f'unknown or ambiguous snapshot: {name}')
    return matches[0]


def forget(repo, points, snapshot_ids):
    wanted = set(snapshot_ids)
    for point in points:
        if point['id'] in wanted and point['held']:
            raise ValueError(f"snapshot {point['id']} is held")
    for ident in snapshot_ids:
        index = select(points, ident)
        if index == len(points) - 1:
            points.pop(index)
            continue
        through = points[:index + 2]
        successor = through[-1]
        fields = {key: successor[key] for key in ('id', 'time', 'tags', 'held', 'source')}
        state = snapshot_state(through)

        def read(name, entry):
            return file_blocks(repo, through, name, entry)

        if index == 0:
            replacement = make_base(repo, fields, state, read, previous=points[0])
        else:
            replacement = make_delta(repo, fields, state, read, points[:index])
        points[index:index + 2] = [replacement]


def validate_paths(state):
    if state.get('.', {}).get('kind') != 'dir':
        raise FormatError('snapshot is missing its root directory')
    for name, entry in state.items():
        path = PurePosixPath(name)
        if path.is_absolute() or path.as_posix() != name or '..' in path.parts or '\0' in name:
            raise FormatError(f'invalid snapshot path: {name!r}')
        if name != '.' and state.get(path.parent.as_posix(), {}).get('kind') != 'dir':
            raise FormatError(f'snapshot path has no parent directory: {name}')
        if entry['kind'] not in ('dir', 'link', 'file'):
            raise FormatError(f'invalid entry type: {name}')


def restore(repo, points, target):
    if target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ValueError(f'restore destination must be empty: {target}')
    if not target.parent.is_dir():
        raise ValueError(f'restore parent does not exist: {target.parent}')
    state = snapshot_state(points)
    validate_paths(state)
    with tempfile.TemporaryDirectory(prefix='.deltamerge-restore-', dir=target.parent) as directory:
        stage = Path(directory)
        ordered = sorted(state, key=lambda name: (name.count('/'), name))
        for name in ordered:
            entry = state[name]
            path = stage / name
            if entry['kind'] == 'dir':
                path.mkdir(exist_ok=True)
            elif entry['kind'] == 'link':
                path.symlink_to(entry['link'])
                os.utime(path, ns=(entry['mtime_ns'],) * 2, follow_symlinks=False)
            else:
                with path.open('xb') as output:
                    for block in file_blocks(repo, points, name, entry):
                        output.write(block)
                    output.flush()
                    os.fchmod(output.fileno(), entry['mode'])
                    os.utime(output.fileno(), ns=(entry['mtime_ns'],) * 2)
                    os.fsync(output.fileno())
        for name in reversed(ordered):
            entry = state[name]
            if entry['kind'] == 'dir':
                path = stage / name
                descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fchmod(descriptor, entry['mode'])
                    os.utime(descriptor, ns=(entry['mtime_ns'],) * 2)
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        os.rename(stage, target)
        sync_directory(target.parent)


def check(repo, points):
    state = snapshot_state(points)
    validate_paths(state)
    files = 0
    for name, entry in sorted(state.items()):
        if entry['kind'] == 'file':
            for _ in file_blocks(repo, points, name, entry):
                pass
            files += 1
    return files
