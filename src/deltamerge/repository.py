"""Local encrypted repositories with an atomic catalog commit."""

import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import struct
import tempfile
from collections import OrderedDict
from contextlib import contextmanager, suppress
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .codec import BLOCK_SIZE, MAX_CATALOG, PACK_SIZE, FormatError, Zstd

FORMAT = 1
FRAME = struct.Struct('>I')
OBJECT_ID = re.compile(r'[0-9a-f]{32}')


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write(path, data):
    fd, pending = tempfile.mkstemp(prefix='.pending-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(pending, path)
        sync_directory(path.parent)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(pending)


def dump_json(value):
    return json.dumps(value, separators=(',', ':'), ensure_ascii=True).encode()


def read_bounded(path, limit):
    with path.open('rb') as source:
        length = os.fstat(source.fileno()).st_size
        if length > limit:
            raise FormatError(f'repository metadata is too large: {path.name}')
        data = source.read(length)
        if len(data) != length or source.read(1):
            raise FormatError(f'repository metadata changed while reading: {path.name}')
        return data


def derive_key(password, salt):
    return hashlib.scrypt(password, salt=salt, n=2**17, r=8, p=1, maxmem=256 * 1024**2, dklen=32)


def seal(key, data, associated):
    nonce = secrets.token_bytes(12)
    return nonce + key.encrypt(nonce, data, associated)


def unseal(key, frame, associated):
    if len(frame) < 28:
        raise FormatError('encrypted record is truncated')
    try:
        return key.decrypt(frame[:12], frame[12:], associated)
    except InvalidTag as exc:
        raise FormatError('authentication failed') from exc


class ObjectWriter:
    def __init__(self, repository):
        self.repository = repository
        self.name = secrets.token_hex(16)
        self.file = tempfile.NamedTemporaryFile(prefix='.pending-', dir=repository.objects, delete=False)
        self.finished = False

    def write(self, data):
        offset = self.file.tell()
        payload = self.repository.encode(data, self.repository.object_label(self.name, offset))
        self.file.write(FRAME.pack(len(payload)))
        self.file.write(payload)
        return offset

    def finish(self):
        self.file.flush()
        os.fsync(self.file.fileno())
        self.file.close()
        os.replace(self.file.name, self.repository.object_path(self.name))
        self.finished = True
        return self.name

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.file.close()
        if not self.finished:
            with suppress(FileNotFoundError):
                os.unlink(self.file.name)


class PackWriter:
    """Group a snapshot's patch frames in one object with bounded reads."""

    def __init__(self, repository):
        self.writer = ObjectWriter(repository)
        self.buffer = bytearray()

    def add(self, frame):
        if len(self.buffer) + len(frame) > PACK_SIZE:
            self.flush()
        location = [self.writer.file.tell(), len(self.buffer), len(frame)]
        self.buffer.extend(frame)
        return location

    def flush(self):
        if self.buffer:
            self.writer.write(bytes(self.buffer))
            self.buffer.clear()

    def finish(self):
        self.flush()
        return self.writer.finish() if self.writer.file.tell() else None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.writer.__exit__(*exc)


class Repository:
    def __init__(self, root, key, identity):
        self.root = root
        self.objects = root / 'objects'
        self.key = AESGCM(key)
        self.identity = identity.encode()
        self.zstd = Zstd()
        self.pack_cache = OrderedDict()

    @classmethod
    def init(cls, root, password):
        if root.exists() and (not root.is_dir() or any(root.iterdir())):
            raise ValueError(f'repository path must be empty: {root}')
        root.parent.mkdir(parents=True, exist_ok=True)
        identity = secrets.token_hex(16)
        salt = secrets.token_bytes(16)
        key = AESGCM.generate_key(bit_length=256)
        associated = f'deltamerge:key:{FORMAT}:{identity}'.encode()
        wrapped = seal(AESGCM(derive_key(password, salt)), key, associated)
        config = {'format': FORMAT, 'id': identity, 'salt': salt.hex(),
                  'key': base64.b64encode(wrapped).decode()}
        with tempfile.TemporaryDirectory(prefix='.deltamerge-init-', dir=root.parent) as directory:
            stage = Path(directory)
            (stage / 'objects').mkdir(mode=0o700)
            (stage / 'lock').touch(mode=0o600)
            atomic_write(stage / 'config.json', dump_json(config))
            repo = cls(stage, key, identity)
            try:
                repo.commit({'sets': {}})
            finally:
                repo.zstd.close()
            os.rename(stage, root)
            sync_directory(root.parent)

    @classmethod
    @contextmanager
    def open(cls, root, password, write=False):
        if not (root / 'config.json').is_file():
            raise ValueError(f'not a DeltaMerge repository: {root}')
        with (root / 'lock').open('rb') as lock:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX if write else fcntl.LOCK_SH)
            config = json.loads(read_bounded(root / 'config.json', 4096))
            if config['format'] != FORMAT or not OBJECT_ID.fullmatch(config['id']):
                raise FormatError('unsupported repository format')
            salt = bytes.fromhex(config['salt'])
            if len(salt) != 16:
                raise FormatError('invalid repository salt')
            associated = f"deltamerge:key:{FORMAT}:{config['id']}".encode()
            try:
                key = unseal(AESGCM(derive_key(password, salt)), base64.b64decode(config['key'], validate=True),
                             associated)
            except FormatError as exc:
                raise FormatError('incorrect password or damaged repository key') from exc
            repo = cls(root, key, config['id'])
            try:
                yield repo
            finally:
                repo.zstd.close()

    def encode(self, data, label):
        return seal(self.key, self.zstd.compress(data), self.identity + label)

    def decode(self, frame, label, limit):
        clear = unseal(self.key, frame, self.identity + label)
        return self.zstd.decompress(clear, limit)

    def catalog(self):
        frame = read_bounded(self.root / 'index', self.zstd.lib.ZSTD_compressBound(MAX_CATALOG) + 28)
        return json.loads(self.decode(frame, b'index', MAX_CATALOG))

    def commit(self, catalog):
        raw = dump_json(catalog)
        if len(raw) > MAX_CATALOG:
            raise ValueError('repository index exceeds its format limit')
        # Every referenced object reaches disk before the index can point to it.
        sync_directory(self.objects)
        atomic_write(self.root / 'index', self.encode(raw, b'index'))

    def object_path(self, name):
        if not isinstance(name, str) or not OBJECT_ID.fullmatch(name):
            raise FormatError('invalid object identifier')
        return self.objects / name

    @staticmethod
    def object_label(name, offset):
        return f'object:{name}:{offset}'.encode()

    def read_frame(self, source, name, limit):
        offset = source.tell()
        header = source.read(FRAME.size)
        if not header:
            return None
        if len(header) != FRAME.size:
            raise FormatError('truncated object header')
        size, = FRAME.unpack(header)
        if size > self.zstd.lib.ZSTD_compressBound(limit) + 28:
            raise FormatError('invalid object frame length')
        payload = source.read(size)
        if len(payload) != size:
            raise FormatError('truncated object frame')
        return self.decode(payload, self.object_label(name, offset), limit)

    def full_blocks(self, name):
        with self.object_path(name).open('rb') as source:
            while (block := self.read_frame(source, name, BLOCK_SIZE)) is not None:
                yield block

    def patch_frame(self, name, reference):
        offset, start, length = reference
        cache_key = name, offset
        if cache_key not in self.pack_cache:
            with self.object_path(name).open('rb') as source:
                source.seek(offset)
                data = self.read_frame(source, name, PACK_SIZE)
            if data is None:
                raise FormatError('missing patch pack frame')
            self.pack_cache[cache_key] = data
            if len(self.pack_cache) > 2:
                self.pack_cache.popitem(last=False)
        self.pack_cache.move_to_end(cache_key)
        data = self.pack_cache[cache_key]
        if start < 0 or length <= 0 or start + length > len(data):
            raise FormatError('patch range is outside its frame')
        return data[start:start + length]

    def prune(self, catalog, dry_run=False):
        live = set()
        for dataset in catalog['sets'].values():
            for point in dataset['snapshots']:
                if point['pack']:
                    live.add(point['pack'])
                live.update(record['full'] for record in point['files'].values() if 'full' in record)
        for name in live:
            if not self.object_path(name).is_file():
                raise FormatError(f'missing referenced object {name}')
        removed = size = 0
        for path in self.objects.iterdir():
            if path.name.startswith('.pending-') or (OBJECT_ID.fullmatch(path.name) and path.name not in live):
                size += path.stat().st_size
                removed += 1
                if not dry_run:
                    path.unlink()
        if removed and not dry_run:
            sync_directory(self.objects)
        return removed, size
