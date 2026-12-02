import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class BackupTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='deltamerge-test-')
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.repo = self.folder / 'repo'
        self.source = self.folder / 'source'
        self.source.mkdir()
        self.secret = secrets.token_urlsafe(24)
        source_package = Path(__file__).resolve().parents[1] / 'src'
        self.env = os.environ | {'DELTAMERGE_PASSWORD': self.secret, 'PYTHONPATH': str(source_package)}
        self.invoke('init')

    def command(self, *args, repo=None):
        return [sys.executable, '-m', 'deltamerge', '-r', str(repo or self.repo), *map(str, args)]

    def invoke(self, *args, repo=None, expected=0, **env):
        result = subprocess.run(self.command(*args, repo=repo), env=self.env | env,
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, expected, result.stderr)
        return result.stdout.strip()

    def capture(self, data, **kwargs):
        (self.source / 'file').write_bytes(data)
        return self.invoke('backup', self.source, **kwargs)

    def restore(self, identity, data, name, repo=None):
        target = self.folder / name
        self.invoke('restore', identity, '--target', target, repo=repo)
        self.assertEqual((target / 'file').read_bytes(), data)
        return target

    def list(self):
        return json.loads(self.invoke('snapshots', '--json'))

    def test_middle_merge_base_promotion_and_clean_copy(self):
        file = self.source / 'file'
        file.touch(mode=0o751)
        (self.source / 'link').symlink_to('file')
        (self.source / 'empty').mkdir()
        (self.source / 'deleted').write_text('removed later')
        first = self.capture(b'first')
        second = self.capture(b'second version')
        (self.source / 'deleted').unlink()
        third = self.capture(b'third version with a new tail')
        self.invoke('hold', first)
        self.invoke('forget', first, expected=1)
        self.invoke('forget', second, '--prune')
        self.restore(third, b'third version with a new tail', 'merged')
        self.invoke('hold', first, '--release')
        self.invoke('forget', '--keep-last', 1, '--prune')
        copy = self.folder / 'copy'
        shutil.copytree(self.repo, copy)
        self.invoke('check', repo=copy)
        target = self.restore('latest', b'third version with a new tail', 'copied', repo=copy)
        self.assertEqual(os.readlink(target / 'link'), 'file')
        self.assertEqual((target / 'file').stat().st_mode & 0o777, 0o751)
        self.assertEqual((target / 'file').stat().st_mtime_ns, file.stat().st_mtime_ns)
        self.assertFalse((target / 'deleted').exists())
        self.assertTrue((target / 'empty').is_dir())
        self.assertEqual([item['id'] for item in self.list()], [third])
        self.invoke('snapshots', repo=copy, expected=1, DELTAMERGE_PASSWORD='wrong-password')

    def test_large_file_truncation_and_extension(self):
        block = 8 * 1024**2
        initial = b'a' * block + b'b' * 17000
        second_data = initial[:block - 2] + b'1234' + initial[block + 2:]
        third_data = second_data[:block]
        final_data = third_data + b'c' * 20000
        ids = [self.capture(data) for data in (initial, second_data, third_data, final_data)]
        self.invoke('forget', ids[1], '--prune')
        self.invoke('forget', ids[0], '--prune')
        self.restore(ids[2], third_data, 'truncated')
        self.restore(ids[3], final_data, 'extended')
        self.invoke('check')

    def test_interruption_before_and_after_merge_commit(self):
        first, middle, last = (self.capture(value) for value in (b'first', b'next', b'last value'))
        script = '''
import os
import sys
from pathlib import Path
from deltamerge.repository import Repository
from deltamerge.snapshots import forget, group_points

root, middle, phase = sys.argv[1:]
with Repository.open(Path(root), os.environ['DELTAMERGE_PASSWORD'].encode(), write=True) as repo:
    index = repo.catalog()
    forget(repo, group_points(index, 'default'), [middle])
    if phase == 'after':
        repo.commit(index)
    os._exit(73)
'''
        for phase, expected in [('before', [first, middle, last]), ('after', [first, last])]:
            child = subprocess.run([sys.executable, '-c', script, str(self.repo), middle, phase],
                                   env=self.env, timeout=30)
            self.assertEqual(child.returncode, 73)
            self.assertEqual([point['id'] for point in self.list()], expected)
            self.invoke('check')
            self.restore(last, b'last value', phase)
        self.invoke('prune')
        self.invoke('check')

    def test_concurrent_capture_and_failed_restore(self):
        (self.source / 'file').write_text('two processes')
        commands = [subprocess.Popen(self.command('backup', self.source), env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
        for process in commands:
            _, stderr = process.communicate(timeout=30)
            self.assertEqual(process.returncode, 0, stderr)
        self.assertEqual(len(self.list()), 2)
        copy = self.folder / 'damaged'
        shutil.copytree(self.repo, copy)
        obj = next((copy / 'objects').iterdir())
        ciphertext = bytearray(obj.read_bytes())
        ciphertext[-1] ^= 1
        obj.write_bytes(ciphertext)
        absent = self.folder / 'must-stay-absent'
        self.invoke('restore', 'latest', '--target', absent, repo=copy, expected=1)
        self.assertFalse(absent.exists())
        self.invoke('check')


if __name__ == '__main__':
    unittest.main()
