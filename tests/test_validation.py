import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from privacydiff.core import digest, evaluate, load_contract, parse_trace
from privacydiff.cli import profile, run
from privacydiff.diagnostics import require_profile


class ParserTests(unittest.TestCase):
    def test_read_buffer_is_not_a_path(self):
        events, warnings = parse_trace('read(3</lab/input>, "/lab/private/contacts", 30) = 21')
        self.assertEqual(events[0]['paths'], ['/lab/input'])
        self.assertEqual(warnings, [])

    def test_unfinished_interleaved_calls(self):
        text = '12 openat(AT_FDCWD</lab>, "private/x", O_RDONLY <unfinished ...>\n13 read(3</lab/input>, "a", 1) = 1\n12 <... openat resumed>) = 4</lab/private/x>'
        events, warnings = parse_trace(text)
        self.assertEqual(warnings, [])
        self.assertEqual(events[1]['paths'], ['/lab/private/x'])

    def test_cwd_and_chdir(self):
        events, warnings = parse_trace('1 chdir("input") = 0\n1 access("../private/x", R_OK) = 0', cwd='/lab')
        self.assertEqual(warnings, [])
        self.assertEqual(events[-1]['paths'], ['/lab/private/x'])

    def test_exit_group_is_not_unknown(self):
        _, warnings = parse_trace('1 exit_group(0) = ?\n1 +++ exited with 0 +++')
        self.assertFalse(warnings)

    def test_unknown_resumed_and_truncated_paths(self):
        for text in ('12 <... openat resumed>) = 1', 'open("/lab/priv"..., O_RDONLY) = -1 ENOENT'):
            self.assertTrue(parse_trace(text)[1])

    def test_exec_arguments_are_not_file_access(self):
        events, _ = parse_trace('execve("/usr/bin/python", ["python", "/lab/private/x"], 0x1234) = 0')
        self.assertEqual(events[0]['paths'], ['/usr/bin/python'])

    def test_async_connect_unknown(self):
        _, warnings = parse_trace('connect(3<TCP:[123]>, {sa_family=AF_INET}, 16) = -1 EINPROGRESS (Operation now in progress)')
        self.assertTrue(warnings)


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / 'contract.yaml'
        self.contract = {'version': 1, 'root': '.', 'command': [sys.executable, '-c', 'print(1)'], 'private_paths': ['private'], 'outputs': [{'path': 'out', 'sha256': '0' * 64}]}

    def load(self):
        self.path.write_text(yaml.safe_dump(self.contract), encoding='utf-8')
        return load_contract(self.path)

    def test_relative_root_uses_contract_directory(self):
        self.assertEqual(self.load()['root'], str(self.root))

    def test_escape_private_output_and_overlap_rejected(self):
        for field, value in [('private_paths', ['../secret']), ('outputs', [{'path': '../out', 'sha256': '0'*64}]), ('outputs', [{'path': 'private/out', 'sha256': '0'*64}])]:
            with self.subTest(field=field):
                original = self.contract[field]
                self.contract[field] = value
                with self.assertRaises(ValueError):
                    self.load()
                self.contract[field] = original

    def test_bad_hash_type_and_invalid_yaml(self):
        self.contract['outputs'][0]['sha256'] = 123
        with self.assertRaises(ValueError):
            self.load()
        self.path.write_text('version: [\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            load_contract(self.path)

    def test_apparmor_unavailable_fails_closed(self):
        with patch('privacydiff.diagnostics.doctor', return_value={'restriction_ready': False}):
            with self.assertRaisesRegex(ValueError, 'unavailable'):
                require_profile('privacydiff-test')

    def test_complain_profile_is_rejected(self):
        result = subprocess.CompletedProcess([], 0, 'privacydiff-test (complain)\n', '')
        with patch('privacydiff.diagnostics.doctor', return_value={'restriction_ready': True}), patch('subprocess.run', return_value=result):
            with self.assertRaisesRegex(ValueError, 'not active in enforce mode'):
                require_profile('privacydiff-test')

    def test_enforcing_profile_with_unconfined_stack_is_accepted(self):
        for label in ('privacydiff-test (enforce)',
                      'privacydiff-test//&unconfined (enforce)',
                      'unconfined//&privacydiff-test (enforce)'):
            with self.subTest(label=label):
                result = subprocess.CompletedProcess([], 0, label + '\n', '')
                with patch('privacydiff.diagnostics.doctor', return_value={'restriction_ready': True}), patch('subprocess.run', return_value=result):
                    self.assertEqual(require_profile('privacydiff-test'), label)

    def test_invalid_profile_stacks_are_rejected(self):
        for label, code in (('privacydiff-test//&unconfined (complain)', 0),
                            ('privacydiff-test//&unconfined (mixed)', 0),
                            ('unconfined', 0),
                            ('privacydiff-test-other//&unconfined (enforce)', 0),
                            ('privacydiff-test//&unexpected (enforce)', 0),
                            ('privacydiff-test (enforce)\nunconfined', 0),
                            ('privacydiff-test (enforce)', 1)):
            with self.subTest(label=label, code=code):
                result = subprocess.CompletedProcess([], code, label + '\n', '')
                with patch('privacydiff.diagnostics.doctor', return_value={'restriction_ready': True}), patch('subprocess.run', return_value=result):
                    with self.assertRaisesRegex(ValueError, 'not active in enforce mode'):
                        require_profile('privacydiff-test')

    @unittest.skipUnless(sys.platform == 'linux', 'Linux symbolic links')
    def test_output_symlink_cannot_satisfy_hash(self):
        contract = self.load()
        target = self.root / 'original'
        target.write_bytes(b'unchanged')
        (self.root / 'out').symlink_to(target)
        contract['outputs'][0]['sha256'] = digest(target)
        report = evaluate(contract, [], [], 0)
        self.assertEqual(report['functionality'], 'fail')

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('strace'), 'Requires Linux strace')
    def test_child_private_read_detected(self):
        contract = self.load()
        (self.root / 'private').mkdir()
        secret = self.root / 'private/fixture'
        secret.write_bytes(b'SYNTHETIC')
        out = self.root / 'out'
        child = "from pathlib import Path; Path('private/fixture').read_bytes(); Path('out').write_bytes(b'ok')"
        contract['command'] = [sys.executable, '-c', 'import subprocess,sys; subprocess.run([sys.executable,"-c",' + repr(child) + '],check=True)']
        out.write_bytes(b'ok')
        contract['outputs'][0]['sha256'] = digest(out)
        result = run(contract, self.root / 'reports/child', 10)
        self.assertEqual(result['privacy'], 'fail')
        self.assertEqual(result['functionality'], 'pass')
        self.assertTrue(any(f['syscall'] == 'read' and f['success'] for f in result['findings']))

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('apparmor_parser'), 'Requires Linux AppArmor parser')
    def test_generated_policy_compiles_without_kernel_load(self):
        contract = self.load()
        policy = self.root / 'profile'
        policy.write_text(profile(contract, 'privacydiff-test'), encoding='utf-8')
        result = subprocess.run(['apparmor_parser', '-Q', '-T', str(policy)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_profile_respects_network_policy(self):
        contract = self.load()
        contract['root'] = '/privacydiff-test'
        self.assertIn('ptrace (readby, tracedby)', profile(contract, 'privacydiff-test'))
        self.assertNotIn('\n  network,', profile(contract, 'privacydiff-test'))
        contract['network'] = 'allow'
        self.assertIn('\n  network,', profile(contract, 'privacydiff-test'))

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('strace'), 'Requires Linux strace')
    def test_live_timeout_cannot_pass_with_stale_output(self):
        contract = self.load()
        out = self.root / 'out'
        out.write_bytes(b'stale')
        contract['outputs'][0]['sha256'] = digest(out)
        contract['command'] = [sys.executable, '-c', 'import time; time.sleep(5)']
        report = run(contract, self.root / 'reports/timeout', 0.1)
        self.assertEqual(report['functionality'], 'fail')
        self.assertFalse(out.exists())
        self.assertIn('Workload timed out; trace is incomplete', report['warnings'])

    @unittest.skipUnless(sys.platform == 'linux' and shutil.which('strace'), 'Requires Linux strace')
    def test_artifact_collision_rejected_before_deletion(self):
        contract = self.load()
        contract['outputs'][0]['path'] = 'report.json'
        (self.root / 'report.json').write_text('preserve')
        with self.assertRaises(ValueError):
            run(contract, self.root / 'report', 1)
        self.assertEqual((self.root / 'report.json').read_text(), 'preserve')
