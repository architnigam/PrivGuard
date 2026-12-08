import tempfile
import unittest
from pathlib import Path

from privacydiff.core import compare, digest, evaluate, parse_trace, save_report
from privacydiff.cli import profile


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'out').write_bytes(b'ok')
        self.contract = {'root': str(self.root), 'private_paths': ['private'], 'network': 'deny', 'outputs': [{'path': 'out', 'sha256': digest(self.root / 'out')}]}

    def evidence(self, success=True):
        path = (self.root / 'private/contacts').as_posix()
        return [{'syscall': 'openat', 'paths': [path], 'success': success, 'denied': not success, 'result': 3 if success else -1}]

    def test_four_outcomes(self):
        for privacy_ok in (True, False):
            for task_ok in (True, False):
                report = evaluate(self.contract, self.evidence(not privacy_ok), [], 0 if task_ok else 1)
                self.assertEqual(report['privacy'], 'pass' if privacy_ok else 'fail')
                self.assertEqual(report['functionality'], 'pass' if task_ok else 'fail')

    def test_parse_fd_and_denial(self):
        events, warnings = parse_trace('12 read(3</lab/private/contacts>, "secret", 6) = 6\n12 openat(AT_FDCWD, "/lab/private/x", O_RDONLY) = -1 EACCES (Permission denied)')
        self.assertFalse(warnings)
        self.assertEqual(events[0]['paths'], ['/lab/private/contacts'])
        self.assertTrue(events[1]['denied'])

    def test_relative_open_resolved_from_return_fd(self):
        events, warnings = parse_trace('openat(AT_FDCWD, "private/x", O_RDONLY) = 3</lab/private/x>')
        self.assertFalse(warnings)
        self.assertEqual(events[0]['paths'], ['/lab/private/x'])

    def test_unknown_incomplete(self):
        events, warnings = parse_trace('read(3, <unfinished ...>')
        self.assertEqual(evaluate(self.contract, events, warnings, 0)['privacy'], 'unknown')

    def test_denied_relative_path(self):
        events, warnings = parse_trace('openat(AT_FDCWD</lab>, "private/contacts", O_RDONLY) = -1 EACCES (Permission denied)')
        self.assertFalse(warnings)
        self.assertEqual(events[0]['paths'], ['/lab/private/contacts'])

    def test_missing_output_fails(self):
        (self.root / 'out').unlink()
        self.assertEqual(evaluate(self.contract, self.evidence(False), [], 0)['functionality'], 'fail')

    def test_diff_deduplicates(self):
        a = evaluate(self.contract, self.evidence(False), [], 0)
        b = evaluate(self.contract, self.evidence() * 2, [], 0)
        self.assertEqual(len(compare(a, b)['added']), 1)

    def test_html_escapes(self):
        report = evaluate(self.contract, self.evidence(), [], 0)
        report['name'] = '<script>alert(1)</script>'
        save_report(report, self.root / 'report')
        self.assertNotIn('<script>', (self.root / 'report.html').read_text())

    def test_profile_name_validation(self):
        with self.assertRaises(ValueError):
            profile(self.contract, 'bad { policy')


if __name__ == '__main__':
    unittest.main()
