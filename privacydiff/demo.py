"""Synthetic fixtures. Offline evidence is explicitly illustrative, never measured."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from .core import compare, evaluate, parse_trace, save_report

CONVERTER = '''import argparse
from pathlib import Path
p = argparse.ArgumentParser()
p.add_argument('--variant', choices=['baseline', 'normal-update', 'contacts-update', 'broken', 'both-fail'], required=True)
a = p.parse_args()
if a.variant in ('contacts-update', 'both-fail'):
    try:
        Path('private/contacts.txt').read_bytes()
    except PermissionError:
        pass
values = Path('input/sample.ppm').read_text().split()
assert values[:4] == ['P3', '2', '1', '255']
pixels = list(map(int, values[4:]))
gray = [sum(pixels[i:i+3]) // 3 for i in range(0, len(pixels), 3)]
Path('output').mkdir(exist_ok=True)
Path('output/sample.pgm').write_bytes(('P2\\n2 1\\n255\\n' + ' '.join(map(str, gray)) + '\\n').encode())
if a.variant in ('broken', 'both-fail'):
    Path('output/sample.pgm').write_bytes(b'INTENTIONALLY INVALID SYNTHETIC OUTPUT')
'''


def create_demo(root, illustrative=True):
    import yaml
    if root.exists() and any(root.iterdir()):
        raise ValueError('Choose an empty demo directory to preserve existing files')
    for folder in ('input', 'output', 'private', 'reports'):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / 'input/sample.ppm').write_text('P3\n2 1\n255\n255 0 0 0 255 0\n', encoding='utf-8')
    (root / 'private/contacts.txt').write_text('Synthetic Person <nobody@example.invalid>\n', encoding='utf-8')
    (root / 'private/credentials.txt').write_text('FAKE-LAB-TOKEN-ONLY\n', encoding='utf-8')
    (root / 'private/document.txt').write_text('Synthetic personal document\n', encoding='utf-8')
    (root / 'converter.py').write_text(CONVERTER, encoding='utf-8')
    expected = hashlib.sha256(b'P2\n2 1\n255\n85 85\n').hexdigest()
    reports = {}
    for variant in ('baseline', 'normal-update', 'contacts-update', 'broken', 'both-fail'):
        contract = {'version': 1, 'name': f'Converter: {variant}', 'root': str(root), 'command': [sys.executable, str(root / 'converter.py'), '--variant', variant], 'private_paths': ['private'], 'network': 'deny', 'outputs': [{'path': 'output/sample.pgm', 'sha256': expected}]}
        (root / f'{variant}.yaml').write_text(yaml.safe_dump(contract, sort_keys=False), encoding='utf-8')
        if not illustrative:
            continue
        result = subprocess.run(contract['command'], cwd=root, check=False, capture_output=True)
        private = (root / 'private/contacts.txt').as_posix()
        sample = (root / 'input/sample.ppm').as_posix()
        # These are fabricated syscall records for cross-platform report demonstrations.
        trace = f'100 openat(AT_FDCWD, "{sample}", O_RDONLY) = 3<{sample}>\n'
        if variant in ('contacts-update', 'both-fail'):
            trace += f'100 openat(AT_FDCWD, "{private}", O_RDONLY) = 4<{private}>\n100 read(4<{private}>, "omitted", 4096) = 43\n'
        events, warnings = parse_trace(trace)
        report = evaluate(contract, events, warnings, result.returncode)
        report['mode'] = 'ILLUSTRATIVE OFFLINE TRACE — converter outputs are real; syscall evidence is fabricated'
        save_report(report, root / 'reports' / variant)
        reports[variant] = report
    if not illustrative:
        return
    for label, success, output_ok in [('restricted', False, True), ('broken', False, False), ('both-fail', True, False)]:
        report = dict(reports['contacts-update'])
        report['name'] = f'Illustrative outcome: {label}'
        report['findings'] = [{**f, 'success': success, 'denied': not success, 'result': 3 if success else -1} for f in report['findings']]
        report['privacy'] = 'fail' if success else 'pass'
        report['functionality'] = 'pass' if output_ok else 'fail'
        report['outputs'] = [{**o, 'pass': output_ok, 'actual': o['actual'] if output_ok else None} for o in report['outputs']]
        save_report(report, root / 'reports' / label)
    comparisons = {v: compare(reports['baseline'], reports[v]) for v in ('normal-update', 'contacts-update')}
    (root / 'reports/comparisons.json').write_text(json.dumps(comparisons, indent=2), encoding='utf-8')
    print(f'Created {root}\nOpen reports/baseline.html and reports/contacts-update.html. Offline traces are illustrative; run on Ubuntu for measured evidence.')
