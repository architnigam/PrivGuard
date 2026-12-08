"""Measured Linux acceptance suite. Fabricated evidence is never used here."""
import json
import os
import statistics
import subprocess
import time
import uuid
from pathlib import Path

from .core import compare, digest, load_contract
from .demo import create_demo
from .diagnostics import doctor


def acceptance(root, repetitions=3, apparmor=False):
    from .cli import profile, run
    if not 1 <= repetitions <= 30:
        raise ValueError('Repetitions must be between 1 and 30')
    capabilities = doctor()
    if not capabilities['live_ready']:
        raise ValueError('Acceptance requires Linux and strace')
    if apparmor and not capabilities['restriction_ready']:
        raise ValueError('AppArmor is disabled or unavailable; use the Ubuntu VM. No enforcement result was produced.')
    create_demo(root, illustrative=False)
    reports, checks = {}, []
    expected = {'baseline': ('pass', 'pass'), 'normal-update': ('pass', 'pass'),
                'contacts-update': ('fail', 'pass'), 'broken': ('pass', 'fail'), 'both-fail': ('fail', 'fail')}
    for variant, outcome in expected.items():
        contract = load_contract(root / f'{variant}.yaml')
        report = run(contract, root / 'reports' / variant, 30)
        reports[variant] = report
        checks.append({'name': variant, 'pass': (report['privacy'], report['functionality']) == outcome,
                       'expected': list(outcome), 'actual': [report['privacy'], report['functionality']]})
    differences = {v: compare(reports['baseline'], reports[v]) for v in ('normal-update', 'contacts-update')}
    checks.append({'name': 'normal update has no privacy regression', 'pass': not differences['normal-update']['added']})
    checks.append({'name': 'contacts update introduces privacy regression', 'pass': bool(differences['contacts-update']['added'])})
    protection = {'status': 'not tested', 'reason': 'Run acceptance --apparmor on an AppArmor-enabled Ubuntu host'}
    if apparmor:
        name = 'privacydiff-' + uuid.uuid4().hex[:12]
        contract = load_contract(root / 'contacts-update.yaml')
        policy = root / name
        policy.write_text(profile(contract, name), encoding='utf-8')
        prefix = [] if os.geteuid() == 0 else ['sudo', '-n']
        loaded = False
        try:
            subprocess.run([*prefix, 'apparmor_parser', '-a', str(policy)], check=True, timeout=30)
            loaded = True
            restricted = run(contract, root / 'reports' / 'restricted', 30, name)
            denied = any(f['kind'] == 'private-path-access' and f['denied'] for f in restricted['findings'])
            worked = restricted['privacy'] == restricted['functionality'] == 'pass' and denied
            checks.append({'name': 'AppArmor blocked private access and preserved output', 'pass': worked})
            protection = {'status': 'pass' if worked else 'fail', 'denied_private_access_observed': denied, 'profile': name}
        finally:
            if loaded:
                subprocess.run([*prefix, 'apparmor_parser', '-R', str(policy)], check=True, timeout=30)
    baseline = load_contract(root / 'baseline.yaml')
    traced, untraced = [], []
    for index in range(repetitions):
        # Alternate ordering to reduce systematic warm-cache bias.
        for trace_first in ([True, False] if index % 2 == 0 else [False, True]):
            if trace_first:
                report = run(baseline, root / 'reports' / f'timing-{index}', 30)
                traced.append(report['elapsed_seconds'])
                checks.append({'name': f'traced timing output {index}', 'pass': report['privacy'] == report['functionality'] == 'pass'})
            else:
                for item in baseline['outputs']:
                    path = root / item['path']
                    if path.is_file():
                        path.unlink()
                started = time.perf_counter()
                result = subprocess.run(baseline['command'], cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
                untraced.append(time.perf_counter() - started)
                checks.append({'name': f'untraced timing output {index}', 'pass': result.returncode == 0 and all((root / item['path']).is_file() and digest(root / item['path']) == item['sha256'] for item in baseline['outputs'])})
    positives = [reports[v] for v in ('contacts-update', 'both-fail')]
    negatives = [reports[v] for v in ('baseline', 'normal-update', 'broken')]
    summary = {'pass': all(c['pass'] for c in checks), 'scope': 'Controlled synthetic converter fixtures only; not general application detection accuracy.',
               'capabilities': capabilities, 'checks': checks, 'comparisons': differences, 'protection': protection,
               'metrics': {'seeded_violations': len(positives), 'detected': sum(r['privacy'] == 'fail' for r in positives),
                           'control_runs': len(negatives), 'false_alarms': sum(r['privacy'] == 'fail' for r in negatives),
                           'unknown_results': sum(r['privacy'] == 'unknown' for r in reports.values()),
                           'traced_seconds': traced, 'untraced_seconds': untraced,
                           'median_overhead_ratio': statistics.median(traced) / statistics.median(untraced)}}
    (root / 'reports' / 'acceptance.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    rows = ''.join(f"<tr><td>{c['name']}</td><td>{'PASS' if c['pass'] else 'FAIL'}</td></tr>" for c in checks)
    import html
    (root / 'reports' / 'index.html').write_text(f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PrivacyDiff acceptance</title><style>body{{font:16px system-ui;max-width:1000px;margin:40px auto;padding:20px;background:#101827;color:#e7edf7}}a{{color:#78e2c0}}td{{padding:10px;border-bottom:1px solid #456}}pre{{white-space:pre-wrap}}</style><h1>PrivacyDiff — measured acceptance</h1><p>{html.escape(summary['scope'])}</p><p>AppArmor: {html.escape(protection['status'])}</p><table>{rows}</table><h2>Reports</h2><p>{' · '.join(f'<a href="{v}.html">{v}</a>' for v in reports)}{' · <a href="restricted.html">restricted</a>' if apparmor else ''}</p><h2>Measurements</h2><pre>{html.escape(json.dumps(summary['metrics'], indent=2))}</pre></html>''', encoding='utf-8')
    return summary
