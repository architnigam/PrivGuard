import argparse
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path

from .core import compare, evaluate, load_contract, parse_trace, save_report


def profile(contract, name):
    import re
    if not re.fullmatch(r"privacydiff-[a-z0-9-]+", name):
        raise ValueError("Profile name must start privacydiff- and contain lowercase letters, digits or hyphens")
    paths = [(Path(contract['root']) / p).resolve().as_posix() for p in contract['private_paths']]
    if any(any(c in p for c in '\"{}[]*?^\\\n\r') for p in paths):
        raise ValueError("AppArmor paths must not contain policy metacharacters")
    denies = '\n'.join(f'  deny "{p}" rwlkmx,\n  deny "{p}/**" rwlkmx,' for p in paths)
    network = '  network,' if contract.get('network', 'deny') == 'allow' else '  # Network is denied by omission.'
    return f'''# Scoped lab profile: allows other files; protects only declared private paths.
#include <tunables/global>
profile {name} flags=(attach_disconnected,mediate_deleted) {{
  /** rwlkmix,
  ptrace (readby, tracedby) peer=unconfined,
  signal (receive) peer=unconfined,
{denies}
{network}
  # No capabilities are granted. Execution inherits this profile.
}}
'''


def run(contract, destination, timeout, apparmor=None):
    if platform.system() != 'Linux' or not shutil.which('strace'):
        raise ValueError('Live tracing requires Linux and strace; use the offline demo on this system')
    destination = Path(destination).resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    trace = destination.with_suffix('.strace')
    command = contract['command']
    verified_label = None
    if apparmor:
        from .diagnostics import require_profile
        verified_label = require_profile(apparmor)
        if not shutil.which('aa-exec'):
            raise ValueError('aa-exec is required for restricted runs')
        command = ['aa-exec', '-p', apparmor, '--', *command]
    root = Path(contract['root']).resolve()
    artifact_paths = {destination.with_suffix(ext) for ext in ('.json', '.html', '.stdout', '.stderr', '.strace')}
    for item in contract['outputs']:
        output = (root / item['path']).resolve()
        if not output.is_relative_to(root) or output in artifact_paths:
            raise ValueError('Output escapes the lab or collides with report artifacts')
    command_paths = {(root / part).resolve() for part in contract['command'] if not part.startswith('-')}
    if artifact_paths & command_paths:
        raise ValueError('Report artifacts collide with the workload command')
    if any((root / item['path']).resolve() in command_paths for item in contract['outputs']):
        raise ValueError('Declared output collides with a workload command path')
    for artifact in artifact_paths:
        if artifact.is_symlink():
            raise ValueError('Report artifacts must not be symbolic links')
        if any(artifact.resolve().is_relative_to((root / p).resolve()) for p in contract['private_paths']):
            raise ValueError('Report artifacts must not overwrite private fixtures')
    # Remove only exact declared output files so stale outputs cannot pass a run.
    for item in contract['outputs']:
        output = Path(contract['root']) / item['path']
        if output.is_file():
            output.unlink()
    started = time.perf_counter()
    warnings = []
    with destination.with_suffix('.stdout').open('wb') as stdout, destination.with_suffix('.stderr').open('wb') as stderr:
        process = subprocess.Popen(['strace', '-f', '-yy', '-s', '4096', '-e', 'trace=%file,%network,%process,read,pread64,readv,preadv,write,writev,mmap,fchdir', '-o', str(trace), '--', *command], cwd=contract['root'], stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            code = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            import os
            import signal
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            code = process.wait()
            warnings.append('Workload timed out; trace is incomplete')
    elapsed = time.perf_counter() - started
    events, parsed_warnings = parse_trace(trace.read_text(encoding='utf-8', errors='replace'), cwd=contract['root'])
    if code != 0:
        warnings.append('Nonzero exit: inspect stderr for workload or tracer errors')
    report = evaluate(contract, events, warnings + parsed_warnings, code, elapsed)
    report['mode'] = 'live AppArmor' if apparmor else 'live observation'
    report['apparmor_profile'] = apparmor
    report['apparmor_label'] = verified_label
    report['enforcement'] = 'enforce profile verified before launch' if apparmor else 'observation only'
    report['command'] = contract['command']
    report['root'] = contract['root']
    report['artifacts'] = {ext: str(destination.with_suffix('.' + ext)) for ext in ('strace', 'stdout', 'stderr')}
    save_report(report, destination)
    return report


def main():
    parser = argparse.ArgumentParser(description='PrivacyDiff — privacy and functionality evidence for a defined workload')
    sub = parser.add_subparsers(dest='action', required=True)
    demo = sub.add_parser('demo', help='Create synthetic lab and illustrative offline reports')
    demo.add_argument('--directory', default='lab')
    sub.add_parser('doctor', help='Check Linux tracing and AppArmor capabilities')
    acceptance = sub.add_parser('acceptance', help='Run real Linux demo, regression tests and overhead measurements')
    acceptance.add_argument('--directory', required=True, help='New empty synthetic lab directory')
    acceptance.add_argument('--repetitions', type=int, default=3)
    acceptance.add_argument('--apparmor', action='store_true', help='Load a temporary scoped enforce profile using sudo and verify blocked access')
    execute = sub.add_parser('run', help='Trace a Linux workload')
    execute.add_argument('contract')
    execute.add_argument('--report', required=True)
    execute.add_argument('--timeout', type=float, default=30)
    execute.add_argument('--apparmor', help='Already loaded AppArmor profile name')
    analyze = sub.add_parser('analyze', help='Evaluate an existing strace log and current outputs')
    analyze.add_argument('contract')
    analyze.add_argument('trace')
    analyze.add_argument('--returncode', type=int, required=True)
    analyze.add_argument('--report', required=True)
    diff = sub.add_parser('compare')
    diff.add_argument('before')
    diff.add_argument('after')
    policy = sub.add_parser('profile', help='Print a scoped lab AppArmor profile; does not load it')
    policy.add_argument('contract')
    policy.add_argument('--name', default='privacydiff-converter')
    args = parser.parse_args()
    try:
        if args.action == 'doctor':
            from .diagnostics import doctor
            print(json.dumps(doctor(), indent=2))
            return 0
        if args.action == 'acceptance':
            from .acceptance import acceptance
            summary = acceptance(Path(args.directory).resolve(), args.repetitions, args.apparmor)
            print(json.dumps(summary, indent=2))
            return 0 if summary['pass'] else 1
        if args.action == 'demo':
            from .demo import create_demo
            create_demo(Path(args.directory).resolve())
            return 0
        if args.action == 'compare':
            print(json.dumps(compare(json.loads(Path(args.before).read_text()), json.loads(Path(args.after).read_text())), indent=2))
            return 0
        contract = load_contract(args.contract)
        if args.action == 'profile':
            print(profile(contract, args.name))
            return 0
        if args.action == 'run':
            if args.timeout <= 0:
                raise ValueError('Timeout must be positive')
            report = run(contract, args.report, args.timeout, args.apparmor)
        else:
            events, warnings = parse_trace(Path(args.trace).read_text(encoding='utf-8'), cwd=contract['root'])
            report = evaluate(contract, events, warnings, args.returncode)
            report['mode'] = 'imported trace; caller supplies exit code and outputs'
            save_report(report, args.report)
        print(f"Privacy: {report['privacy']} | Functionality: {report['functionality']}")
        return 0 if report['privacy'] == report['functionality'] == 'pass' else 1
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f'PrivacyDiff: {error}\n')


if __name__ == '__main__':
    sys.exit(main())
