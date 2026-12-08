"""Read-only host capability checks."""
import platform
import shutil
from pathlib import Path


def doctor():
    enabled = Path('/sys/module/apparmor/parameters/enabled')
    active = enabled.exists() and enabled.read_text().strip() == 'Y'
    return {'system': platform.system(), 'python': platform.python_version(),
            'strace': shutil.which('strace'), 'aa_exec': shutil.which('aa-exec'),
            'apparmor_parser': shutil.which('apparmor_parser'), 'apparmor_enabled': active,
            'live_ready': platform.system() == 'Linux' and bool(shutil.which('strace')),
            'restriction_ready': platform.system() == 'Linux' and active and bool(shutil.which('aa-exec')),
            'note': 'Restriction runs require an already loaded enforce-mode profile. WSL kernels may disable AppArmor; use the supplied Ubuntu VM workflow.'}


def require_profile(name):
    import re
    import subprocess
    if not re.fullmatch(r'privacydiff-[a-z0-9-]+', name):
        raise ValueError('Invalid PrivacyDiff profile name')
    if not doctor()['restriction_ready']:
        raise ValueError('AppArmor enforcement is unavailable; run privacydiff doctor or use the Ubuntu VM')
    probe = subprocess.run(['aa-exec', '-p', name, '--', '/bin/cat', '/proc/self/attr/current'], capture_output=True, text=True, timeout=10)
    label = probe.stdout.strip()
    match = re.fullmatch(r'(.+) \(enforce\)', label)
    # AppArmor can render the selected profile as a stack with unconfined.
    # Match complete components, not substrings; retain the enforce-mode check.
    components = match.group(1).split('//&') if match else []
    valid = components.count(name) == 1 and all(part in {name, 'unconfined'} for part in components)
    if probe.returncode or not valid:
        raise ValueError(f'Profile {name} is not active in enforce mode: {probe.stderr.strip() or probe.stdout.strip()}')
    return label
