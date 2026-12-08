# PrivacyDiff

**Can an application complete its job while being denied access to private data?**

PrivacyDiff tests explicit privacy requirements against repeatable Linux workloads, compares application versions, and reports privacy and functionality independently. This replaces the earlier PrivGuard system-auditing idea.

## Quick start

Python 3.10+:

```sh
python -m pip install -e .
privacydiff demo --directory lab
python -m unittest discover -s tests -v
```

Open `lab/reports/baseline.html`, `normal-update.html`, and `contacts-update.html`. The converter actually converts a tiny PPM image into a PGM image using only Python. The modified update reads **synthetic contacts only**. The normal update is a control with equivalent output behavior.

## Automated acceptance and capability checks

```sh
python -m privacydiff doctor
# Linux: real syscall traces, five workloads covering all four outcomes,
# version comparisons, and three paired traced/untraced timing samples.
python -m privacydiff acceptance --directory build/acceptance
```

Open `build/acceptance/reports/index.html` for measured results; machine-readable metrics are in `acceptance.json`. Choose a new empty directory for each acceptance run. The acceptance command never uses the fabricated offline records. Its exit status covers the selected checks; observation-only acceptance explicitly lists enforcement as **not tested**.

On an AppArmor-enabled Ubuntu host, the complete restriction acceptance command is:

```sh
# Cache sudo credentials before the suite; it uses sudo -n to avoid hanging.
sudo -v
python -m privacydiff acceptance --directory build/enforcement --apparmor
```

This explicitly requests installation of a temporary, uniquely named lab profile. The suite removes it in a `finally` block, checks enforce mode before launching, requires a private-path EACCES/EPERM event, and requires the expected converted image. If interrupted with SIGKILL, remove the generated profile manually using `sudo apparmor_parser -R PATH_TO_PROFILE`. Existing profiles are not replaced. Kernel support missing or complain mode causes an error, not a protection pass.

### Disposable VM

The included `Vagrantfile` provisions Ubuntu 24.04 with strace and AppArmor, runs unit/integration tests, then runs restriction acceptance:

```sh
# Requires Vagrant, VirtualBox, and virtualization enabled on the host.
vagrant up
# Reports: build/vm-acceptance/reports/index.html
vagrant destroy
```

This downloads a VM image on first use. Run from a fresh checkout or remove only the old generated VM acceptance directory before reprovisioning. No VM was downloaded or started during development. The GitHub Actions workflow runs Windows/Linux tests and live Linux acceptance; it also attempts enforcement when its runner's kernel supports AppArmor, and reports an explicit warning otherwise.

See `VALIDATION.md` for the actual local validation record and remaining host limitation.

**Offline demo syscall records and restriction outcomes are illustrative, not measured traces or proof of AppArmor enforcement.** Reports label this explicitly. Actual output hashes are checked for the three converter variants. Additional illustrative reports show all four privacy/functionality combinations. No VM is provisioned automatically.

## Live Ubuntu lab

Use a disposable Ubuntu VM with AppArmor enabled. PrivacyDiff executes the supplied command; observation alone is not isolation. Use only your own demo application and synthetic data in this lab. Generate the lab inside Ubuntu so commands and paths refer to that VM.

```sh
sudo apt install python3-venv strace apparmor apparmor-utils
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
privacydiff demo --directory lab
privacydiff run lab/baseline.yaml --report lab/reports/live-baseline
privacydiff run lab/normal-update.yaml --report lab/reports/live-normal
# Expected exit 1: detected private access, while output still matches.
privacydiff run lab/contacts-update.yaml --report lab/reports/live-contacts
privacydiff compare lab/reports/live-baseline.json lab/reports/live-contacts.json
```

Each run removes the exact declared output files before executing, captures stdout/stderr to files, traces child processes, enforces a timeout, and validates expected output SHA-256 hashes. Keep reports outside declared output paths. Exit codes: 0 means both pass, 1 means fail or unknown, 2 means setup/usage error.

### Apply a scoped restriction

```sh
privacydiff profile lab/contacts-update.yaml > lab/privacydiff-converter
sudo apparmor_parser -r lab/privacydiff-converter
privacydiff run lab/contacts-update.yaml --apparmor privacydiff-converter --report lab/reports/live-restricted
privacydiff compare lab/reports/live-contacts.json lab/reports/live-restricted.json
# Cleanup the lab profile after testing:
sudo apparmor_parser -R lab/privacydiff-converter
```

The `profile` command generates but does not install policy. Inspect the generated policy first. It allows general runtime file access, explicitly denies access to declared private paths, denies network by omission when the contract says deny, and grants no capabilities. It permits the unconfined lab tracer to inspect the confined process and receive signals from it. It is a **scoped lab policy**, not a comprehensive least-privilege sandbox. AppArmor installation/loading requires administrator access. Compatibility with tracing a confined process depends on the VM's existing AppArmor policy; inspect `.stderr` and system audit logs when a run fails. A blocked `aa-exec` launch is not evidence that the converter completed under protection.

## Contract

Generated YAML contracts include:

```yaml
version: 1
name: Image conversion
root: /absolute/path/to/lab
command: [/usr/bin/python3, /absolute/path/to/lab/converter.py, --variant, contacts-update]
private_paths: [private]
network: deny
outputs:
  - path: output/sample.pgm
    sha256: REPLACE_WITH_EXPECTED_SHA256
```

Use the valid hashes in generated demo contracts. Output paths must resolve inside the lab. Expected hashes must come from trusted fixtures, not the application version being evaluated. This first version checks access to declared private paths; it does not infer a complete file allowlist or enforce input/output-only access.

Existing logs can be checked with `privacydiff analyze CONTRACT TRACE --returncode 0 --report PATH`; outputs must still be available in the contract root. The caller is responsible for associating those outputs and exit status with the supplied trace.

## Evidence and limitations

| Privacy | Functionality | Interpretation |
|---|---|---|
| Pass | Pass | No declared violation observed; expected outputs matched |
| Pass | Fail | No declared violation observed; task failed |
| Fail | Pass | Declared access succeeded; task worked |
| Fail | Fail | Declared access succeeded; task failed |
| Unknown | Either | Evidence missing or incomplete |

Successful opens count as private-path access, not proof that contents were read. Read calls with annotated descriptors provide stronger read evidence. Connections do not prove exfiltration. Comparison ignores timestamps, PIDs, repetition counts, and unrelated runtime calls; it compares privacy-relevant event signatures.

The strace parser handles annotated descriptors, relative paths using the initial working directory and observed chdir calls, child processes, and interleaved unfinished/resumed pairs. Unmatched records, truncated paths, and unresolved paths produce unknown rather than a clean pass. It extracts path operands rather than treating arbitrary read buffers or command arguments as accessed files. It is not a forensic-grade syscall decoder. Shared cwd changes across threads, symlink aliases, hard links, descriptor passing, io_uring, shared memory, existing mappings, other namespaces, and unusual escape sequences can limit visibility. No pass guarantees privacy beyond this workload or declared paths. Network checks are preliminary syscall-attempt checks, not packet capture or attribution; asynchronous connection completion is marked unknown, and broader networking is future work.

Reports contain path and operation metadata, not file contents, but **raw strace/stdout/stderr logs may contain data**. Keep the lab synthetic and its artifacts local.

## Evaluation plan

The acceptance suite measures detection counts for seeded synthetic cases, false alarms and unknown results on controls, output preservation, and paired traced/untraced wall times. It alternates execution order and reports the median ratio alongside raw samples. These tiny workloads and few samples characterize this lab only; interpreter startup, filesystem placement, and WSL overhead can dominate. The offline demo must not be used as those measurements.

PrivacyDiff builds contract evaluation, task validation, comparison, and reporting on existing tracing/access-control foundations. It does not claim that monitoring or policy generation is new.
