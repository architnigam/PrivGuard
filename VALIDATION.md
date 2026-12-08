# Validation record — 8 December 2026

PrivacyDiff was tested with actual Linux system calls using Ubuntu on WSL2 (Python 3.14.4, strace 6.19). Windows uses Python 3.12.5. This record does not claim AppArmor enforcement was exercised.

The expanded suite passed all **27 tests on Linux**. Windows passed 22 tests and explicitly skipped the five Linux-only integration checks. Those checks cover real child-process tracing, stale-output prevention on timeout, report/output collision rejection, output symlink rejection, and AppArmor policy compilation. Additional tests cover interleaved records, relative paths, contract validation, HTML escaping, and rejection of complain-mode profiles.

## Measured acceptance

Command: `python3 -m privacydiff acceptance --directory build/acceptance-verified --repetitions 3`.

| Workload | Privacy | Functionality |
|---|---|---|
| Baseline | Pass | Pass |
| Normal update | Pass | Pass |
| Synthetic contacts access | Fail | Pass |
| Deliberately invalid image output | Pass | Fail |
| Contacts access and invalid output | Fail | Fail |

Both seeded privacy-violation runs were detected. Three control runs produced zero false alarms and zero unknown results. Both seeded violations exercise the same contacts-access behavior; these counts are not a general detection benchmark. The normal update added no privacy finding. Contacts access produced both successful-open and positive-byte-read evidence.

Three traced/untraced timing pairs produced a median ratio of approximately **10.15×** on this tiny Python startup workload on the Windows-mounted filesystem. Raw timings are in the generated `acceptance.json`. This is lab-specific instrumentation overhead, not a performance prediction for other applications.

Generated HTML, JSON, raw traces, and task stdout/stderr are under `build/acceptance-verified/reports/` (ignored by Git).

## Restriction validation

`apparmor_parser -Q -T` successfully compiled the generated profile without loading it. Ubuntu WSL reports `/sys/module/apparmor/parameters/enabled` as `N`. Real protection therefore remains **unverified on this host**. Restriction commands reject this environment explicitly.

The complete enforce-mode acceptance path, profile cleanup, and disposable Ubuntu VM provisioning are implemented. Run the documented `acceptance --apparmor` workflow on an AppArmor-enabled host to obtain the missing kernel-enforcement evidence. The supplied Vagrant configuration and remote CI workflow have not themselves been executed locally.
