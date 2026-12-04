# PrivGuard

**Build “PrivacyGuard” — a Linux privacy and security auditing tool.**

It checks a Linux system for privacy risks and insecure settings, then produces a report explaining each issue and how to fix it. It connects several core cybersecurity topics in one practical project.

| Core topic | Project feature |
|---|---|
| **Data privacy** | Scan a selected folder for potentially sensitive information, such as email addresses and exposed credentials |
| **Linux security** | Check file permissions, shared directories, and ownership |
| **Access control** | Identify unnecessary administrator privileges and review SSH settings |
| **Information security** | Detect changes to selected files using SHA-256 hashes |
| **Network security** | List listening ports and explain which services expose them |
| **Security auditing** | Generate a report with evidence, severity, and remediation steps |

**A realistic first version:**

1. Let the user select which checks and folders to audit.
2. Detect overly permissive files and directories.
3. Review a few Linux settings, such as SSH root login.
4. Establish a file integrity baseline and report later changes.
5. Export a readable HTML report.

Use **Python, Linux, SQLite, and Jinja2** for reports. Start with a command-line interface; add a dashboard later.

Build privacy into the tool itself: process data locally, mask sensitive matches in reports, and store only the minimum evidence needed. Keep audits read-only and explain when a check needs extra permissions or cannot determine the result.

For your demo, create a Linux VM with sample sensitive files and deliberately insecure settings. Run the audit, apply the suggested fixes, then show the improved results.

**Suggested project title:** *PrivacyGuard: A Privacy-Aware Linux Security Auditing and File Integrity Monitoring System.*
