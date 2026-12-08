"""Contract evaluation and conservative strace metadata extraction."""
import ast
import hashlib
import html
import json
import os
import posixpath
import re
from pathlib import Path


def digest(path):
    value = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


def load_contract(path):
    import yaml
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as error:
        raise ValueError(f'Invalid YAML contract: {error}') from error
    if not isinstance(data, dict) or data.get("version") != 1:
        raise ValueError("Contract must be a mapping with version: 1")
    for key in ("command", "private_paths", "outputs"):
        if not isinstance(data.get(key), list) or not data[key]:
            raise ValueError(f"{key} must be a nonempty list")
    if not all(isinstance(x, str) for x in data["command"] + data["private_paths"]):
        raise ValueError("command and private_paths must contain strings")
    if not data['command'][0] or any('\x00' in x for x in data['command'] + data['private_paths']):
        raise ValueError('Command executable must be nonempty and paths must not contain NUL')
    parent = Path(path).resolve().parent
    root_value = data.get('root', '.')
    if not isinstance(root_value, str):
        raise ValueError('root must be a path string')
    root = (parent / root_value).resolve()
    if not root.is_dir():
        raise ValueError('Contract root must be an existing directory')
    data["root"] = str(root)
    if data.get('network', 'deny') not in ('deny', 'allow'):
        raise ValueError('network must be deny or allow')
    for private in data['private_paths']:
        if not private or not (root / private).resolve().is_relative_to(root):
            raise ValueError('Private paths must stay inside the synthetic lab root')
    for item in data["outputs"]:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str) or not isinstance(item.get('sha256'), str) or not re.fullmatch(r"[0-9a-f]{64}", item['sha256']):
            raise ValueError("Each output needs a path and lowercase SHA-256")
        resolved = (root / item["path"]).resolve()
        if not resolved.is_relative_to(root):
            raise ValueError("Output paths must stay inside the lab root")
        if any(resolved == (root / p).resolve() or resolved.is_relative_to((root / p).resolve()) for p in data['private_paths']):
            raise ValueError('Output paths must not overlap private fixtures')
    if len({(root / item['path']).resolve() for item in data['outputs']}) != len(data['outputs']):
        raise ValueError('Output paths must be unique')
    return data


def _arguments(text):
    """Split syscall arguments without splitting strings, structs or arrays."""
    result, start, depth, quoted, escaped = [], 0, 0, False, False
    for index, char in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in '([{':
            depth += 1
        elif char in ')]}':
            depth -= 1
        elif char == ',' and depth == 0:
            result.append(text[start:index].strip())
            start = index + 1
    result.append(text[start:].strip())
    return result


def parse_trace(text, cwd=None):
    """Extract metadata, rejoin interleaved calls and never interpret read buffers as paths."""
    events, warnings = [], []
    pending, working_dirs = {}, {}
    path_calls = {'open': [0], 'creat': [0], 'stat': [0], 'lstat': [0], 'statfs': [0],
                  'access': [0], 'readlink': [0], 'execve': [0], 'unlink': [0],
                  'mkdir': [0], 'rmdir': [0], 'chdir': [0], 'chmod': [0], 'chown': [0],
                  'truncate': [0], 'utime': [0], 'utimes': [0], 'rename': [0, 1],
                  'link': [0, 1], 'symlink': [1], 'getxattr': [0], 'listxattr': [0]}
    at_calls = {'openat': [1], 'openat2': [1], 'newfstatat': [1], 'statx': [1],
                'faccessat': [1], 'faccessat2': [1], 'readlinkat': [1], 'execveat': [1],
                'unlinkat': [1], 'mkdirat': [1], 'fchmodat': [1], 'fchownat': [1],
                'utimensat': [1], 'renameat': [1, 3], 'renameat2': [1, 3],
                'linkat': [1, 3], 'symlinkat': [2]}
    fd_calls = {'read', 'pread64', 'readv', 'preadv', 'preadv2', 'write', 'writev', 'pwrite64', 'pwritev', 'fchdir', 'fstat'}
    for line in text.splitlines():
        prefix = re.match(r'^(?:\[pid\s+(\d+)\]\s*|(\d+)\s+)?(.*)$', line)
        pid = prefix.group(1) or prefix.group(2) or 'main'
        line = prefix.group(3)
        if not line.strip() or line.startswith(('+++ exited', '--- ')) or re.match(r'exit(?:_group)?\(.*\)\s+= \?', line):
            continue
        if '<unfinished ...>' in line:
            pending[pid] = line.replace('<unfinished ...>', '')
            continue
        resumed = re.match(r'<\.\.\. (\w+) resumed>(.*)', line)
        if resumed:
            if pid not in pending:
                warnings.append('Resumed call without matching start')
                continue
            line = pending.pop(pid) + resumed.group(2)
        match = re.search(r"(?:^|\s)([a-zA-Z_][\w]*)\((.*)\)\s+=\s+(-?\d+)(.*)$", line)
        if not match:
            warnings.append("Unparsed trace line; evidence may be incomplete")
            continue
        call, args, result, tail = match.groups()
        if call in {'connect', 'sendto', 'sendmsg'} and any(code in tail for code in ('EINPROGRESS', 'EALREADY')):
            warnings.append('Asynchronous network operation has indeterminate completion')
        parts = _arguments(args)
        paths, resolved_from_fd = [], False
        returned = re.match(r'<(/[^>]*)>', tail)
        if returned and call in {'open', 'openat', 'openat2', 'creat'}:
            paths.append(returned.group(1))
            resolved_from_fd = True
        for index in path_calls.get(call, at_calls.get(call, [])):
            if index >= len(parts):
                warnings.append('Missing path argument')
                continue
            quoted = re.match(r'"(?:[^"\\]|\\.)*"', parts[index])
            if not quoted:
                if parts[index] != 'NULL':
                    warnings.append('Unreadable path argument')
                continue
            try:
                value = ast.literal_eval(quoted.group())
                if parts[index][quoted.end():].strip().startswith('...'):
                    warnings.append('Truncated path argument')
                if value.startswith("/") or re.match(r"^[A-Za-z]:/", value):
                    paths.append(posixpath.normpath(value))
                elif not resolved_from_fd:
                    base = working_dirs.get(pid, cwd)
                    if call in at_calls:
                        descriptor = parts[index-1]
                        annotation = re.search(r'<(/[^>]*)>', descriptor)
                        base = annotation.group(1) if annotation else (base if descriptor == 'AT_FDCWD' else None)
                    if base:
                        paths.append(posixpath.normpath(posixpath.join(str(base), value)))
                    else:
                        warnings.append('Unresolved relative path; evidence may be incomplete')
            except (ValueError, SyntaxError):
                warnings.append("Could not decode a trace path")
        if call in fd_calls or call == 'mmap':
            index = 4 if call == 'mmap' else 0
            if index < len(parts):
                paths.extend(re.findall(r'^\d+<(/[^>]*)>', parts[index]))
        if int(result) >= 0 and call in {'chdir', 'fchdir'} and paths:
            working_dirs[pid] = paths[0]
        if int(result) > 0 and call in {'clone', 'clone3', 'fork', 'vfork'}:
            working_dirs[result] = working_dirs.get(pid, cwd)
        events.append({"syscall": call, "paths": sorted(set(paths)), "success": int(result) >= 0,
                       "result": int(result), "denied": "EACCES" in tail or "EPERM" in tail,
                       "pid": pid})
    if pending:
        warnings.append('Unfinished calls remain at end of trace')
    return events, sorted(set(warnings))


def evaluate(contract, events, warnings, returncode, elapsed=0):
    root = Path(contract["root"])
    protected = [(root / p).resolve().as_posix() for p in contract["private_paths"]]
    findings = []
    for event in events:
        for path in event["paths"]:
            normalized = os.path.normcase(path).replace('\\', '/')
            if any(normalized == os.path.normcase(p).replace('\\', '/') or normalized.startswith(os.path.normcase(p).replace('\\', '/').rstrip('/') + '/') for p in protected):
                findings.append({**event, "path": path, "kind": "private-path-access"})
        if contract.get("network", "deny") == "deny" and event["syscall"] in {"connect", "sendto", "sendmsg"}:
            findings.append({**event, "path": "network endpoint", "kind": "network-attempt"})
    violations = [f for f in findings if f["success"]]
    outputs = []
    for expected in contract["outputs"]:
        path = root / expected["path"]
        safe = path.resolve().is_relative_to(root.resolve()) and not path.is_symlink()
        actual = digest(path) if safe and path.is_file() else None
        outputs.append({"path": expected["path"], "pass": actual == expected["sha256"], "expected": expected["sha256"], "actual": actual})
    return {"name": contract.get("name", "Unnamed workload"), "privacy": "fail" if violations else ("unknown" if warnings or not events else "pass"),
            "functionality": "pass" if returncode == 0 and all(o["pass"] for o in outputs) else "fail",
            "returncode": returncode, "elapsed_seconds": round(elapsed, 6), "event_count": len(events),
            "findings": findings, "warnings": warnings, "outputs": outputs,
            "scope": "Only the declared private paths, network policy, and exercised workload are assessed. Successful opens show access, not proof of content reads or exfiltration."}


def compare(before, after):
    def signatures(report):
        return {(f["kind"], f["path"], f["syscall"], f["success"]) for f in report["findings"]}
    a, b = signatures(before), signatures(after)
    return {"before": {k: before[k] for k in ("privacy", "functionality")},
            "after": {k: after[k] for k in ("privacy", "functionality")},
            "added": [list(x) for x in sorted(b-a)], "removed": [list(x) for x in sorted(a-b)]}


def save_report(report, destination):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.with_suffix(".json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    esc = lambda value: html.escape(str(value))
    rows = "".join(f"<tr><td>{esc(f['kind'])}</td><td>{esc(f['path'])}</td><td>{esc(f['syscall'])}</td><td>{'succeeded' if f['success'] else 'blocked / failed'}</td></tr>" for f in report["findings"])
    destination.with_suffix(".html").write_text(f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PrivacyDiff report</title>
<style>body{{font:16px system-ui;max-width:1050px;margin:50px auto;padding:24px;background:#101827;color:#e7edf7}}h1{{color:#78e2c0}}.cards{{display:flex;gap:24px;flex-wrap:wrap}}.card{{padding:24px;background:#202e45;border-radius:12px}}table{{width:100%;border-collapse:collapse}}td,th{{padding:12px;text-align:left;border-bottom:1px solid #41516a;overflow-wrap:anywhere}}pre{{white-space:pre-wrap}}</style>
<h1>PrivacyDiff</h1><p>{esc(report['name'])}</p><p><strong>Evidence: {esc(report.get('mode', 'evaluated syscall records'))}</strong></p><div class="cards"><div class="card">Privacy: <strong>{esc(report['privacy'].upper())}</strong></div><div class="card">Functionality: <strong>{esc(report['functionality'].upper())}</strong></div></div>
<p>{esc(report['scope'])}</p><h2>Access evidence</h2><table><tr><th>Kind</th><th>Path</th><th>System call</th><th>Result</th></tr>{rows}</table><h2>Output verification and run details</h2><pre>{esc(json.dumps({k:v for k,v in report.items() if k != 'findings'}, indent=2))}</pre></html>''', encoding="utf-8")
