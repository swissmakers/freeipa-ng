#!/usr/bin/env python3
"""Check or export the public working tree without local data or Git history."""
import argparse
import base64
import binascii
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

PRIVATE_PARTS = {
    '_internal', '.git', '.codex', '.agents', '.aws', '.claude',
    'node_modules', '__pycache__', '.pytest_cache', 'results-ng', 'public-export',
}
PRIVATE_CONTENT = (
    re.compile(rb'/home/[^/\s]+/freeipa(?:/|\b)', re.I),
)
PROMPT_MARKERS = (
    re.compile(('Assisted' + r'-by:').encode(), re.I),
    re.compile(('Co-Authored' + r'-By:.*(?:openai|anthropic|copilot)').encode(), re.I),
)
TEST_ROOTS = ('ipatests/', 'windows/agent/tests/', 'install/freeipa-webui/src/test/')


def private_path(path):
    return bool(PRIVATE_PARTS.intersection(Path(path).parts))


def files(root):
    output = subprocess.check_output([
        'git', '-C', str(root), 'ls-files', '-z', '--cached', '--others',
        '--exclude-standard',
    ])
    for name in sorted(set(os.fsdecode(n) for n in output.split(b'\0') if n)):
        if not private_path(name) and os.path.lexists(root / name):
            yield name


def check(root, names):
    failures = []
    ignored = subprocess.run([
        'git', '-C', str(root), '-c', 'core.excludesFile=/dev/null',
        'check-ignore', '--no-index', '-z', '--stdin',
    ], input=b''.join(os.fsencode(n) + b'\0' for n in names),
        stdout=subprocess.PIPE, check=False)
    if ignored.returncode not in (0, 1):
        raise RuntimeError('Cannot check source ignore rules')
    failures.extend((os.fsdecode(name), 'source would be ignored in a fresh repository')
                    for name in ignored.stdout.split(b'\0') if name)
    patterns = list(PRIVATE_CONTENT)
    deny_file = root / '_internal/publication-deny.txt'
    if deny_file.is_file():
        patterns.extend(re.compile(re.escape(line), re.I)
                        for line in deny_file.read_bytes().splitlines()
                        if line and not line.startswith(b'#'))
    for name in names:
        path = root / name
        if path.is_symlink():
            link = os.readlink(path)
            target = (path.parent / link).resolve()
            if (os.path.isabs(link) or not target.is_relative_to(root)
                    or private_path(target.relative_to(root))):
                failures.append((name, 'link leaves the public tree'))
            elif not target.exists():
                failures.append((name, 'broken link'))
            elif not any(n == str(target.relative_to(root)) or
                         n.startswith(str(target.relative_to(root)) + '/')
                         for n in names):
                failures.append((name, 'link target is excluded'))
            continue
        if not path.is_file():
            failures.append((name, 'not a regular file'))
            continue
        data = path.read_bytes()
        payloads = [data]
        encoded = re.findall(
            rb'-----BEGIN CERTIFICATE-----\s+(.*?)-----END CERTIFICATE-----',
            data, re.S)
        if path.suffix == '.ldif':
            unfolded = re.sub(rb'\r?\n ', b'', data)
            encoded += re.findall(rb'^[-\w;]+:: (.+)$', unfolded, re.M)
        for value in encoded:
            try:
                payloads.append(base64.b64decode(value))
            except (ValueError, binascii.Error):
                pass
        if any(pattern.search(value) for value in payloads
               for pattern in patterns):
            failures.append((name, 'private infrastructure reference'))
        if any(pattern.search(data) for pattern in PROMPT_MARKERS):
            failures.append((name, 'development attribution template'))
        test_data = name.startswith(TEST_ROOTS)
        if not test_data and path.suffix.lower() in {'.p12', '.pfx', '.keytab', '.jks'}:
            failures.append((name, 'credential container outside test fixtures'))
        if not test_data and re.search(
                rb'-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{40}', data):
            failures.append((name, 'embedded private key outside test fixtures'))
    for name, reason in failures:
        print(f'{name}: {reason}', file=sys.stderr)
    return not failures


def export(root, names, destination):
    destination = destination.resolve()
    if destination == root or destination.is_relative_to(root):
        raise ValueError('Export outside the source checkout')
    if destination.exists() or destination.is_symlink():
        raise ValueError('Export destination must not exist')
    destination.mkdir(parents=True)
    try:
        for name in names:
            source, target = root / name, destination / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_symlink():
                target.symlink_to(os.readlink(source))
            else:
                shutil.copyfile(source, target)
                target.chmod(0o755 if source.stat().st_mode & 0o111 else 0o644)
    except Exception:
        shutil.rmtree(destination)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'list', 'export'))
    parser.add_argument('--root', type=Path,
                        default=Path(__file__).resolve().parents[2])
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    root = args.root.resolve()
    names = list(files(root))
    if args.action == 'list':
        sys.stdout.buffer.write(b''.join(os.fsencode(n) + b'\0' for n in names))
        return 0
    if not check(root, names):
        return 1
    if args.action == 'export':
        if args.output is None:
            parser.error('export requires --output')
        export(root, names, args.output)
        print(f'Exported {len(names)} public files to {args.output}')
    else:
        print(f'Checked {len(names)} public files')
    return 0


if __name__ == '__main__':
    sys.exit(main())
