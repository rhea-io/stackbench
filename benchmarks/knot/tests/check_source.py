#!/usr/bin/env python3
"""Verify the pinned, pristine Knot release subset using only checkout files."""

import hashlib
import json
import os
from pathlib import Path
import stat
import sys


BENCHMARK = Path(__file__).resolve().parents[1]
# Pins release identity, selection policy, and the archive-derived inventory hash.
PROVENANCE_SHA256 = '3fdf15b3d03b0ac435d6049c6d6cf56968c095e54f8a7bc7dce18740dfaa7fdc'


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open('rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def pinned_json(path, expected_sha256):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError(f'not a regular file: {path.name}')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError(f'pinned SHA-256 mismatch: {path.name}')
    return json.loads(data)


def exclusion_reason(path, selection):
    if path in selection['retain_paths']:
        return None
    if path in selection['exclude_paths']:
        return selection['exclude_paths'][path]
    for suffix, reason in selection['exclude_suffixes'].items():
        if path.endswith(suffix):
            return reason
    for prefix, reason in selection['exclude_prefixes'].items():
        if path.startswith(prefix):
            return reason
    return None


def check_source():
    provenance = pinned_json(BENCHMARK / 'source.json', PROVENANCE_SHA256)
    inventory_info = provenance['inventory']
    inventory = pinned_json(BENCHMARK / inventory_info['path'], inventory_info['sha256'])
    if provenance['schema_version'] != 1 or inventory['schema_version'] != 1:
        raise ValueError('unsupported source inventory schema')

    retained = {}
    excluded = 0
    for path, record in inventory['files'].items():
        reason = exclusion_reason(path, provenance['selection'])
        if reason is None:
            if record['disposition'] != 'retain':
                raise ValueError(f'inventory selection mismatch: {path}')
            retained[path] = record
        else:
            if record['disposition'] != 'exclude' or record['reason'] != reason:
                raise ValueError(f'inventory exclusion mismatch: {path}')
            excluded += 1
    if (len(retained) != inventory_info['retained_files']
            or excluded != inventory_info['excluded_files']
            or len(retained) + excluded != inventory_info['archive_files']):
        raise ValueError('inventory file counts do not match provenance')
    if not set(provenance['legal_notice_paths']).issubset(retained):
        raise ValueError('legal notices are excluded from the source inventory')

    root = BENCHMARK / provenance['upstream_directory']
    if not stat.S_ISDIR(root.lstat().st_mode):
        raise ValueError('upstream must be a directory, not a symlink')
    expected_directories = set()
    for path in retained:
        expected_directories.update(parent.as_posix() for parent in Path(path).parents
                                    if parent != Path('.'))

    problems = []
    found_files = set()
    found_directories = set()
    pending = [root]
    # Do not follow symlinks or consult Git ignore rules: ignored extras also fail.
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            children = sorted(entries, key=lambda entry: entry.name)
        for entry in children:
            path = Path(entry.path)
            relative = path.relative_to(root).as_posix()
            label = f'upstream/{relative}'
            attributes = entry.stat(follow_symlinks=False)
            if stat.S_ISDIR(attributes.st_mode):
                found_directories.add(relative)
                if relative in expected_directories:
                    pending.append(path)
                else:
                    problems.append(f'extra directory: {label}')
                continue
            if not stat.S_ISREG(attributes.st_mode):
                problems.append(f'not a regular file: {label}')
                continue
            found_files.add(relative)
            if relative not in retained:
                problems.append(f'extra file: {label}')
                continue
            record = retained[relative]
            if (attributes.st_size != record['size']
                    or sha256_file(path) != record['sha256']):
                problems.append(f'content mismatch: {label}')
            # Git preserves executable status, not archive write bits or mtimes.
            executable = bool(attributes.st_mode & 0o111)
            if executable != bool(int(record['archive_mode'], 8) & 0o111):
                problems.append(f'executable status mismatch: {label}')

    for path in sorted(set(retained) - found_files):
        problems.append(f'missing file: upstream/{path}')
    for path in sorted(expected_directories - found_directories):
        problems.append(f'missing directory: upstream/{path}')
    if problems:
        details = '\n'.join(problems[:20])
        if len(problems) > 20:
            details += f'\n... {len(problems) - 20} more problems'
        raise ValueError(details)
    patch_root = BENCHMARK / 'patches'
    series = json.loads((patch_root / 'series.json').read_text())
    if (series['upstream_version'] != provenance['version']
            or series['release_sha256'] != provenance['release']['sha256']
            or series['apply_to_build_copy_only'] is not True):
        raise ValueError('local patch provenance targets a different release')
    listed = set()
    for patch in series['patches']:
        name = patch['path']
        if Path(name).name != name or name in listed:
            raise ValueError('invalid or duplicate patch path')
        listed.add(name)
        path = patch_root / name
        if not stat.S_ISREG(path.lstat().st_mode) or sha256_file(path) != patch['sha256']:
            raise ValueError(f'local patch checksum mismatch: {name}')
        for source, checksum in patch['upstream_paths'].items():
            if source not in retained or retained[source]['sha256'] != checksum:
                raise ValueError(f'local patch base mismatch: {source}')
    if listed != {path.name for path in patch_root.glob('*.patch')}:
        raise ValueError('unlisted local patch')
    print(f"PASS Knot DNS {provenance['version']}: {len(retained)} pristine files, "
          f'{excluded} inventoried exclusions')
    print(f"release SHA-256: {provenance['release']['sha256']}")


if __name__ == '__main__':
    try:
        check_source()
    except (OSError, ValueError) as error:
        print(f'FAIL source integrity: {error}', file=sys.stderr)
        sys.exit(1)
