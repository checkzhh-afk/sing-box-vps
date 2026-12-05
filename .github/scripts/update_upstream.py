"""Refresh the upstream binary pins in manager.py without importing the installer."""

import argparse
import ast
from dataclasses import dataclass
from functools import partial
import hashlib
from http.client import IncompleteRead
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
SOFTWARE = {'sing-box': 'SagerNet/sing-box', 'caddy': 'caddyserver/caddy'}
ARCHITECTURES = ('amd64', 'arm64')
API = 'https://api.github.com'
VERSION = re.compile(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)')
SHA256 = re.compile(r'[0-9a-fA-F]{64}')
MANIFEST_HASH = re.compile(r'([0-9a-fA-F]{64}|[0-9a-fA-F]{128})[ \t]+\*?(\S+)')
PAGE_SIZE = 20
MAX_RESPONSE = 32 * 1024 * 1024
MAX_ARCHIVE = 128 * 1024 * 1024


class UpdateError(Exception):
    pass


@dataclass
class Pin:
    version: str
    pattern: str
    checksums: dict
    version_node: ast.AST
    checksum_nodes: dict


def stable_version(value):
    match = VERSION.fullmatch(value) if isinstance(value, str) else None
    return tuple(map(int, match.groups())) if match else None


def fetch(url, token=None):
    request = Request(url, headers={'User-Agent': 'sing-box-vps-upstream-updater'})
    if url.startswith(API + '/'):
        request.add_header('Accept', 'application/vnd.github+json')
        if token:
            request.add_unredirected_header('Authorization', f'Bearer {token}')
    limit = MAX_ARCHIVE if url.endswith('.tar.gz') else MAX_RESPONSE
    for attempt in range(3):
        try:
            with urlopen(request, timeout=15) as response:
                data = response.read(limit + 1)
                if len(data) > limit:
                    raise UpdateError(f'Upstream response is too large: {url}')
                return data
        except HTTPError as error:
            if attempt == 2 or error.code not in (429, 500, 502, 503, 504):
                raise UpdateError(f'Upstream request failed (HTTP {error.code}): {url}') from error
        except (URLError, OSError, IncompleteRead) as error:
            if attempt == 2:
                raise UpdateError(f'Upstream request failed: {url}: {error}') from error
        time.sleep(2 ** attempt)


def download_json(url, download):
    for attempt in range(3):
        data = download(url)
        try:
            return json.loads(data)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            if attempt == 2:
                raise UpdateError(f'Upstream returned invalid JSON: {url}: {error}') from error
        time.sleep(2 ** attempt)


def latest_stable(repo, download):
    best = None
    best_version = None
    page = 1
    while True:
        url = f'{API}/repos/{repo}/releases?per_page={PAGE_SIZE}&page={page}'
        releases = download_json(url, download)
        if not isinstance(releases, list) or not all(isinstance(release, dict) for release in releases):
            raise UpdateError(f'{repo}: invalid release list')
        for release in releases:
            tag = release.get('tag_name')
            if release.get('draft') is not False or release.get('prerelease') is not False:
                continue
            version = stable_version(tag[1:]) if isinstance(tag, str) and tag.startswith('v') else None
            if version is not None and (best_version is None or version > best_version):
                best, best_version = release, version
        if len(releases) < PAGE_SIZE:
            break
        page += 1
    if best is None:
        raise UpdateError(f'{repo}: no stable vMAJOR.MINOR.PATCH release found')
    return best


def release_asset(release, filename, release_url):
    assets = release.get('assets')
    if not isinstance(assets, list):
        raise UpdateError(f'Invalid upstream asset list: {release_url}')
    matches = [asset for asset in assets if isinstance(asset, dict) and asset.get('name') == filename]
    url = f'{release_url}/{filename}'
    if len(matches) != 1 or matches[0].get('browser_download_url') != url:
        raise UpdateError(f'Missing, duplicate or invalid upstream asset: {url}')
    return matches[0]


def asset_digest(asset):
    value = asset.get('digest')
    if not isinstance(value, str) or not value.startswith('sha256:') or not SHA256.fullmatch(value[7:]):
        raise UpdateError(f'Missing or invalid official SHA-256: {asset["name"]}')
    return value[7:].lower()


def parse_checksums(data, filenames):
    found = {}
    for line in data.decode('utf-8').splitlines():
        if not line.strip():
            continue
        match = MANIFEST_HASH.fullmatch(line.strip())
        if match is None:
            raise UpdateError('Malformed line in official checksum manifest')
        digest, filename = match.groups()
        if filename in found:
            raise UpdateError(f'Duplicate official checksum: {filename}')
        found[filename] = digest.lower()
    missing = set(filenames) - found.keys()
    if missing:
        raise UpdateError('Missing official checksums: ' + ', '.join(sorted(missing)))
    return {filename: found[filename] for filename in filenames}


def release_checksums(name, pin, release, download):
    tag = release['tag_name']
    version = tag[1:]
    release_url = f'https://github.com/{SOFTWARE[name]}/releases/download/{tag}'
    filenames = {arch: pin.pattern.format(version=version, arch=arch) for arch in ARCHITECTURES}
    assets = {arch: release_asset(release, filename, release_url) for arch, filename in filenames.items()}
    if name == 'sing-box':
        return {arch: asset_digest(asset) for arch, asset in assets.items()}
    manifest = release_asset(release, f'caddy_{version}_checksums.txt', release_url)
    data = download(manifest['browser_download_url'])
    if manifest.get('digest') is not None and hashlib.sha256(data).hexdigest() != asset_digest(manifest):
        raise UpdateError(f'Official checksum manifest digest mismatch: {manifest["name"]}')
    checksums = parse_checksums(data, filenames.values())
    results = {}
    for arch, asset in assets.items():
        checksum = checksums[filenames[arch]]
        if len(checksum) == 128:
            archive = download(asset['browser_download_url'])
            if hashlib.sha512(archive).hexdigest() != checksum:
                raise UpdateError(f'Official SHA-512 mismatch: {asset["name"]}')
            checksum = hashlib.sha256(archive).hexdigest()
        if asset.get('digest') is not None and asset_digest(asset) != checksum:
            raise UpdateError(f'Official manifest and Release digest disagree: {asset["name"]}')
        results[arch] = checksum
    return results


def read_pins(source):
    assignments = [node.value for node in ast.parse(source).body if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == 'VERSIONS' for target in node.targets)]
    if len(assignments) != 1 or not isinstance(assignments[0], ast.Dict):
        raise UpdateError('Expected one literal VERSIONS dictionary in manager.py')
    entries = list(zip(map(ast.literal_eval, assignments[0].keys), assignments[0].values))
    if len(entries) != len(SOFTWARE) or {name for name, _ in entries} != SOFTWARE.keys():
        raise UpdateError('Unexpected upstream entries in manager.py VERSIONS')
    pins = {}
    for name, node in entries:
        if not isinstance(node, ast.Tuple) or len(node.elts) != 4 or not isinstance(node.elts[3], ast.Dict):
            raise UpdateError(f'Invalid pin for {name} in manager.py')
        repo, version, pattern, checksums = ast.literal_eval(node)
        if (repo != SOFTWARE[name] or stable_version(version) is None or not isinstance(pattern, str)
                or not isinstance(checksums, dict) or checksums.keys() != set(ARCHITECTURES)
                or not all(isinstance(value, str) and SHA256.fullmatch(value) for value in checksums.values())):
            raise UpdateError(f'Invalid pin for {name} in manager.py')
        checksum_dict = node.elts[3]
        checksum_nodes = dict(zip(map(ast.literal_eval, checksum_dict.keys), checksum_dict.values))
        if len(checksum_dict.keys) != len(ARCHITECTURES):
            raise UpdateError(f'Duplicate architecture for {name} in manager.py')
        pins[name] = Pin(version, pattern, checksums, node.elts[1], checksum_nodes)
    return pins


def replace_pins(source, pins, updates):
    offsets = [0]
    offsets.extend(match.end() for match in re.finditer(rb'\r\n|\n|\r', source))
    edits = []
    for name, (version, checksums) in updates.items():
        pin = pins[name]
        fields = [(pin.version_node, version), *[(pin.checksum_nodes[arch], checksums[arch]) for arch in ARCHITECTURES]]
        for node, value in fields:
            start = offsets[node.lineno - 1] + node.col_offset
            end = offsets[node.end_lineno - 1] + node.end_col_offset
            literal = source[start:end]
            if not re.fullmatch(rb"(['\"])[0-9a-fA-F.]+\1", literal):
                raise UpdateError('Pin is not a simple version or checksum string literal')
            edits.append((start, end, literal[:1] + value.encode('ascii') + literal[-1:]))
    for start, end, replacement in sorted(edits, reverse=True):
        source = source[:start] + replacement + source[end:]
    return source


def pr_body(pins, updates):
    lines = ['## Upstream stable releases', '', '| Binary | Old | New | Upstream release |', '| --- | --- | --- | --- |']
    for name, (version, _) in updates.items():
        link = f'https://github.com/{SOFTWARE[name]}/releases/tag/v{version}'
        lines.append(f'| {name} | `{pins[name].version}` | `{version}` | [{name} v{version}]({link}) |')
    lines.extend(['', '### SHA-256', '', '| Binary | Architecture | Old | New |', '| --- | --- | --- | --- |'])
    for name, (_, checksums) in updates.items():
        for arch in ARCHITECTURES:
            lines.append(f'| {name} | `{arch}` | `{pins[name].checksums[arch]}` | `{checksums[arch]}` |')
    lines.extend(['', 'Before merging manually, verify that both `linux` and `firewall` pass on this PR.', ''])
    return '\n'.join(lines)


def atomic_replace(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temporary = Path(file.name)
        try:
            file.write(data)
            file.close()
            temporary.chmod(stat.S_IMODE(path.stat().st_mode))
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def update(path, download, dry_run=False, report=None):
    source = path.read_bytes()
    pins = read_pins(source)
    updates = {}
    for name, pin in pins.items():
        release = latest_stable(SOFTWARE[name], download)
        version = release['tag_name'][1:]
        if stable_version(version) <= stable_version(pin.version):
            print(f'{name}: pinned {pin.version}, latest stable {version}; no update')
            continue
        updates[name] = (version, release_checksums(name, pin, release, download))
    if not updates:
        return
    replacement = replace_pins(source, pins, updates)
    body = pr_body(pins, updates)
    print(body, end='')
    if not dry_run:
        if report is not None:
            if report.resolve() == path.resolve():
                raise UpdateError('PR report must be separate from manager.py')
            report.write_text(body, encoding='utf-8')
        atomic_replace(path, replacement)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dry-run', action='store_true', help='validate updates and print the plan without writing files')
    parser.add_argument('--report', type=Path, help='write the Markdown PR body to this path on an update')
    options = parser.parse_args(argv)
    try:
        update(ROOT / 'manager.py', partial(fetch, token=os.environ.get('GITHUB_TOKEN')), options.dry_run, options.report)
    except (UpdateError, OSError, ValueError, SyntaxError) as error:
        print(f'Upstream update failed: {error}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
