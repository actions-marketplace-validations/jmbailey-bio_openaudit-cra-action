"""Optional hosted-runner fallback. No target coordinates leave the runner.

Read only fixed public catalogs. No redirects, tokens, checkout URLs, package
queries, conversion services or caches. A pinned runner snapshot takes priority.
"""
from __future__ import annotations
import hashlib
import http.client
import os
from pathlib import Path
import re
import tempfile
import time
import zipfile
from . import core
from .safety import require, strict

ENDPOINTS = {
    'KEV': ('raw.githubusercontent.com', '/cisagov/kev-data/main/known_exploited_vulnerabilities.json', 8 << 20),
    'PyPI': ('storage.googleapis.com', '/osv-vulnerabilities/PyPI/all.zip', 384 << 20),
    'npm': ('storage.googleapis.com', '/osv-vulnerabilities/npm/all.zip', 512 << 20),
}


def enabled(env):
    return (env.get('OA_PUBLIC_CATALOGS') == 'auto' and env.get('GITHUB_ACTIONS') == 'true'
            and env.get('RUNNER_ENVIRONMENT') == 'github-hosted'
            and env.get('GITHUB_SERVER_URL') == 'https://github.com'
            and env.get('GITHUB_EVENT_NAME') in ('push','pull_request','workflow_dispatch'))


def fetch(kind, sink):
    host, path, limit = ENDPOINTS[kind]
    start = time.monotonic()
    con = http.client.HTTPSConnection(host, timeout=20)
    try:
        con.request('GET',path,headers={'User-Agent':'OpenAudit-Free-Catalog/0.1','Accept-Encoding':'identity'})
        response = con.getresponse()
        require(response.status == 200 and response.getheader('Content-Encoding','identity') == 'identity')
        size = response.getheader('Content-Length')
        if size:
            require(size.isdigit() and 0 < int(size) <= limit)
        total = 0
        while True:
            require(time.monotonic()-start <= 180)
            part = response.read(256 * 1024)
            if not part:
                break
            total += len(part)
            require(total <= limit)
            sink.write(part)
        require(total and (not size or total == int(size)))
        sink.seek(0)
    finally:
        con.close()


def release(v):
    # Restrict automatic matching to simple final releases. Do not guess at
    # ecosystem-specific prerelease, epoch, alias or build suffix ordering.
    require(type(v) is str and re.fullmatch(r'[0-9]{1,10}(?:\.[0-9]{1,10}){0,5}',v))
    return tuple(map(int,v.split('.'))) + (0,)*(5-v.count('.'))


def affected_version(version, row):
    versions, ranges = row.get('versions', []), row.get('ranges',[])
    require(type(versions) is list and type(ranges) is list and (versions or ranges))
    if version in versions:
        return True
    point = release(version)
    if not ranges:
        return any(release(x) == point for x in versions)
    unknown = False
    for span in ranges:
        if span.get('type') not in ('SEMVER','ECOSYSTEM'):
            unknown = True
            continue
        try:
            windows = span['events']
            require(type(windows) is list and windows)
            start = None
            end = None
            for event in windows:
                require(type(event) is dict and len(event) == 1)
                tag, value = next(iter(event.items()))
                val = release(value)
                if tag == 'introduced':
                    require(start is None and (end is None or end <= val))
                    start = val
                else:
                    require(tag in ('fixed','last_affected','limit') and start is not None and start <= val)
                    if start <= point < val or (point == val and tag=='last_affected'):
                        return True
                    start, end = None, val
            if start is not None and start <= point:
                return True
        except (TypeError, ValueError, KeyError):
            unknown = True
    require(not unknown)
    return False


def reduce_zip(source, ecosystem, indexes):
    require(ecosystem in ('npm','PyPI'))
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        require(0 < len(members) <= 600_000 and sum(x.file_size for x in members) <= 3 * 1024**3)
        seen = set()
        supported = False
        for member in members:
            require(0 < member.file_size <= 20 << 20 and not member.flag_bits & 1)
            require(re.fullmatch(r'[A-Za-z0-9_.+-]+\.json',member.filename) and member.filename not in seen)
            seen.add(member.filename)
            data = strict(archive.read(member))
            require(type(data.get('id')) is str and data['id'] and type(data.get('modified')) is str)
            if data.get('withdrawn'):
                continue
            require(type(data.get('affected')) is list)
            for aff in data['affected']:
                p = aff.get('package') or {}
                if p.get('ecosystem') != ecosystem:
                    continue
                require(type(p.get('name')) is str and p['name'])
                supported = True
                key = (ecosystem,core.normalize_package_name(ecosystem,p['name']))
                for version, selected in indexes.get(key,{}).items():
                    if not affected_version(version, aff):
                        continue
                    record = {k:data[k] for k in ('id','modified','severity','aliases','database_specific') if k in data}
                    record['aliases'] = data.get('aliases', [])
                    record['affected'] = [aff]
                    selected.setdefault(data['id'],record)
                    require(len(selected) <= 5000)
        require(supported)


def prepare(files, coordinates, read=fetch):
    root = Path(os.environ['RUNNER_TEMP'])
    require(root.is_absolute() and root.resolve() == root and not root.is_relative_to(Path.cwd()))
    items = {name:coordinates(source) for name,source in files.items()}
    indexes = {}
    for packages in items.values():
        for p in packages:
            require(p.ecosystem in ('PyPI','npm'))
            release(p.version)
            indexes.setdefault((p.ecosystem,p.name),{}).setdefault(p.version,{})
    selected = {k[0] for k in indexes}
    now = int(time.time())
    evidence = dict(format='openaudit-cra-snapshot-v1',observed=now,manifests={})
    for kind in ['KEV',*sorted(selected)]:
        with tempfile.TemporaryFile(dir=root) as f:
            read(kind,f)
            if kind=='KEV':
                evidence['kev'] = strict(f.read())
            else:
                reduce_zip(f,kind,indexes)
    for name, packages in items.items():
        by = {p.purl:list(indexes[p.ecosystem,p.name][p.version].values()) for p in packages}
        evidence['manifests'][name] = dict(sha256=files[name].digest(),by_purl=by)
    return evidence


def hosted_scan(scanner):
    files, both = scanner.capture('cra')
    try:
        snapshot = scanner.load_snapshot()
    except FileNotFoundError:
        if not enabled(os.environ):
            raise
        snapshot = prepare(files, scanner.coordinates)
    return scanner.review(files, both, scanner.with_pins(snapshot))
