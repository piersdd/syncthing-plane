#!/usr/bin/env python3
"""Compare a registry slice with a local Syncthing daemon or a config capture.

Apply converges the local daemon to the registry slice.
"""
import argparse
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import platform
import re
import ssl
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

import registry_model as model


CONTROL = model.CONTROL
REMOTE_STATES = ('valid', 'notSharing', 'paused', 'unknown')  # the remoteState values a refusal may print; any other daemon text is not printed
DEVICE_ID = re.compile(r'[A-Z2-7]{7}(?:-[A-Z2-7]{7}){7}')
FLAGS = ('syncXattrs', 'sendXattrs', 'syncOwnership', 'sendOwnership', 'caseSensitiveFS')
GO_INT64_MAX = model.GO_INT64_MAX
SECONDS_PER_DAY = model.SECONDS_PER_DAY
RETENTION_MAX = model.RETENTION_MAX
retention_number = model.retention_number


class ConvergeError(Exception):
    pass


class Parser(argparse.ArgumentParser):
    def error(self, message):
        if model.unprintable(message):
            message = 'the error message holds a control character; refused'
        self.exit(3, f'syncthing-converge: error: {message}\n')


def check_path_tilde(path):
    if path.startswith('~') and path != '~' and not path.startswith('~/'):
        raise GuardRefusal('unsupported tilde prefix in Syncthing path (use ~ or ~/...)')


def expand_syncthing_path(path):
    check_path_tilde(path)
    return os.path.expanduser(path)


def desired_slice(reg, node, root):
    if root.startswith('//'):
        root = '/' + root.lstrip('/')
    folders = {}
    names = {node}
    for fid, view in model.node_view(reg, node).items():
        try:
            policy = model.folder_policy(reg, fid, node, check_path_tilde)
        except model.SliceError as e:
            raise ConvergeError(str(e)) from None
        path = os.path.normpath(os.path.join(root, view['path']))
        if path == root or os.path.commonpath([root, path]) != root:
            raise ConvergeError(f'folder {json.dumps(fid)}: path is not inside the sync root')
        folders[fid] = {**view, 'path': path, **policy}
        names.update(view['peers'])
    return folders, {name: reg['devices'][name] for name in names}


def config_path(explicit):
    if explicit: return explicit
    for key in ('STCONFDIR', 'STHOMEDIR'):
        if os.environ.get(key): return os.path.join(os.environ[key], 'config.xml')
    system = platform.system()
    if system == 'Darwin': return os.path.expanduser('~/Library/Application Support/Syncthing/config.xml')
    if system == 'Linux':
        candidates = []
        if os.environ.get('XDG_CONFIG_HOME'): candidates.append(os.path.join(os.environ['XDG_CONFIG_HOME'], 'syncthing/config.xml'))
        candidates.append(os.path.expanduser('~/.config/syncthing/config.xml'))
        for path in candidates:
            if os.path.exists(path): return path
        state = os.environ.get('XDG_STATE_HOME', '')
        return os.path.join(state if os.path.isabs(state) else os.path.expanduser('~/.local/state'), 'syncthing/config.xml')
    raise ConvergeError(f'unsupported OS family {system}; pass --config')


def connection(path, args=None):
    gui = ET.parse(path).getroot().find('gui')
    if gui is None: raise ConvergeError('config has no GUI API key')
    key = gui.findtext('apikey') or ''
    if not key: raise ConvergeError('config has no GUI API key')
    if not re.fullmatch(r'[A-Za-z0-9._~+/=\-]{16,256}', key):
        raise ConvergeError('config GUI API key has an unexpected form')
    if args is not None: args.api_key = key
    addr = gui.findtext('address') or ''
    if CONTROL.search(addr): raise ConvergeError('config GUI address holds a control character')
    tls = gui.get('tls', '').lower() == 'true' or addr.startswith('https://')
    hostport = addr.removeprefix('http://').removeprefix('https://')
    host, sep, port = hostport.rpartition(':')
    host = host.strip('[]')
    try: loopback = host == 'localhost' or ipaddress.ip_address(host).is_loopback
    except ValueError: loopback = False
    if not loopback: raise ConvergeError(f'daemon address {addr} is not loopback; refused')
    if not sep or not port.isdigit() or not 1 <= int(port) <= 65535: raise ConvergeError('invalid daemon port')
    display = f'[{host}]' if ':' in host else host
    context = ssl.create_default_context() if tls else None
    if context:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return f'{"https" if tls else "http"}://{display}:{port}', key, context, f'{host}:{port}'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def get(base, key, context, path, timeout):
    return call(base, key, context, 'GET', path, timeout)


DEV = DEVICE_ID.pattern
QID = r'[A-Za-z0-9._~%-]+'
SEG = r'(?!\.\.?$)' + QID
ALLOWLIST = tuple((method, re.compile(path)) for method, path in (
    ('GET', '/rest/noauth/health'),
    ('GET', '/rest/system/status'),
    ('GET', '/rest/config/options'),
    ('PATCH', '/rest/config/options'),
    ('GET', '/rest/config/devices'),
    ('GET', '/rest/config/devices/' + DEV),
    ('PUT', '/rest/config/devices/' + DEV),
    ('PATCH', '/rest/config/devices/' + DEV),
    ('DELETE', '/rest/config/devices/' + DEV),
    ('GET', '/rest/config/folders'),
    ('GET', '/rest/config/folders/' + SEG),
    ('PUT', '/rest/config/folders/' + SEG),
    ('PATCH', '/rest/config/folders/' + SEG),
    ('DELETE', '/rest/config/folders/' + SEG),
    ('GET', r'/rest/db/ignores\?folder=' + QID),
    ('POST', r'/rest/db/ignores\?folder=' + QID),
    ('GET', r'/rest/db/status\?folder=' + QID),
    ('GET', r'/rest/db/localchanged\?page=1&perpage=1&folder=' + QID),
    ('GET', r'/rest/db/completion\?folder=' + QID),
    ('GET', r'/rest/db/completion\?folder=' + QID + '&device=' + DEV),
    ('GET', '/rest/system/connections'),
))
FORBIDDEN_KEYS = {'gui', 'ldap', 'apikey', 'password', 'user'}  # compared under case folding


class StatusError(ConvergeError):
    def __init__(self, method, path, code):
        self.code = code
        message = 'daemon rejected the API key' if code in (401, 403) else f'{method} {path} returned {code}'
        super().__init__(message)


class GuardRefusal(ConvergeError):
    pass


class ReadBackMismatch(ConvergeError):
    pass


def body_keys(body):
    if isinstance(body, dict):
        for key, value in body.items():
            yield key
            yield from body_keys(value)
    elif isinstance(body, (list, tuple)):
        for value in body:
            yield from body_keys(value)


def check_request(method, path, body):
    # The daemon decodes an escape before it routes: %2F adds a segment and %2E%2E is a parent step.
    route = path.partition('?')[0]
    decoded = urllib.parse.unquote(route).split('/')
    if (not any(method == verb and pattern.fullmatch(path) for verb, pattern in ALLOWLIST)
            or len(decoded) != route.count('/') + 1 or '.' in decoded or '..' in decoded):
        raise ConvergeError(f'request {method} {path} is not in the allowlist; refused')
    for name in body_keys(body):
        # The daemon matches a JSON key to a config field under Unicode case folding: a long s matches s.
        if str(name).casefold() in FORBIDDEN_KEYS:
            raise ConvergeError(f'request body for {method} {path} holds the key {name}; refused')


def call(base, key, context, method, path, timeout, body=None):
    check_request(method, path, body)
    headers = {'X-API-Key': key} if key is not None else {}
    payload = None
    if body is not None:
        headers['Content-Type'] = 'application/json'
        payload = json.dumps(body).encode()
    request = urllib.request.Request(base + path, data=payload, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context))
        with opener.open(request, timeout=timeout) as response:
            if response.status != 200: raise StatusError(method, path, response.status)
            return response.read()
    except urllib.error.HTTPError as e:
        raise StatusError(method, path, e.code) from None
    except http.client.HTTPException:
        raise ConvergeError(f'{method} {path}: the daemon answer is not valid HTTP') from None


def retry_new_folder(send):
    deadline = time.monotonic() + 30
    timeout = 10
    while True:
        try:
            return send(timeout)
        except (OSError, StatusError) as e:
            if isinstance(e, StatusError) and e.code != 404 and e.code < 500:
                raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.5, remaining))
            timeout = min(10, deadline - time.monotonic())
            if timeout <= 0:
                raise


def registry_peer_labels(reg):
    labels = {row['id']: row['name'] for row in reg['retired']['devices']}
    labels.update({row['id']: name for name, row in reg['devices'].items()})
    return labels


def manual_peer_lines(reg, live_devices, live_folders):
    known = registry_peer_labels(reg)
    lines = []
    for device in sorted(live_devices, key=lambda row: row['deviceID']):
        device_id = device['deviceID']
        if device_id in known:
            continue
        shares = sorted(folder['id'] for folder in live_folders
                        if any(member['deviceID'] == device_id for member in folder.get('devices', [])))
        name = device.get('name') or '(unnamed)'
        lines.append(f'by hand: device {name} {device_id} kept for manual review (current shares: {", ".join(shares) or "none"})')
    return lines


def removable_folder_ids(folders, live_folders, known_ids):
    # Removing a folder also removes every membership in it.
    return sorted(fid for fid in live_folders.keys() - folders.keys()
                  if all(member['deviceID'] in known_ids for member in live_folders[fid].get('devices', [])))


def manual_pause_lines(devices, live_devices, owned=()):
    names = {row['id']: name for name, row in devices.items()}
    return [f'by hand: device {names[row["deviceID"]]} {row["deviceID"]} remains paused'
            for row in sorted(live_devices, key=lambda row: row['deviceID'])
            if row['deviceID'] in names and row['deviceID'] not in owned and row.get('paused') is True]


def wanted_version(row, live):
    old = live.get('versioning') or {}
    kind = row['version']
    # Unspecified parameters of the same versioner survive; another versioner
    # has its own parameter vocabulary and starts with its registry parameters.
    params = dict(old.get('params') or {}) if old.get('type', '') == kind else {}
    params.update(row['params'])
    version = {**old, 'type': kind, 'params': params}
    legacy_path = (old.get('params') or {}).get('versionsPath')
    if old.get('type', '') != kind and legacy_path and not old.get('fsPath'):
        version['fsPath'] = legacy_path
    if 'versionsPath' in row['params']:
        version['fsPath'] = row['params']['versionsPath']
    return {**version, **row.get('store', {})}


def version_changed(row, live):
    old = live.get('versioning') or {}
    normalized = {**old, 'type': old.get('type', ''), 'params': old.get('params') or {}}
    return wanted_version(row, live) != normalized


def version_store_in_use(folder_path, version):
    if version.get('fsType', 'basic') not in ('', 'basic'):
        return True  # Local directory inspection cannot establish absence.
    location = version.get('fsPath') or (version.get('params') or {}).get('versionsPath') or '.stversions'
    if not isinstance(location, str):
        raise GuardRefusal('invalid versions path; refused')
    path = os.path.join(folder_path, expand_syncthing_path(location))
    try:
        with os.scandir(path) as entries:
            return next(entries, None) is not None
    except FileNotFoundError:
        return os.path.lexists(path)  # A dangling symlink is indeterminate.
    except OSError:
        return True


def version_risk(row, live):
    if not version_changed(row, live):
        return None
    old = live.get('versioning') or {}
    new = wanted_version(row, live)
    kind = old.get('type', '')
    if kind != new['type']:
        if new['type'] == 'external':
            return 'external retention effect is indeterminate'
        if kind or version_store_in_use(row['path'], old) or version_store_in_use(row['path'], new):
            return 'type change with existing or indeterminate retention'
        return None
    if any(old.get(k) != new.get(k) for k in ('fsPath', 'fsType', 'cleanupIntervalS')):
        return 'version store or cleanup schedule changes'
    before, after = old.get('params') or {}, new['params']
    numeric = {'simple': {'keep', 'cleanoutDays'}, 'staggered': {'maxAge'}, 'trashcan': {'cleanoutDays'}}
    for key, value in after.items():
        if value == before.get(key):
            continue
        if key not in numeric.get(kind, set()):
            return 'retention effect is indeterminate'
        previous = retention_number(key, before.get(key))
        desired = retention_number(key, value)
        if previous is None or desired is None:
            return 'retention effect is indeterminate'
        # Zero age disables age-based cleanup. For counts, require review
        # whenever zero is involved rather than presuming its semantics.
        if (key == 'keep' and min(previous, desired) == 0
                or desired > 0 and (previous == 0 or desired < previous)):
            return 'retention decreases'
    return None


def read_ignore_file(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise GuardRefusal(f'cannot inspect ignore file {path}: {e.strerror}') from None
    with os.fdopen(fd, 'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise GuardRefusal(f'ignore path {path} is not a regular file')
        return stream.read()


def ignore_lines(raw, fid):
    try:
        text = (raw or b'').decode('utf-8')
    except UnicodeError:
        raise GuardRefusal(f'folder {fid}: ignore file is not UTF-8') from None
    return [line.removesuffix('\r') for line in text.removesuffix('\n').split('\n')] if text else []


def only_appends_exclusions(before, after):
    # First match wins. Removing/reordering any old line, or appending an
    # include, negation, or modifier we cannot interpret requires approval.
    return (after[:len(before)] == before and
            all(re.fullmatch(r'(?:\(\?i\))?[a-zA-Z0-9_./*? -]+', line) for line in after[len(before):]))


def recheck_ignore_backup(backups, fid):
    path, previous = backups[fid]
    if read_ignore_file(path) != previous:
        raise GuardRefusal(f'folder {fid}: ignore file changed since review; re-plan')


def prepare_ignore_backups(args, backups):
    state_dir = os.path.dirname(state_path(args.state_dir))
    directory = os.path.join(state_dir, 'ignore-backups')
    for fid, (_, previous) in sorted(backups.items()):
        recheck_ignore_backup(backups, fid)
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        mode = os.lstat(directory)
        if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
            raise GuardRefusal('ignore backup directory must be private and owned by the current user')
        digest = hashlib.sha256(previous).hexdigest() if previous is not None else 'absent'
        name = f'{args.node}.{fid}.{digest}'
        fd, tmp = tempfile.mkstemp(dir=directory, prefix='.pending-')
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(previous or b'')
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, os.path.join(directory, name))
            directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)


def policy_review(args, folders, live_folders, ignores):
    guarded, backups = [], {}
    for fid, row in sorted(folders.items()):
        live = live_folders.get(fid, {})
        reason = version_risk(row, live)
        if reason:
            guarded.append({'kind': 'versioning', 'folder': fid, 'path': row['path'],
                            'reason': reason, 'before': live.get('versioning') or {},
                            'after': wanted_version(row, live)})
        if row['type'] == 'receiveencrypted':
            continue
        path = os.path.join(row['path'], '.stignore')
        desired = row['ignores']
        observed = ignores.get(fid)
        if fid in live_folders and observed == desired:
            continue
        raw = read_ignore_file(path)
        disk_lines = ignore_lines(raw, fid)
        if observed is None:
            ignores[fid] = observed = disk_lines
        if observed == desired:
            continue
        if raw is None and observed:
            raise GuardRefusal(f'folder {fid}: live ignores exist but their file cannot be backed up')
        backups[fid] = (path, raw)
        if not (only_appends_exclusions(disk_lines, desired) and only_appends_exclusions(observed, desired)):
            guarded.append({'kind': 'ignores', 'folder': fid, 'path': path,
                            'diskBefore': disk_lines, 'before': observed, 'after': desired,
                            'previousSha256': hashlib.sha256(raw).hexdigest() if raw is not None else None})
    if backups:
        backup_dir = os.path.realpath(os.path.join(os.path.dirname(state_path(args.state_dir)), 'ignore-backups'))
        roots = [row['path'] for row in folders.values()] + [row['path'] for row in live_folders.values() if row.get('path')]
        for root in roots:
            folder_root = os.path.realpath(expand_syncthing_path(root))
            if os.path.commonpath([backup_dir, folder_root]) == folder_root:
                raise GuardRefusal('ignore backup directory overlaps a synced folder')
    return guarded, backups


def sends_ignores(row):
    """True when apply manages the ignores of this slice row. render_diff
    prints an ignores change and folder_actions sends one on this test alone."""
    return row['type'] != 'receiveencrypted'


def share_ignore_conflicts(folders, devices, live_folders, ignores, unpaused):
    # SetIgnores schedules a scan. Its GET read-back alone cannot establish
    # that the old index is safe to announce to a newly attached peer.
    conflicts = []
    for fid in sorted(folders.keys() & live_folders.keys()):
        live = live_folders[fid]
        row = folders[fid]
        if live.get('paused') is True or row['type'] == 'receiveencrypted' or row['ignores'] == ignores.get(fid, []):
            continue
        existing = {entry['deviceID'] for entry in live.get('devices', [])}
        if existing.intersection(unpaused) or any(devices[name]['id'] not in existing for name in row['peers']):
            conflicts.append(fid)
    return conflicts


def render_diff(reg, node, folders, devices, options, live_devices, live_folders, ignores, *, capture=False):
    lines, owed = [], set()
    removals = 0
    by_id = {row['deviceID']: row for row in live_devices}
    known_ids = registry_peer_labels(reg)
    registry_ids = {row['id']: name for name, row in reg['devices'].items()}
    wanted_ids = {row['id'] for row in devices.values()}
    self_id = reg['devices'][node]['id']
    def hand(name, text):
        if name in reg['devices'] and reg['devices'][name]['managed'] in ('truenas', 'manual'):
            owed.add((name, text))
    def remove_members(fid, ids):
        nonlocal removals
        labels = [(registry_ids.get(i) or by_id.get(i, {}).get('name') or i, i) for i in ids]
        for label, device_id in sorted(labels):
            member = f'{label} {device_id}' if capture else label
            lines.append(f'~folder {fid} -member {member}')
            removals += 1
            hand(registry_ids.get(device_id), f'stop sharing folder {fid} with {node}')
    def val(value): return json.dumps(value, sort_keys=True)
    def equal(a, b): return val(a) == val(b)
    for key, value in sorted(reg['options'].items()):
        if key not in options or not equal(options[key], value):
            lines.append(f'~option {key}: {val(options[key]) if key in options else "<absent>"} -> {val(value)}')
    for name, row in sorted(devices.items()):
        live = by_id.get(row['id'])
        if live is None:
            lines.append(f'+device {name} {row["id"]} addresses {",".join(row["addresses"])}')
            hand(name, f'add device {node} {self_id} addresses {",".join(reg["devices"][node]["addresses"])}')
        else:
            if live.get('name') != name: lines.append(f'~device {name} name: {val(live.get("name"))} -> {val(name)}')
            if name != node and live.get('addresses') != row['addresses']:
                lines.append(f'~device {name} addresses: {val(live.get("addresses"))} -> {val(row["addresses"])}')
    for live in sorted((d for d in live_devices if d['deviceID'] in known_ids and d['deviceID'] not in wanted_ids), key=lambda d: (d.get('name') or '', d['deviceID'])):
        lines.append(f'-device {live.get("name") or "(unnamed)"} {live["deviceID"]}')
        removals += 1
        hand(registry_ids.get(live['deviceID']), f'remove device {node}')
    live_by_folder = {row['id']: row for row in live_folders}
    for fid, row in sorted(folders.items()):
        live = live_by_folder.get(fid)
        if live is None:
            lines.append(f'+folder {fid} ({row["type"]}) at {row["path"]} members {",".join(sorted(row["peers"]))} ignores {row["ignore_name"]} versioning {row["policy"]}')
            if not capture and fid in ignores:
                lines.extend(f'~folder {fid} existing ignore: {val(line)}' for line in ignores[fid])
            for name in row['peers']: hand(name, f'share folder {fid} with {node}')
            continue
        if live.get('type') != row['type']: lines.append(f'~folder {fid} type: {live.get("type")} -> {row["type"]}')
        path = os.path.normpath(expand_syncthing_path(live.get('path', '')))
        if path != row['path']: lines.append(f'~folder {fid} path: {path} -> {row["path"]}')
        members = {d['deviceID'] for d in live.get('devices', [])}
        peer_ids = {reg['devices'][name]['id'] for name in row['peers']}
        for name in sorted(n for n in row['peers'] if reg['devices'][n]['id'] not in members):
            lines.append(f'~folder {fid} +member {name}')
            hand(name, f'share folder {fid} with {node}')
        remove_members(fid, (members & known_ids.keys()) - peer_ids - {self_id})
        if sends_ignores(row):
            old = ignores.get(fid) or []
            if old != row['ignores']:
                lines.append(f'~folder {fid} ignores: {len(old)} lines -> set {row["ignore_name"]} ({len(row["ignores"])} lines)')
                lines.extend(f'~folder {fid} +ignore {x}' for x in row['ignores'] if x not in old)
                lines.extend(f'~folder {fid} -ignore {x}' for x in old if x not in row['ignores'])
        version = live.get('versioning') or {}
        params = version.get('params') or {}
        def summary(kind, values):
            def value(k): return values[k] if k in values else '<absent>'
            return 'none' if not kind else kind + ''.join(f' {k}={value(k)}' for k in sorted(row['params']))
        if version_changed(row, live):
            wanted = row['policy'] if not row['version'] else f'{row["policy"]} {summary(row["version"], row["params"])}'
            lines.append(f'~folder {fid} versioning: {summary(version.get("type", ""), params)} -> {wanted}')
            for field, value in sorted(row.get('store', {}).items()):
                if value != version.get(field):
                    lines.append(f'~folder {fid} versioning {field}: {val(version.get(field))} -> {val(value)}')
        for flag in FLAGS:
            if live.get(flag) is not False: lines.append(f'~folder {fid} {flag}: {val(live.get(flag))} -> false')
    for fid in removable_folder_ids(folders, live_by_folder, known_ids):
        live = live_by_folder[fid]
        if capture:
            remove_members(fid, {member['deviceID'] for member in live.get('devices', [])} - {self_id})
        lines.append(f'-folder {fid} at {live.get("path", "")}')
        removals += 1
    return lines, removals, owed


def shape_error(path):
    raise ConvergeError(f'daemon answer to GET {path} has an unexpected shape')


def daemon_text(value, path):
    if not isinstance(value, str): shape_error(path)
    if model.unprintable(value): raise ConvergeError(f'daemon answer to GET {path} holds a control character')
    return value


def check_status(status, key, reg, node):
    my_id = status.get('myID')
    if not isinstance(my_id, str): shape_error('/rest/system/status')
    if not DEVICE_ID.fullmatch(my_id) or my_id == key or my_id.replace('-', '') == key.replace('-', '').upper():
        raise ConvergeError('daemon device ID has an unexpected form')
    if my_id != reg['devices'][node]['id']:
        raise ConvergeError(f'daemon device ID {my_id} is not the registry ID of {node}')


def check_options(options, wanted):
    path = '/rest/config/options'
    for name in wanted:
        if name not in options: continue
        value = options[name]
        for item in (value if isinstance(value, list) else [value]):
            if isinstance(item, str): daemon_text(item, path)
            elif item is not None and not isinstance(item, (bool, int, float)): shape_error(path)


def check_answers(live_devices, live_folders):
    path = '/rest/config/devices'
    for device in live_devices:
        if not isinstance(device, dict): shape_error(path)
        if not isinstance(device.get('deviceID'), str) or not DEVICE_ID.fullmatch(device['deviceID']): shape_error(path)
        if device.get('name') is not None: daemon_text(device['name'], path)
        if device.get('addresses') is not None:
            if not isinstance(device['addresses'], list): shape_error(path)
            for address in device['addresses']: daemon_text(address, path)
    if len({row['deviceID'] for row in live_devices}) != len(live_devices): shape_error(path)
    path = '/rest/config/folders'
    for folder in live_folders:
        if not isinstance(folder, dict): shape_error(path)
        daemon_text(folder.get('id'), path)
        for field in ('label', 'type', 'path'):
            if field in folder: daemon_text(folder[field], path)
        if not isinstance(folder.get('type'), str): shape_error(path)
        members = folder.get('devices')
        if not isinstance(members, list): shape_error(path)
        for member in members:
            if not isinstance(member, dict) or not isinstance(member.get('deviceID'), str) or not DEVICE_ID.fullmatch(member['deviceID']):
                shape_error(path)
        if len({member['deviceID'] for member in members}) != len(members): shape_error(path)
        version = folder.get('versioning')
        if version is not None:
            if not isinstance(version, dict): shape_error(path)
            if version.get('type') is not None: daemon_text(version['type'], path)
            for field in ('fsType', 'fsPath'):
                if field in version: daemon_text(version[field], path)
            if 'cleanupIntervalS' in version and (type(version['cleanupIntervalS']) is not int or version['cleanupIntervalS'] < 0):
                shape_error(path)
            params = version.get('params')
            if params is not None:
                if not isinstance(params, dict): shape_error(path)
                for name, value in params.items():
                    daemon_text(name, path)
                    daemon_text(value, path)
            check_path_tilde(version.get('fsPath', ''))
            check_path_tilde((params or {}).get('versionsPath', ''))
        for flag in FLAGS:
            if folder.get(flag) is not None and not isinstance(folder[flag], bool): shape_error(path)
    if len({row['id'] for row in live_folders}) != len(live_folders): shape_error(path)


def check_ignores(data, path, fid):
    ignore = data.get('ignore')
    if ignore is not None:
        if not isinstance(ignore, list): shape_error(path)
        for line in ignore: daemon_text(line, path)
    error = data.get('error')
    if error is not None and not isinstance(error, str): shape_error(path)
    if error: raise ConvergeError(f'the daemon returned an error for the ignores of folder {fid}')
    if 'ignore' not in data: shape_error(path)
    return ignore or []


def guard_plan_line(line, key):
    if model.unprintable(line):
        raise ConvergeError('a plan line holds a control character; refused')
    if key is not None and key in line:
        raise ConvergeError('a plan line holds the API key; refused')


def guard_apply_line(line, key):
    if model.unprintable(line):
        raise ConvergeError('an apply line holds a control character; refused')
    if key in line:
        raise ConvergeError('an apply line holds the API key; refused')


def wait_for_daemon(base, context, address, wait, key=None, guard=guard_apply_line):
    deadline = time.monotonic() + wait
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            warning = f'syncthing-converge: warning: no answer from the Syncthing daemon at {address} within {wait}s'
            if key is not None:
                guard(warning, key)
            print(warning, file=sys.stderr)
            return False
        try:
            get(base, None, context, '/rest/noauth/health', min(2, remaining))
            return True
        except (OSError, urllib.error.URLError, http.client.HTTPException, ConvergeError):
            time.sleep(min(0.5, max(0, deadline - time.monotonic())))


def read_daemon(base, key, context, reg, node, folders, added=()):
    def read(path, expected, retry=False):
        if retry:
            body = retry_new_folder(lambda timeout: get(base, key, context, path, timeout))
        else:
            body = get(base, key, context, path, 10)
        try: data = json.loads(body)
        except RecursionError: raise ConvergeError(f'daemon answer to GET {path} is nested too deeply') from None
        except ValueError: raise ConvergeError(f'daemon answer to GET {path} is not JSON') from None
        if not isinstance(data, expected): shape_error(path)
        return data
    status = read('/rest/system/status', dict)
    check_status(status, key, reg, node)
    options = read('/rest/config/options', dict)
    check_options(options, reg['options'])
    live_devices = read('/rest/config/devices', list)
    live_folders = read('/rest/config/folders', list)
    check_answers(live_devices, live_folders)
    ignores = {}
    for live in live_folders:
        fid = live['id']
        if fid in folders and live.get('type') != 'receiveencrypted':
            path = '/rest/db/ignores?folder=' + urllib.parse.quote(fid, safe='')
            ignores[fid] = check_ignores(read(path, dict, fid in added), path, fid)
    return options, live_devices, live_folders, ignores


ABSENT = object()


def capture_error(field, value, reason, context=''):
    if value is ABSENT:
        shown = '<absent>'
    elif isinstance(value, dict):
        shown = 'object'
    elif isinstance(value, list):
        shown = 'array'
    else:
        shown = json.dumps(value)
    raise ConvergeError(f'capture {field}{context}: {reason} (got {shown})')


def capture_device_id(row, field, seen, context=''):
    if not isinstance(row, dict):
        capture_error(field, row, 'expected a device object', context)
    device_id = row.get('deviceID', ABSENT)
    field += '.deviceID'
    if not isinstance(device_id, str) or not DEVICE_ID.fullmatch(device_id) or not model.device_id_ok(device_id):
        capture_error(field, device_id, 'invalid device ID', context)
    if device_id in seen:
        capture_error(field, device_id, 'duplicate device ID', context)
    seen.add(device_id)


def check_capture_identities(live_devices, live_folders, node, self_id):
    device_ids = set()
    for i, row in enumerate(live_devices):
        capture_device_id(row, f'devices[{i}]', device_ids)
    folder_ids = set()
    for i, row in enumerate(live_folders):
        field = f'folders[{i}]'
        if not isinstance(row, dict):
            capture_error(field, row, 'expected a folder object')
        fid = row.get('id', ABSENT)
        if not isinstance(fid, str) or not fid or model.unprintable(fid):
            capture_error(field + '.id', fid, 'invalid folder ID')
        if fid in folder_ids:
            capture_error(field + '.id', fid, 'duplicate folder ID')
        folder_ids.add(fid)
        context = f' (folder {json.dumps(fid)})'
        member_field = field + '.devices'
        members = row.get('devices', ABSENT)
        if members is not ABSENT and not isinstance(members, list):
            capture_error(member_field, members, 'expected a member array', context)
        member_ids = set()
        for j, member in enumerate([] if members is ABSENT else members):
            capture_device_id(member, f'{member_field}[{j}]', member_ids, context)
        if self_id not in member_ids:
            reason = f'missing self for node {json.dumps(node)}, expected {json.dumps(self_id)}'
            capture_error(member_field, members, reason, context)


def read_capture(path, reg, node, folders):
    try:
        data = model.read_unique_json(path)
    except (OSError, ValueError) as e:
        raise ConvergeError(f'cannot read capture {json.dumps(path)}: {e}') from None
    if not isinstance(data, dict):
        capture_error('$', data, 'expected a config object')
    for field, kind, label in (('options', dict, 'an options object'),
                               ('devices', list, 'a device array'), ('folders', list, 'a folder array')):
        value = data.get(field, ABSENT)
        if not isinstance(value, kind):
            capture_error(field, value, f'expected {label}')
    options, live_devices, live_folders = data['options'], data['devices'], data['folders']
    check_capture_identities(live_devices, live_folders, node, reg['devices'][node]['id'])
    check_options(options, reg['options'])
    check_answers(live_devices, live_folders)
    ignores = {live['id']: [] for live in live_folders
               if live['id'] in folders and live['type'] != 'receiveencrypted'}
    return options, live_devices, live_folders, ignores


def cmd_plan(args, reg):
    if args.config_json is None:
        return cmd_live(args, reg, planning=True)
    if args.node not in reg['devices']: raise ConvergeError(f'node {args.node} is not in the registry {args.registry}')
    root = os.path.abspath(os.path.expanduser(args.sync_root))
    folders, devices = desired_slice(reg, args.node, root)
    answers = read_capture(args.config_json, reg, args.node, folders)
    try:
        lines, removals, owed = render_diff(reg, args.node, folders, devices, *answers, capture=True)
    except (KeyError, TypeError, AttributeError) as e:
        raise ConvergeError(f'daemon answers have an unexpected shape ({type(e).__name__})') from None
    out = [f'plan: node {args.node}  serial {reg["serial"]}']
    out.extend(manual_peer_lines(reg, answers[1], answers[2]))
    out.extend(manual_pause_lines(devices, answers[1]))
    if lines:
        out.extend(lines)
        if owed:
            out.append('by hand:')
            out.extend(f'  {name} ({reg["devices"][name]["managed"]}): {text}' for name, text in sorted(owed))
        out.append(f'drift: {len(lines)} changes, {removals} removals')
    else:
        out.append('no change')
    print_plan(out, None)
    return 2 if lines else 0


def print_plan(out, key):
    for line in out:
        guard_plan_line(line, key)
    try:
        print('\n'.join(out), flush=True)
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        raise ConvergeError('stdout is closed; the plan was not written') from None


def state_path(explicit):
    if explicit == '':
        raise ConvergeError('--state-dir is empty; refused')
    if explicit is None:
        xdg = os.environ.get('XDG_STATE_HOME', '')
        explicit = os.path.join(xdg if os.path.isabs(xdg) else '~/.local/state', 'syncthing-converge')
    return os.path.join(os.path.abspath(os.path.expanduser(explicit)), 'state.json')


def state_records(records, serial, member=False):
    keys = {'folder', 'id', 'serial'} if member else {'id', 'serial'}
    if not isinstance(records, list):
        raise ValueError
    result = {}
    for row in records:
        if not isinstance(row, dict) or row.keys() != keys:
            raise ValueError
        device_id, recorded = row['id'], row['serial']
        if not isinstance(device_id, str) or not DEVICE_ID.fullmatch(device_id):
            raise ValueError
        if type(recorded) is not int or not 0 <= recorded <= serial:
            raise ValueError
        index = device_id
        if member:
            fid = row['folder']
            if not isinstance(fid, str) or not re.fullmatch(r'[a-z0-9][a-z0-9._-]*', fid):
                raise ValueError
            index = (fid, device_id)
        if index in result:
            raise ValueError
        result[index] = recorded
    if list(result) != sorted(result):
        raise ValueError
    return result


def read_state(path, node, serial):
    def unique_keys(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError
        return obj

    try:
        try:
            os.lstat(path)
        except FileNotFoundError:
            return None, {}, {}, set()
        if os.path.islink(path) or not os.path.isfile(path):
            raise ValueError
        with open(path, encoding='utf-8') as f:
            doc = json.load(f, object_pairs_hook=unique_keys)
        if not isinstance(doc, dict) or type(doc.get('schema')) is not int or doc['schema'] not in (1, 2):
            raise ValueError
        fields = {'schema', 'node', 'serial', 'pausedDevices', 'memberMarkers'}
        if doc['schema'] == 2:
            fields.add('ownedPauses')
        if doc.keys() != fields:
            raise ValueError
        stored, state_node = doc['serial'], doc['node']
        if type(stored) is not int or stored < 0:
            raise ValueError
        if not isinstance(state_node, str) or not re.fullmatch(r'[a-z0-9][a-z0-9-]*', state_node):
            raise ValueError
        paused = state_records(doc['pausedDevices'], stored)
        markers = state_records(doc['memberMarkers'], stored, member=True)
        owned = doc.get('ownedPauses', [])
        if (not isinstance(owned, list)
                or any(not isinstance(device_id, str) or not DEVICE_ID.fullmatch(device_id) for device_id in owned)
                or owned != sorted(set(owned))):
            raise ValueError
    except (OSError, ValueError, RecursionError):
        raise ConvergeError(f'state file {path} is malformed; refused') from None
    if state_node != node:
        raise ConvergeError(f'state file {path} is for node {state_node}, not {node}; refused')
    if serial < stored:
        raise GuardRefusal(f'registry serial {serial} is lower than the last applied serial {stored} in {path}; refused')
    return stored, paused, markers, set(owned)


def guard_state_dir(directory):
    try:
        mode = os.lstat(directory)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode.st_mode):
        raise GuardRefusal(f'state directory {directory} is a symbolic link; refused')
    if not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
        raise GuardRefusal(f'state directory {directory} must be private and owned by the current user; refused')


def write_state(path, node, serial, paused, markers, owned):
    doc = {
        'schema': 2, 'node': node, 'serial': serial, 'ownedPauses': sorted(owned),
        'pausedDevices': [{'id': device_id, 'serial': s} for device_id, s in sorted(paused.items())],
        'memberMarkers': [{'folder': fid, 'id': device_id, 'serial': s}
                          for (fid, device_id), s in sorted(markers.items())],
    }
    directory = os.path.dirname(path)
    guard_state_dir(directory)
    if not os.path.isdir(directory):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
    guard_state_dir(directory)  # another user can place the directory after the first check
    tmp = os.path.join(directory, f'.state.json.{os.getpid()}.tmp')
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(json.dumps(doc, indent=2, sort_keys=True) + '\n')
            f.flush()
            os.fchmod(f.fileno(), 0o600)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise


def surviving_records(node, folders, devices, live_devices, live_folders, old_paused, old_markers):
    wanted_ids = {row['id'] for row in devices.values()}
    self_id = devices[node]['id']
    paused = {device_id: recorded for device_id, recorded in old_paused.items()
              if device_id in live_devices and device_id not in wanted_ids}
    markers = {}
    for (fid, device_id), recorded in old_markers.items():
        live = live_folders.get(fid)
        if live is None or fid not in folders or device_id not in wanted_ids:
            continue
        if device_id == self_id or device_id in {devices[name]['id'] for name in folders[fid]['peers']}:
            continue
        if any(member['deviceID'] == device_id for member in live.get('devices', [])):
            markers[fid, device_id] = recorded
    return paused, markers


def guard_path_root(fid, path, root):
    resolved_root = os.path.realpath(root)
    if os.path.commonpath([os.path.realpath(path), resolved_root]) != resolved_root:
        raise GuardRefusal(f'folder {fid}: {path} resolves outside the sync root; review the path by hand')


def guard_new_folder(fid, path, *, report_ignores=False, allow_ignore_only=False):
    try:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return
        try:
            with os.scandir(fd) as entries:
                first = next(entries, None)
                if first is None or (allow_ignore_only and first.name == '.stignore' and next(entries, None) is None):
                    return
            try:
                mode = os.stat('.stfolder', dir_fd=fd, follow_symlinks=False).st_mode
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISREG(mode) or stat.S_ISDIR(mode):
                    return
        finally:
            os.close(fd)
    except OSError as e:
        raise GuardRefusal(f'folder {fid}: cannot inspect {path} for adoption ({e.strerror}); review the path by hand') from None
    reason = f'folder {fid}: non-empty path {path} has no valid .stfolder marker; review and adopt by hand'
    if report_ignores:
        raw = read_ignore_file(os.path.join(path, '.stignore'))
        if raw is not None:
            reason += ' (existing ignore lines: ' + json.dumps(ignore_lines(raw, fid)) + ')'
    raise GuardRefusal(reason)


def guard_folder_paths(folders, live_folders, root, planning):
    for fid, row in folders.items():
        guard_path_root(fid, row['path'], root)
    for fid in sorted(folders.keys() - live_folders.keys()):
        guard_new_folder(fid, folders[fid]['path'], report_ignores=planning)

    for fid in sorted(folders.keys() & live_folders.keys()):
        live_path = os.path.normpath(expand_syncthing_path(live_folders[fid].get('path', '')))
        want_path = folders[fid]['path']
        if live_path != want_path:
            raise GuardRefusal(f'folder {fid}: the daemon path {live_path} is not the registry path {want_path}; apply does not move a folder; refused')


def device_actions(node, devices, live_devices, labels, old_paused, serial, old_owned):
    puts, patches, removed = [], [], []
    paused, unpaused = {}, {}
    wanted_ids = {row['id'] for row in devices.values()}
    for name, row in sorted(devices.items()):
        device_id = row['id']
        live = live_devices.get(device_id)
        path = '/rest/config/devices/' + device_id
        if live is None:
            puts.append(('PUT', path, {'deviceID': device_id, 'name': name, 'addresses': row['addresses']}))
            continue
        changes = {}
        if live.get('name') != name:
            changes['name'] = name
        if name != node and live.get('addresses') != row['addresses']:
            changes['addresses'] = row['addresses']
        if device_id in old_owned and live.get('paused') is True:
            changes['paused'] = False
            unpaused[device_id] = (name, live.get('paused'))
        if changes:
            patches.append(('PATCH', path, changes))
    for device_id in sorted(live_devices.keys() - wanted_ids):
        live_paused = live_devices[device_id].get('paused')
        recorded = old_paused.get(device_id)
        if device_id not in labels:
            continue
        if live_paused is True and recorded is not None and recorded < serial:
            removed.append(device_id)
        else:
            paused[device_id] = serial
            if live_paused is not True:
                patches.append(('PATCH', '/rest/config/devices/' + device_id, {'paused': True}))
    return puts + patches, removed, paused, unpaused


def folder_actions(node, folders, devices, live_folders, ignores, paused, old_markers, serial, known_ids):
    puts, patches, posts = [], [], []
    markers, added = {}, set()
    self_id = devices[node]['id']
    wanted_ids = {row['id'] for row in devices.values()}
    for fid, row in sorted(folders.items()):
        qid = urllib.parse.quote(fid, safe='')
        path = '/rest/config/folders/' + qid
        live = live_folders.get(fid)
        peers = [devices[name]['id'] for name in sorted(row['peers'])]
        versioning = wanted_version(row, live or {})
        if live is None:
            added.add(fid)
            puts.append(('PUT', path, {
                'id': fid, 'label': fid, 'path': row['path'], 'type': row['type'],
                'devices': [{'deviceID': device_id} for device_id in [self_id, *peers]],
                'versioning': versioning, **dict.fromkeys(FLAGS, False),
            }))
        else:
            changes = {flag: False for flag in FLAGS if live.get(flag) is not False}
            if live.get('type') != row['type']:
                changes['type'] = row['type']
            if version_changed(row, live):
                changes['versioning'] = versioning
            members = live.get('devices', [])
            present = {member['deviceID'] for member in members}
            kept = []
            for member in members:
                device_id = member['deviceID']
                if device_id not in known_ids or device_id == self_id or device_id in peers or device_id in paused:
                    kept.append(member)
                elif device_id in wanted_ids:
                    recorded = old_markers.get((fid, device_id))
                    if recorded is not None and recorded < serial:
                        continue  # step 2: the member is dropped
                    kept.append(member)
                    markers[fid, device_id] = serial
            kept.extend({'deviceID': device_id} for device_id in peers if device_id not in present)
            if kept != members:
                changes['devices'] = kept
            if changes:
                if 'versioning' in changes:
                    # PATCH merges parameter maps, leaving old versioner keys behind.
                    patches.append(('PUT', path, {**live, **changes}))
                else:
                    patches.append(('PATCH', path, changes))
        if sends_ignores(row) and ignores.get(fid, []) != row['ignores']:
            posts.append(('POST', '/rest/db/ignores?folder=' + qid, {'ignore': row['ignores']}))
    activations = []
    for _, path, body in puts:
        if body['type'] != 'receiveencrypted':
            # An interrupted registration stays paused so the node cannot
            # announce files using the previous (or absent) ignore rules.
            body['paused'] = True
            activations.append(('PATCH', path, {'paused': False}))
    return puts + patches + posts + activations, markers, added


def daemon_json(base, key, context, path, expected=dict):
    body = get(base, key, context, path, 10)
    try:
        answer = json.loads(body)
    except (ValueError, RecursionError):
        shape_error(path)
    if not isinstance(answer, expected):
        shape_error(path)
    return answer


def guard_device_snapshot(base, key, context, endpoint, reviewed, expected_pause):
    try:
        current = daemon_json(base, key, context, endpoint)
    except StatusError as e:
        if e.code != 404:
            raise
        current = None
    if current is not None:
        check_answers([current], [])
    if current != reviewed or current.get('paused') is not expected_pause:
        raise GuardRefusal(f'device {reviewed["deviceID"]}: config or pause changed since review; re-plan')


def guard_promotions(base, key, context, reg, node, folders, live_folders):
    for fid in sorted(folders.keys() & live_folders.keys()):
        if folders[fid]['type'] == 'sendreceive' and live_folders[fid]['type'] != 'sendreceive':
            guard_promotion(base, key, context, reg, node, fid, live_folders[fid])


def guard_promotion(base, key, context, reg, node, fid, live):
    qid = urllib.parse.quote(fid, safe='')
    path = '/rest/db/completion?folder=' + qid
    answer = daemon_json(base, key, context, path)
    completion = answer.get('completion')
    need_bytes = answer.get('needBytes')
    need_deletes = answer.get('needDeletes')
    if (type(completion) not in (int, float) or not 0 <= completion <= 100
            or type(need_bytes) is not int or need_bytes < 0
            or type(need_deletes) is not int or need_deletes < 0):
        shape_error(path)
    if completion != 100 or need_bytes or need_deletes:
        raise GuardRefusal(f'folder {fid}: this node is at {completion:.2f}% for the folder ({need_bytes} bytes and {need_deletes} deletes needed); promotion to sendreceive refused')
    peers = sorted(name for name, kind in model.resolve_members(reg, fid).items()
                   if kind == 'sendreceive' and name != node)
    if not peers:
        raise GuardRefusal(f'folder {fid}: the registry lists no other sendreceive member, so no peer can confirm the data; promotion to sendreceive refused')
    connections = daemon_json(base, key, context, '/rest/system/connections').get('connections')
    if not isinstance(connections, dict):
        shape_error('/rest/system/connections')
    connected = []
    for name in peers:
        row = connections.get(reg['devices'][name]['id'])
        if row is None:
            continue
        if not isinstance(row, dict) or type(row.get('connected')) is not bool:
            shape_error('/rest/system/connections')
        if row['connected']:
            connected.append(name)
    if not connected:
        raise GuardRefusal(f'folder {fid}: no sendreceive peer is connected ({", ".join(peers)}); promotion to sendreceive refused')
    held = []
    for name in connected:
        path = '/rest/db/completion?folder=' + qid + '&device=' + reg['devices'][name]['id']
        answer = daemon_json(base, key, context, path)
        state, sequence = answer.get('remoteState'), answer.get('sequence')
        if type(state) is not str or type(sequence) is not int or sequence < 0:
            shape_error(path)
        if state == 'valid' and sequence > 0:
            break
        held.append((name, state if state in REMOTE_STATES else 'unrecognised state', sequence))
    else:
        named = ', '.join(f'{name}: {state}, sequence {sequence}' for name, state, sequence in held)
        message = f'folder {fid}: no connected sendreceive peer has sent its index for the folder ({named}); promotion to sendreceive refused'
        if any(state == 'valid' for _, state, _ in held):
            message += '; a peer whose copy of the folder has never held a file sends no index, so add a file on a sendreceive peer, wait for this node to receive it, then re-run apply'
        raise GuardRefusal(message)

    if live['type'] == 'receiveonly':
        if live.get('paused') is not False:
            raise GuardRefusal(f'folder {fid}: paused or indeterminate receive-only folder; promotion refused')
        try:
            status = daemon_json(base, key, context, '/rest/db/status?folder=' + qid)
        except (ConvergeError, OSError, http.client.HTTPException):
            raise GuardRefusal(f'folder {fid}: cannot establish receive-only change counts; promotion refused') from None
        dirty = []
        for field in ('receiveOnlyChangedFiles', 'receiveOnlyChangedDirectories',
                      'receiveOnlyChangedSymlinks', 'receiveOnlyChangedDeletes'):
            count = status.get(field)
            if type(count) is not int or count < 0:
                raise GuardRefusal(f'folder {fid}: missing or invalid {field}; promotion refused')
            if count:
                dirty.append(f'{field}={count}')
        if dirty:
            raise GuardRefusal(f'folder {fid}: {", ".join(dirty)}; resolve the local changes by hand or use Revert Local Changes in Syncthing before promotion')
        if status.get('state') != 'idle':
            raise GuardRefusal(f'folder {fid}: receive-only folder state is not idle; promotion refused')
        for field in ('error', 'invalid', 'watchError'):
            if field in status and status[field] != '':
                raise GuardRefusal(f'folder {fid}: receive-only folder reports {field}; promotion refused')
        for field in ('errors', 'pullErrors', 'receiveOnlyTotalItems', 'receiveOnlyChangedBytes'):
            if field in status and (type(status[field]) is not int or status[field] != 0):
                raise GuardRefusal(f'folder {fid}: invalid or nonzero {field}; promotion refused')
        # Syncthing's summary discards errors from the receive-only count query.
        # The changed-files endpoint propagates them and one item proves dirtiness.
        try:
            changed = daemon_json(base, key, context, '/rest/db/localchanged?page=1&perpage=1&folder=' + qid)
        except (ConvergeError, OSError, http.client.HTTPException):
            raise GuardRefusal(f'folder {fid}: cannot read local changes; promotion refused') from None
        if (type(changed.get('page')) is not int or changed['page'] != 1
                or type(changed.get('perpage')) is not int or changed['perpage'] != 1
                or not isinstance(changed.get('files'), list)):
            raise GuardRefusal(f'folder {fid}: invalid local change list; promotion refused')
        if changed['files']:
            raise GuardRefusal(f'folder {fid}: local change list is non-empty; promotion refused')


def apply_diff(reg, node, folders, devices, answers, paused, markers):
    options, live_devices, live_folders, ignores = answers
    visible_devices = [d for d in live_devices if d['deviceID'] not in paused]
    visible_folders = [
        {**live, 'devices': [m for m in live.get('devices', []) if m['deviceID'] not in paused
                            and (live['id'], m['deviceID']) not in markers]}
        for live in live_folders
    ]
    lines, _, owed = render_diff(reg, node, folders, devices, options, visible_devices, visible_folders, ignores)
    return lines, owed


def preserved_differences(known_ids, wanted_ids, live_devices, live_folders, unpaused, removals, writes, read_back):
    devices = {row['deviceID']: row for row in read_back[1]}
    folders = {row['id']: row for row in read_back[2]}
    differences = []
    for device_id, before in sorted(live_devices.items()):
        after = devices.get(device_id)
        if device_id not in known_ids and after != before:
            differences.append(f'manually paired device {device_id} was removed or changed')
        if device_id in wanted_ids and device_id not in unpaused and before.get('paused') is True:
            if after is None or after.get('paused') is not True:
                differences.append(f'manual pause on device {device_id} was cleared')

    # A correct desired slice can still be missing a hand-paired or pending share.
    removed_members = set(removals['memberships'])
    for fid, before in sorted(live_folders.items()):
        if fid in removals['folders']:
            continue
        members = {row['deviceID']: row for row in folders.get(fid, {}).get('devices', [])}
        for member in before.get('devices', []):
            device_id = member['deviceID']
            if (fid, device_id) in removed_members:
                continue
            if members.get(device_id) != member:
                differences.append(f'preserved folder {fid} member {device_id} was removed or changed')

    # The desired slice has no value for unspecified store fields. Check the
    # actual PUT body to verify their values survived the daemon's round trip.
    for method, endpoint, body in writes:
        if not endpoint.startswith('/rest/config/folders/'):
            continue
        if method == 'PATCH' and body == {'paused': False}:
            fid = urllib.parse.unquote(endpoint.rsplit('/', 1)[1])
            if folders.get(fid, {}).get('paused') is not False:
                differences.append(f'folder {fid}: daemon did not confirm activation')
        if method != 'PUT' or 'versioning' not in body:
            continue
        fid = body['id']
        actual = folders.get(fid, {}).get('versioning') or {}
        actual = {**actual, 'type': actual.get('type', ''), 'params': actual.get('params') or {}}
        for field, expected in sorted(body['versioning'].items()):
            if field not in actual or actual[field] != expected:
                differences.append(f'folder {fid} versioning field {field} differs from the reviewed write')
    return differences


def confirm_new_folder_ignores(base, key, context, fid, row):
    path = '/rest/db/ignores?folder=' + urllib.parse.quote(fid, safe='')
    raw = retry_new_folder(lambda timeout: get(base, key, context, path, timeout))
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        shape_error(path)
    if not isinstance(data, dict): shape_error(path)
    observed = check_ignores(data, path, fid)
    local = ignore_lines(read_ignore_file(os.path.join(row['path'], '.stignore')), fid)
    if observed != row['ignores'] or local != row['ignores']:
        raise GuardRefusal(f'folder {fid}: ignore read-back differs before activation; folder remains paused')


def write_ignores(base, key, context, path, body, backups, root, added):
    fid = urllib.parse.unquote(path.partition('=')[2])
    filename, prior = backups[fid]
    folder_path = os.path.dirname(filename)
    endpoint = '/rest/config/folders/' + urllib.parse.quote(fid, safe='')
    def send(timeout):
        guard_path_root(fid, folder_path, root)
        current_folder = daemon_json(base, key, context, endpoint)
        check_answers([], [current_folder])
        current_path = os.path.normpath(expand_syncthing_path(current_folder.get('path', '')))
        if (current_folder.get('id') != fid or current_path != folder_path
                or fid in added and current_folder.get('paused') is not True):
            raise GuardRefusal(f'folder {fid}: config changed before the ignore write; re-plan')
        current = read_ignore_file(filename)
        if current != prior:
            # A reply can be lost after Syncthing has installed the rules.
            # Never write over changed bytes, even when a retry is due.
            if ignore_lines(current, fid) == body['ignore']:
                return
            raise GuardRefusal(f'folder {fid}: ignore file changed since review; re-plan')
        return call(base, key, context, 'POST', path, timeout, body)
    retry_new_folder(send)


def reviewed_folder_members(live_folders, removed_folders, writes):
    """Expected memberships after folder writes, before deleting any devices."""
    members = {fid: live.get('devices', []) for fid, live in live_folders.items() if fid not in removed_folders}
    prefix = '/rest/config/folders/'
    for method, endpoint, body in writes:
        if method in ('PATCH', 'PUT') and endpoint.startswith(prefix) and 'devices' in body:
            fid = urllib.parse.unquote(endpoint[len(prefix):])
            members[fid] = body['devices']
    return {fid: {row['deviceID']: row for row in rows} for fid, rows in members.items()}


def removal_inventory(local_id, live_folders, removed_devices, removed_folders, reviewed_members):
    """Count each existing peer membership once, including cascade removals."""
    deleted = set(removed_devices)
    folders_gone = set(removed_folders)
    memberships = []
    for fid, live in sorted(live_folders.items()):
        before = {member['deviceID'] for member in live.get('devices', [])} - {local_id}
        after = set(reviewed_members.get(fid, {})) - deleted
        memberships.extend((fid, device_id) for device_id in sorted(before - after))
    return {'devices': sorted(deleted), 'folders': sorted(folders_gone), 'memberships': memberships}


def guard_device_removal(base, key, context, endpoint, reviewed, reviewed_members):
    device_id = reviewed['deviceID']
    guard_device_snapshot(base, key, context, endpoint, reviewed, True)
    path = '/rest/config/folders'
    folders = daemon_json(base, key, context, path, list)
    check_answers([], folders)
    expected = {fid: members[device_id] for fid, members in reviewed_members.items() if device_id in members}
    observed = {folder['id']: member for folder in folders for member in folder['devices']
                if member['deviceID'] == device_id}
    if observed != expected:
        raise GuardRefusal(f'device {device_id}: folder memberships changed since review; re-plan')



def change_digest(node, serial, answers, state, folders_wanted, writes, removals, policies):
    options, devices, folders, ignores = answers
    snapshot = {
        'format': 1, 'node': node, 'serial': serial, 'state': state,
        'devices': sorted(devices, key=lambda row: row['deviceID']),
        'folders': sorted(folders, key=lambda row: row['id']),
        'options': options, 'ignores': ignores, 'wanted': folders_wanted, 'writes': writes,
        'removals': removals, 'policies': policies,
    }
    data = json.dumps(snapshot, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(data.encode()).hexdigest()


def check_approval(value, expected, required, flag, reason):
    if value is not None and value != expected:
        raise GuardRefusal(f'{flag} digest differs from the current plan; run plan and review again')
    if required and value is None:
        raise GuardRefusal(f'{reason}; review the current plan and supply {flag} with its digest')


def cmd_live(args, reg, *, planning):
    node, serial = args.node, reg['serial']
    if node not in reg['devices']:
        raise ConvergeError(f'node {node} is not in the registry {args.registry}')
    path = state_path(args.state_dir)
    root = os.path.abspath(os.path.expanduser(args.sync_root))
    folders, devices = desired_slice(reg, node, root)
    base, key, context, address = connection(config_path(args.config), args)
    line_guard = guard_plan_line if planning else guard_apply_line
    if not wait_for_daemon(base, context, address, args.wait, key, line_guard):
        return 0 if not planning and args.daemon_down_ok else 3
    answers = read_daemon(base, key, context, reg, node, folders)
    options, device_rows, folder_rows, ignores = answers
    stored, old_paused, old_markers, old_owned = read_state(path, node, serial)
    if not planning:
        guard_state_dir(os.path.dirname(path))  # before the first daemon write, not only at the state write
    live_devices = {row['deviceID']: row for row in device_rows}
    live_folders = {row['id']: row for row in folder_rows}
    guard_folder_paths(folders, live_folders, root, planning)
    policies, ignore_backups = policy_review(args, folders, live_folders, ignores)
    labels = registry_peer_labels(reg)
    kept_owned = {device_id for device_id in old_owned & labels.keys() & live_devices.keys()
                  if live_devices[device_id].get('paused') is True}
    try:
        kept_paused, kept_markers = surviving_records(node, folders, devices, live_devices, live_folders, old_paused, old_markers)
        device_writes, removed_devices, paused, unpaused = device_actions(node, devices, live_devices, labels, kept_paused, serial, kept_owned)
        folder_writes, markers, added = folder_actions(node, folders, devices, live_folders, ignores, paused, kept_markers, serial, labels)
        option_changes = {name: value for name, value in reg['options'].items()
                          if name not in options or json.dumps(options[name], sort_keys=True) != json.dumps(value, sort_keys=True)}
        lines, owed = apply_diff(reg, node, folders, devices, answers, paused, markers)
    except (KeyError, TypeError, AttributeError) as e:
        raise ConvergeError(f'daemon answers have an unexpected shape ({type(e).__name__})') from None
    conflicts = share_ignore_conflicts(folders, devices, live_folders, ignores, unpaused)
    blocked = [f'folder {fid}: apply the ignore change with existing peers and wait for its rescan before adding or resuming peers'
               for fid in conflicts]
    if blocked and not planning:
        raise GuardRefusal('; '.join(blocked))
    removed_folders = removable_folder_ids(folders, live_folders, labels)
    writes = [('PATCH', '/rest/config/options', option_changes)] if option_changes else []
    writes.extend(device_writes)
    writes.extend(folder_writes)
    writes.extend(('DELETE', '/rest/config/folders/' + urllib.parse.quote(fid, safe=''), None) for fid in removed_folders)
    writes.extend(('DELETE', '/rest/config/devices/' + device_id, None) for device_id in removed_devices)
    d, f = len(removed_devices), len(removed_folders)
    reviewed_members = reviewed_folder_members(live_folders, removed_folders, writes)
    removals = removal_inventory(devices[node]['id'], live_folders, removed_devices, removed_folders, reviewed_members)
    m = len(removals['memberships'])
    over_budget = d > 1 or f > 1 or m > 1
    def member_records(records):
        return sorted((fid, device_id, value) for (fid, device_id), value in records.items())
    review_state = {'serial': stored, 'paused': old_paused, 'members': member_records(old_markers),
                    'owned': sorted(old_owned), 'nextPaused': paused, 'nextMembers': member_records(markers)}
    digest = change_digest(node, serial, answers, review_state, folders, writes, removals, policies)
    if not planning:
        check_approval(args.approve_changes, digest, bool(policies), '--approve-changes',
                       'change to a guarded policy')
        check_approval(args.allow_removals, digest, over_budget, '--allow-removals',
                       f'apply would remove {d} devices, {f} folders and {m} peer memberships')
    guard_promotions(base, key, context, reg, node, folders, live_folders)
    for method, endpoint, body in writes:
        check_request(method, endpoint, body)

    def label(device_id):
        return labels.get(device_id) or live_devices.get(device_id, {}).get('name') or '(unnamed)'

    lines.extend(f'~device {name} paused: {json.dumps(value, sort_keys=True)} -> false' for name, value in unpaused.values())
    for device_id in sorted(paused):
        previous = live_devices[device_id].get('paused')
        if previous is not True:
            lines.append(f'~device {label(device_id)} paused: {json.dumps(previous)} -> true')
    verb = 'plan' if planning else 'apply'
    out = [f'{verb}: node {node}  serial {serial}', *manual_peer_lines(reg, device_rows, folder_rows),
           *manual_pause_lines(devices, device_rows, kept_owned), *lines]
    for fid in sorted(folders.keys() & live_folders.keys()):
        if live_folders[fid].get('paused') is True:
            out.append(f'paused: folder {fid}; verify its ignore rules before resuming it in Syncthing')
    out.extend('blocked: ' + reason for reason in blocked)
    if policies:
        out.extend('review: ' + json.dumps(action, sort_keys=True) for action in policies)
        out.append(f'approval: --approve-changes {digest}')
    for fid, device_id in removals['memberships']:
        out.append(f'removal: folder {fid} member {label(device_id)} {device_id}')
    for device_id in removed_devices:
        out.append(f'due: device {label(device_id)} {device_id} paused at serial {old_paused[device_id]}')
    if over_budget:
        out.append(f'approval: --allow-removals {digest}')
    for device_id, recorded in sorted(paused.items()):
        out.append(f'pending: device {label(device_id)} {device_id} paused at serial {recorded}; removed at a serial above {recorded}')
    for (fid, device_id), recorded in sorted(markers.items()):
        out.append(f'pending: folder {fid} member {label(device_id)} held at serial {recorded}; removed at a serial above {recorded}')
    out.extend(f'kept on disk: {live_folders[fid].get("path", "")}' for fid in removed_folders)
    if owed:
        out.append('by hand:')
        out.extend(f'  {name} ({reg["devices"][name]["managed"]}): {action}' for name, action in sorted(owed))
    pending = len(paused) + len(markers)
    if planning:
        actionable = bool(writes or paused != old_paused or markers != old_markers or kept_owned != old_owned)
        out.append(f'drift: {len(lines)} changes, {d + f + m} removals' if actionable else 'no change')
        print_plan(out, key)
        return 2 if actionable else 0
    out.append(f'writes: {len(lines)} changes, {d + f + m} removals, {pending} pending' if lines or pending else 'no change')
    clean = 'read-back: clean'
    for line in [*out, clean]:
        guard_apply_line(line, key)
    print('\n'.join(out), flush=True)

    prepare_ignore_backups(args, ignore_backups)
    if kept_paused != old_paused or kept_markers != old_markers or kept_owned != old_owned:
        write_state(path, node, stored, kept_paused, kept_markers, kept_owned)
    owned = kept_owned.intersection(paused)
    reviewed_version_risks = {action['folder']: action['reason'] for action in policies if action['kind'] == 'versioning'}
    for method, endpoint, body in writes:
        if endpoint.startswith('/rest/config/folders/') and (method in ('PUT', 'DELETE') or
                (method == 'PATCH' and ('devices' in body or body.get('type') == 'sendreceive'))):
            fid = urllib.parse.unquote(endpoint.rsplit('/', 1)[1])
            try:
                current = daemon_json(base, key, context, endpoint)
            except StatusError as e:
                if e.code != 404:
                    raise
                current = None
            if current is not None:
                check_answers([], [current])
            if current != live_folders.get(fid):
                raise GuardRefusal(f'folder {fid}: config changed since review; re-plan')
            if current is not None and body is not None and body.get('type') == 'sendreceive' and current['type'] != 'sendreceive':
                guard_promotion(base, key, context, reg, node, fid, current)
        if method == 'DELETE' and endpoint.startswith('/rest/config/devices/'):
            device_id = endpoint.rsplit('/', 1)[1]
            guard_device_removal(base, key, context, endpoint, live_devices[device_id], reviewed_members)
        pause_change = method == 'PATCH' and endpoint.startswith('/rest/config/devices/') and 'paused' in body
        if pause_change:
            device_id = endpoint.rsplit('/', 1)[1]
            guard_device_snapshot(base, key, context, endpoint, live_devices[device_id], not body['paused'])
            if not body['paused']:
                # Consume permission before sending: a lost reply must not undo a later manual pause.
                kept_owned.remove(device_id)
                write_state(path, node, stored, kept_paused, kept_markers, kept_owned)
        if method == 'PUT' and endpoint.startswith('/rest/config/folders/'):
            fid = body['id']
            if fid in added:
                guard_path_root(fid, body['path'], root)
                guard_new_folder(fid, body['path'])
            if version_risk(folders[fid], live_folders.get(fid, {})) != reviewed_version_risks.get(fid):
                raise GuardRefusal(f'folder {fid}: version store changed since review; re-plan')
        if method == 'PATCH' and endpoint.startswith('/rest/config/folders/') and body == {'paused': False}:
            fid = urllib.parse.unquote(endpoint.rsplit('/', 1)[1])
            desired = folders[fid]
            guard_path_root(fid, desired['path'], root)
            guard_new_folder(fid, desired['path'], allow_ignore_only=True)
            current = daemon_json(base, key, context, endpoint)
            check_answers([], [current])
            expected_members = {devices[name]['id'] for name in [node, *desired['peers']]}
            if (current.get('paused') is not True or current.get('id') != fid
                    or current.get('path') != desired['path'] or current.get('type') != desired['type']
                    or {m['deviceID'] for m in current.get('devices', [])} != expected_members):
                raise GuardRefusal(f'folder {fid}: registration changed before activation; re-plan')
            confirm_new_folder_ignores(base, key, context, fid, desired)
        if method == 'POST':
            write_ignores(base, key, context, endpoint, body, ignore_backups, root, added)
        else:
            call(base, key, context, method, endpoint, 10, body)
        if pause_change and body['paused']:
            owned.add(device_id)

    read_back = read_daemon(base, key, context, reg, node, folders, added)
    try:
        differs, _ = apply_diff(reg, node, folders, devices, read_back, paused, markers)
        wanted_ids = {row['id'] for row in devices.values()}
        differs.extend(preserved_differences(labels, wanted_ids, live_devices, live_folders, unpaused,
                                             removals, writes, read_back))
        live_paused = {row['deviceID']: row.get('paused') for row in read_back[1]}
        for device_id in sorted(paused):
            if live_paused.get(device_id) is not True:
                differs.append(f'~device {label(device_id)} paused: {json.dumps(live_paused.get(device_id), sort_keys=True)} -> true')
        for device_id, (name, _) in unpaused.items():
            if live_paused.get(device_id) is not False:
                differs.append(f'~device {name} paused: {json.dumps(live_paused.get(device_id), sort_keys=True)} -> false')
    except (KeyError, TypeError, AttributeError) as e:
        raise ConvergeError(f'daemon answers have an unexpected shape ({type(e).__name__})') from None
    if differs:
        more = f' (and {len(differs) - 1} more)' if len(differs) > 1 else ''
        raise ReadBackMismatch(f'read-back differs from the registry slice: {differs[0]}{more}')
    write_state(path, node, serial, paused, markers, owned)
    print(clean)
    return 0


def cmd_apply(args, reg):
    # Lock a stable existing directory even on the first apply. The state
    # file is atomically replaced and cannot itself serialize its writers.
    home = os.open(os.path.expanduser('~'), os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(home, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise GuardRefusal('another apply holds the user directory lock; retry after it finishes') from None
        return cmd_live(args, reg, planning=False)
    finally:
        os.close(home)


def wait_value(value):
    try: number = int(value)
    except ValueError: raise argparse.ArgumentTypeError('wait must be an integer from 1 to 120') from None
    if not 1 <= number <= 120: raise argparse.ArgumentTypeError('wait must be an integer from 1 to 120')
    return number


def main(argv=None):
    parser = Parser(prog='syncthing-converge', description=__doc__)
    sub = parser.add_subparsers(required=True)
    plan = sub.add_parser('plan')
    plan.add_argument('--registry', required=True)
    plan.add_argument('--node', required=True)
    plan.add_argument('--sync-root', default='~')
    plan_source = plan.add_mutually_exclusive_group()
    plan_source.add_argument('--config')
    plan_source.add_argument('--config-json', metavar='CAPTURE',
                             help='replay a JSON config capture without the daemon, assuming no observed folder ignores')
    plan.add_argument('--wait', type=wait_value, default=10)
    plan.add_argument('--state-dir')
    plan.set_defaults(func=cmd_plan)
    apply = sub.add_parser('apply')
    apply.add_argument('--registry', required=True)
    apply.add_argument('--node', required=True)
    apply.add_argument('--sync-root', default='~')
    apply.add_argument('--config')
    apply.add_argument('--wait', type=wait_value, default=10)
    apply.add_argument('--state-dir')
    apply.add_argument('--approve-changes', metavar='DIGEST')
    apply.add_argument('--allow-removals', metavar='DIGEST')
    apply.add_argument('--daemon-down-ok', action='store_true')
    apply.set_defaults(func=cmd_apply)
    args = parser.parse_args(argv)
    try:
        return args.func(args, model.load(args.registry))
    except (ConvergeError, model.RegistryError, OSError, urllib.error.URLError, http.client.HTTPException, ET.ParseError, ValueError) as e:
        message = str(e)
        code = 4 if isinstance(e, GuardRefusal) else 5 if isinstance(e, ReadBackMismatch) else 3
        if model.unprintable(message):
            message = 'the error message holds a control character; refused'
            code = 3
        if getattr(args, 'api_key', None) and args.api_key in message:
            message = 'the error message holds the API key; refused'
            code = 3
        print(f'syncthing-converge: error: {message}', file=sys.stderr)
        return code


if __name__ == '__main__':
    if sys.stdout is not None: sys.stdout.reconfigure(encoding='utf-8', errors=sys.stdout.errors)
    if sys.stderr is not None: sys.stderr.reconfigure(encoding='utf-8', errors=sys.stderr.errors)
    sys.exit(main())
