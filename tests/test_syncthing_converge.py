"""Command-boundary tests against isolated Syncthing daemons and config captures."""
import contextlib
import copy
import difflib
import hashlib
import http.server
import json
import os
import re
from pathlib import Path
from runpy import run_path
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[1]
CONVERGE = ROOT / 'syncthing_converge.py'
FIXTURES = ROOT / 'tests' / 'fixtures'
CAPTURE_REGISTRY = FIXTURES / 'capture-registry.json'  # the registry that the capture replays against, at serial 1
NODE_CAPTURE = FIXTURES / 'workstation-rest-config.json'
IDS = {d['name']: d['deviceID'] for d in json.loads(NODE_CAPTURE.read_text())['devices']}

NODE_ID = json.loads((FIXTURES / 'registry-before.json').read_text())['devices']['warbler']['id']
NODE_FOLDERS = [  # (folder id, path under the sync root, peers); warbler is sendreceive in all four
    ('documents', 'shared/documents', ('tank-2', 'tank1', 'vale', 'vertex', 'vista')),
    ('fiction', 'shared/fiction', ('mica', 'tank-2', 'tank1', 'vale', 'vertex', 'vista')),
    ('photo-proofs', 'photo-proofs', ('mica', 'tank1', 'vale', 'vertex', 'vista')),
    ('shelf', 'shared/shelf', ('tank1', 'vertex', 'vista')),
]

LOOPBACK_ADDRESS = re.compile(r'tcp://127\.0\.0\.1:(?:6553[0-5]|655[0-2][0-9]|65[0-4][0-9]{2}|6[0-4][0-9]{3}|[1-5][0-9]{4}|[1-9][0-9]{0,3})')  # the only device address a test may write to a throwaway daemon: port 1 to 65535
SAFE_OPTIONS = {'localAnnounceEnabled': False, 'globalAnnounceEnabled': False, 'relaysEnabled': False, 'natEnabled': False, 'listenAddresses': ['tcp://127.0.0.1:22000']}


def canonical(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def environment(tmp_path):
    env = os.environ.copy()
    for name in ('STHOMEDIR', 'STCONFDIR', 'STGUIADDRESS', 'STGUIAPIKEY', 'XDG_CONFIG_HOME', 'XDG_STATE_HOME'):
        env.pop(name, None)
    env['HOME'] = str(tmp_path)
    return env


def run_plan(args, env, key=None):
    result = subprocess.run([sys.executable, str(CONVERGE), 'plan', *map(str, args)], capture_output=True, text=True, timeout=60, env=env)
    leaked = bool(key) and key in result.stdout + result.stderr
    assert not leaked, 'the API key appears in plan output'
    return result


def make_registry(tmp_path, node_id, edit=None):
    reg = json.loads((FIXTURES / 'registry-before.json').read_text())
    reg['devices']['warbler']['id'] = node_id
    address = f'tcp://127.0.0.1:{free_port()}'
    for row in reg['devices'].values():
        row['addresses'] = [address]
    reg['options']['localAnnounceEnabled'] = False
    if edit: edit(reg)
    path = tmp_path / 'registry.json'
    path.write_text(canonical(reg))
    return path, reg


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


OFF_OPTIONS = ('localAnnounceEnabled', 'globalAnnounceEnabled', 'relaysEnabled', 'natEnabled')  # a throwaway daemon keeps all four false


def loopback_list(addresses):
    return isinstance(addresses, list) and bool(addresses) and all(isinstance(a, str) and LOOPBACK_ADDRESS.fullmatch(a) for a in addresses)


def assert_loopback_write(path, method, data):
    """Refuse, before any socket opens, a test write that could make a throwaway daemon leave loopback.
    Each refusal is a raise, not an assert statement, so the guard also holds under python -O."""
    def refuse(message): raise AssertionError(message)
    if method in ('GET', 'DELETE'): return
    path = path.split('?')[0].rstrip('/')
    if path == '/rest/config': refuse('a test writes one section of a throwaway daemon config at a time')
    if path == '/rest/config/options':
        if any(data.get(k) for k in OFF_OPTIONS[:2]): refuse('a throwaway daemon keeps local and global discovery off')
        if any(data.get(k) for k in OFF_OPTIONS[2:]): refuse('a throwaway daemon keeps relays and NAT traversal off')
        # PATCH keeps a key it does not name. Any other method replaces the section, and an absent key takes its default.
        if method != 'PATCH' and any(data.get(k) is not False for k in OFF_OPTIONS):
            refuse('a write of the whole options section of a throwaway daemon sets discovery, relays and NAT traversal off')
        if (method != 'PATCH' or 'listenAddresses' in data) and not loopback_list(data.get('listenAddresses')):
            refuse('a listen address written to a throwaway daemon is not loopback')
    if path.startswith('/rest/config/devices') or path == '/rest/config/defaults/device':
        for row in data if isinstance(data, list) else [data]:
            if method == 'PATCH' and 'addresses' not in row: continue
            if not loopback_list(row.get('addresses')): refuse('a device address written to a throwaway daemon is not loopback')


def check_loopback_config(devices, options):
    """Refuse a throwaway daemon config, as read back, that could leave loopback."""
    if not all(loopback_list(row.get('addresses')) for row in devices):
        raise AssertionError('a device address in a throwaway daemon config is not loopback')
    if any(options.get(k) is not False for k in OFF_OPTIONS):
        raise AssertionError('a throwaway daemon config has discovery, relays or NAT traversal on')
    if not loopback_list(options.get('listenAddresses')):
        raise AssertionError('a listen address in a throwaway daemon config is not loopback')


def loopback_read_back(d):
    devices, options = (json.loads(request(d, '/rest/config/' + section)) for section in ('devices', 'options'))
    check_loopback_config(devices, options)
    return {'devices': devices, 'options': options}


def request(d, path, method='GET', data=None, timeout=10):
    assert_loopback_write(path, method, data)
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(f'http://127.0.0.1:{d["port"]}{path}', data=payload,
                                 headers={'X-API-Key': d['key'], 'Content-Type': 'application/json'}, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        return response.read()


@contextlib.contextmanager
def daemon(tmp_path):
    binary = shutil.which('syncthing')
    if not binary:
        if os.environ.get('ST_REQUIRE_SYNCTHING') == '1': pytest.fail('syncthing is required')
        pytest.skip('syncthing is not on PATH')
    home = tmp_path / 'st'
    env = {**environment(tmp_path), 'STHOMEDIR': str(home)}
    subprocess.run([binary, 'generate', '--no-port-probing'], env=env, capture_output=True, text=True, check=True, timeout=60)
    config = home / 'config.xml'
    tree = ET.parse(config)
    top = tree.getroot()
    gui = top.find('gui')
    gui.set('tls', 'false')
    port = free_port()
    key = 'stkey' + secrets.token_hex(16)
    for name, value in (('address', f'127.0.0.1:{port}'), ('apikey', key)):
        child = gui.find(name)
        if child is None: child = ET.SubElement(gui, name)
        child.text = value
    options = top.find('options')
    for name, value in {'globalAnnounceEnabled': 'false', 'localAnnounceEnabled': 'false', 'relaysEnabled': 'false', 'natEnabled': 'false', 'urAccepted': '-1', 'crashReportingEnabled': 'false', 'autoUpgradeIntervalH': '0', 'startBrowser': 'false'}.items():
        child = options.find(name)
        if child is None: child = ET.SubElement(options, name)
        child.text = value
    # A throwaway folder is scanned only when a test asks for a scan. With the watcher on, a folder leaves
    # `idle` about fsWatcherDelayS (10 s) after any file change, for one short scan. An apply that reads the
    # state in that moment refuses a promotion. The tool does not own these two settings.
    default_folder = top.find('defaults/folder')
    default_folder.set('fsWatcherEnabled', 'false')
    default_folder.set('rescanIntervalS', '0')
    listen = f'tcp://127.0.0.1:{free_port()}'
    for child in options.findall('listenAddress'): options.remove(child)
    ET.SubElement(options, 'listenAddress').text = listen
    for child in top.findall('folder'): top.remove(child)
    self_device = top.find('device')
    self_device.set('name', 'fresh-node')
    for child in self_device.findall('address'): self_device.remove(child)
    ET.SubElement(self_device, 'address').text = listen
    my_id = self_device.get('id')
    tree.write(config, encoding='utf-8', xml_declaration=True)
    d = {'home': home, 'config': config, 'port': port, 'key': key, 'my_id': my_id}
    with (tmp_path / 'daemon.log').open('w+') as log:
        process = subprocess.Popen([binary, 'serve', '--no-browser', '--no-restart', '--no-upgrade'], env={**env, 'STNORESTART': '1', 'STNOUPGRADE': '1', 'STNOBROWSER': '1'}, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        d['pid'] = d['pgid'] = process.pid
        try:
            deadline = time.monotonic() + 60
            while True:
                if process.poll() is not None:
                    log.flush(); log.seek(0)
                    pytest.fail('syncthing exited: ' + log.read()[-4000:])
                try:
                    request(d, '/rest/noauth/health', timeout=1)
                    break
                except (OSError, urllib.error.URLError):
                    if time.monotonic() >= deadline: pytest.fail('syncthing health timed out')
                    time.sleep(0.2)
            yield d
            # Every test that ends with a live throwaway daemon gets this read-back, after its last apply or write.
            d['read_back'] = loopback_read_back(d)
        finally:
            try: os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=5)
                pytest.fail('syncthing did not stop after SIGTERM')
            try: os.killpg(process.pid, 0)
            except ProcessLookupError: pass
            else:
                os.killpg(process.pid, signal.SIGKILL)
                pytest.fail('syncthing process left behind')


@pytest.fixture
def running(tmp_path):
    with daemon(tmp_path) as d:
        yield d


def post_ignores(d, fid, lines):
    deadline = time.monotonic() + 30
    while True:
        try:
            request(d, '/rest/db/ignores?folder=' + fid, 'POST', {'ignore': lines})
            break
        except (OSError, urllib.error.URLError):
            if time.monotonic() >= deadline: raise
            time.sleep(0.5)


def edit_folder(d, fid, **changes):
    path = '/rest/config/folders/' + fid
    data = json.loads(request(d, path))
    data.update(changes)
    request(d, path, 'PUT', data)


def converge_by_hand(d, reg, root):
    peers = {n for _, _, names in NODE_FOLDERS for n in names}
    request(d, '/rest/config/options', 'PATCH', reg['options'])
    request(d, '/rest/config/devices/' + d['my_id'], 'PATCH', {'name': 'warbler'})
    for name in sorted(peers):
        row = reg['devices'][name]
        request(d, '/rest/config/devices/' + row['id'], 'PUT', {'deviceID': row['id'], 'name': name, 'addresses': row['addresses']})
    for fid, relative_path, names in NODE_FOLDERS:
        path = root / relative_path
        path.mkdir(parents=True, exist_ok=True)
        data = {'id': fid, 'label': fid, 'path': str(path), 'type': 'sendreceive', 'devices': [{'deviceID': x} for x in [d['my_id']] + [reg['devices'][n]['id'] for n in names]], 'versioning': {'type': 'staggered', 'params': {'maxAge': '31536000'}}, **dict.fromkeys(('syncXattrs', 'sendXattrs', 'syncOwnership', 'sendOwnership', 'caseSensitiveFS'), False)}
        request(d, '/rest/config/folders/' + fid, 'PUT', data)
        post_ignores(d, fid, reg['ignoreSets']['base'])


def plan_args(registry, root, d):
    return ['--registry', registry, '--node', 'warbler', '--sync-root', root, '--config', d['config'], '--wait', '30']


def test_plan_on_fresh_daemon_lists_full_slice(tmp_path, running):
    d = running
    # plan only reads: this registry is never written to the daemon, so local discovery may stay on in it
    registry, reg = make_registry(tmp_path, d['my_id'], lambda r: r['options'].__setitem__('localAnnounceEnabled', True))
    root = (tmp_path / 'sync').resolve()
    before = d['config'].read_bytes()
    result = run_plan(plan_args(registry, root, d), environment(tmp_path), d['key'])
    assert result.returncode == 2, result.stderr
    expected = {'~option localAnnounceEnabled: false -> true', '~device warbler name: "fresh-node" -> "warbler"'}
    for name in ('mica', 'tank-2', 'tank1', 'vale', 'vertex', 'vista'):
        row = reg['devices'][name]
        expected.add(f'+device {name} {row["id"]} addresses {",".join(row["addresses"])}')
    for fid, path, peers in NODE_FOLDERS:
        expected.add(f'+folder {fid} (sendreceive) at {root / path} members {",".join(peers)} ignores base versioning staggered-1y')
    lines = result.stdout.splitlines()
    assert {x for x in lines if x.startswith(('+', '-', '~'))} == expected
    warbler = ','.join(reg['devices']['warbler']['addresses'])
    owed = [f'  {n} (truenas): {text}' for n, text in [('tank-2', f'add device warbler {d["my_id"]} addresses {warbler}'), ('tank-2', 'share folder documents with warbler'), ('tank-2', 'share folder fiction with warbler'), ('tank1', f'add device warbler {d["my_id"]} addresses {warbler}'), ('tank1', 'share folder documents with warbler'), ('tank1', 'share folder fiction with warbler'), ('tank1', 'share folder photo-proofs with warbler'), ('tank1', 'share folder shelf with warbler')]]
    assert lines[lines.index('by hand:') + 1:-1] == owed
    assert lines[-1] == 'drift: 12 changes, 0 removals'
    assert d['config'].read_bytes() == before


def test_plan_clean_after_hand_convergence(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    before = running['config'].read_bytes()
    result = run_plan(plan_args(registry, root, running), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == 'plan: node warbler  serial 41\nno change\n'
    assert running['config'].read_bytes() == before


def test_hand_added_device_and_its_folder_are_advisory(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    add_hand_added_device(running, IDS['pad-01'])
    (root / 'handmade').mkdir()
    request(running, '/rest/config/folders/handmade', 'PUT', {'id': 'handmade', 'path': str(root / 'handmade'), 'devices': [{'deviceID': x} for x in (running['my_id'], IDS['pad-01'])]})
    before = running['config'].read_bytes()
    result = run_plan(plan_args(registry, root, running), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    assert [x for x in lines if x.startswith(('+', '-', '~'))] == []
    assert lines[-1] == 'no change'
    assert f'by hand: device handmade {IDS["pad-01"]} kept for manual review (current shares: handmade)' in lines
    assert 'by hand:' not in lines
    assert running['config'].read_bytes() == before


def test_plan_refuses_daemon_that_is_not_the_node(tmp_path, running):
    result = run_plan(plan_args(FIXTURES / 'registry-before.json', tmp_path, running), environment(tmp_path), running['key'])
    assert result.returncode == 3
    assert 'is not the registry ID of warbler' in result.stderr


def test_daemon_fixture_leaves_no_process(tmp_path):
    with daemon(tmp_path) as d:
        pid, pgid = d['pid'], d['pgid']
    with pytest.raises(ProcessLookupError): os.kill(pid, 0)
    with pytest.raises(ProcessLookupError): os.killpg(pgid, 0)


@pytest.mark.parametrize(('method', 'path', 'body', 'message'), [
    pytest.param('PUT', '/rest/config/devices/' + IDS['pad-01'], {'addresses': ['tcp://vertex.example.net:22000']}, 'is not loopback', id='hostname'),
    pytest.param('PUT', '/rest/config/devices/' + IDS['pad-01'], {'addresses': ['dynamic']}, 'is not loopback', id='dynamic'),
    pytest.param('PUT', '/rest/config/devices/' + IDS['pad-01'], {'addresses': ['tcp://127.0.0.1:22000', 'dynamic']}, 'is not loopback', id='mixed'),
    pytest.param('PUT', '/rest/config/devices/' + IDS['pad-01'], {}, 'is not loopback', id='absent'),
    pytest.param('PUT', '/rest/config/devices/' + IDS['pad-01'], {'addresses': []}, 'is not loopback', id='empty'),
    pytest.param('PATCH', '/rest/config/devices/' + IDS['pad-01'], {'addresses': ['tcp://192.0.2.1:22000']}, 'is not loopback', id='patch'),
    pytest.param('POST', '/rest/config/devices', [{'addresses': ['tcp://localhost:22000']}], 'is not loopback', id='post-list'),
    pytest.param('PATCH', '/rest/config/options', {'localAnnounceEnabled': True}, 'discovery off', id='local-discovery'),
    pytest.param('PATCH', '/rest/config/options', {'globalAnnounceEnabled': True}, 'discovery off', id='global-discovery'),
    pytest.param('PUT', '/rest/config', {'devices': []}, 'one section', id='whole-config'),
    pytest.param('PUT', '/rest/config/', {'devices': []}, 'one section', id='whole-config-trailing-slash'),
    pytest.param('PUT', '/rest/config/options', {}, 'whole options section', id='put-options-empty'),
    pytest.param('PUT', '/rest/config/options', {**SAFE_OPTIONS, 'natEnabled': None}, 'whole options section', id='put-options-nat-null'),
    pytest.param('PUT', '/rest/config/options/', {}, 'whole options section', id='put-options-trailing-slash'),
    pytest.param('PUT', '/rest/config/options', {k: v for k, v in SAFE_OPTIONS.items() if k != 'listenAddresses'}, 'listen address', id='put-options-no-listen-address'),
    pytest.param('PATCH', '/rest/config/options', {'relaysEnabled': True}, 'relays and NAT traversal off', id='relays'),
    pytest.param('PATCH', '/rest/config/options', {'natEnabled': True}, 'relays and NAT traversal off', id='nat'),
    pytest.param('PATCH', '/rest/config/options', {'listenAddresses': ['default']}, 'listen address', id='listen-default'),
    pytest.param('PATCH', '/rest/config/options', {'listenAddresses': ['tcp://0.0.0.0:22000']}, 'listen address', id='listen-any'),
    pytest.param('PATCH', '/rest/config/options', {'listenAddresses': []}, 'listen address', id='listen-empty'),
    pytest.param('PUT', '/rest/config/defaults/device', {'addresses': ['dynamic']}, 'is not loopback', id='defaults-device'),
    pytest.param('PATCH', '/rest/config/defaults/device', {'addresses': ['tcp://192.0.2.1:22000']}, 'is not loopback', id='defaults-device-patch'),
    pytest.param('PUT', '/rest/config/defaults/device/', {}, 'is not loopback', id='defaults-device-trailing-slash'),
])
def test_write_that_could_leave_loopback_is_refused_before_sending(method, path, body, message):
    with pytest.raises(AssertionError, match=message):
        request({'port': free_port(), 'key': 'stkey'}, path, method, body)


@pytest.mark.parametrize(('method', 'path', 'body'), [
    ('PUT', '/rest/config/options', SAFE_OPTIONS),
    ('PATCH', '/rest/config/options', {'maxFolderConcurrency': 2}),
    ('PATCH', '/rest/config/options', {'relaysEnabled': False, 'natEnabled': False, 'listenAddresses': ['tcp://127.0.0.1:22000']}),
    ('PUT', '/rest/config/defaults/device', {'addresses': ['tcp://127.0.0.1:22000']}),
    ('PATCH', '/rest/config/defaults/device', {'compression': 'never'}),
], ids=['put-options', 'patch-other-option', 'patch-off', 'defaults-device', 'defaults-device-other-field'])
def test_write_that_keeps_loopback_passes_the_guard(method, path, body):
    # Pin: the guard refuses no write that keeps the daemon on loopback.
    assert_loopback_write(path, method, body)


def test_loopback_guard_refuses_under_python_O():
    # An assert statement is compiled out under -O. The guard raises, so it still refuses.
    cases = [('PUT', '/rest/config', {'devices': []}), ('PATCH', '/rest/config/options', {'globalAnnounceEnabled': True}),
             ('PUT', '/rest/config/devices/' + IDS['pad-01'], {'addresses': ['dynamic']}), ('PUT', '/rest/config/options', {})]
    code = ('import json, sys\n'
            'sys.path.insert(0, sys.argv[1])\n'
            'import test_syncthing_converge as t\n'
            'assert False, "this assert statement runs: python -O is not in effect"\n'
            'for method, path, body in json.loads(sys.argv[2]):\n'
            '    try: t.assert_loopback_write(path, method, body)\n'
            '    except AssertionError as e: print("refused", method, path)\n'
            '    else: print("passed", method, path)\n')
    result = subprocess.run([sys.executable, '-O', '-B', '-c', code, str(ROOT / 'tests'), json.dumps(cases)], capture_output=True, text=True, timeout=60)
    assert (result.returncode, result.stderr) == (0, '')
    assert result.stdout.splitlines() == [f'refused {method} {path}' for method, path, _ in cases]


@pytest.mark.parametrize(('change', 'message'), [
    (lambda devices, options: devices[1].update(addresses=['dynamic']), 'device address'),
    (lambda devices, options: devices[1].update(addresses=['tcp://127.0.0.1:22000', 'tcp://vertex.example.net:22000']), 'device address'),
    (lambda devices, options: devices[0].update(addresses=[]), 'device address'),
    (lambda devices, options: devices[0].pop('addresses'), 'device address'),
    (lambda devices, options: options.update(localAnnounceEnabled=True), 'discovery, relays or NAT traversal on'),
    (lambda devices, options: options.update(globalAnnounceEnabled=True), 'discovery, relays or NAT traversal on'),
    (lambda devices, options: options.update(relaysEnabled=True), 'discovery, relays or NAT traversal on'),
    (lambda devices, options: options.pop('natEnabled'), 'discovery, relays or NAT traversal on'),
    (lambda devices, options: options.update(listenAddresses=['default']), 'listen address'),
], ids=['dynamic', 'mixed', 'empty', 'absent', 'local-discovery', 'global-discovery', 'relays', 'nat-absent', 'listen-default'])
def test_read_back_refuses_a_config_that_could_leave_loopback(change, message):
    devices = [{'deviceID': IDS[name], 'addresses': ['tcp://127.0.0.1:22000']} for name in ('pad-01', 'vertex')]
    options = dict(SAFE_OPTIONS)
    check_loopback_config(devices, options)
    change(devices, options)
    with pytest.raises(AssertionError, match=message):
        check_loopback_config(devices, options)


def test_daemon_fixture_reads_the_config_back_after_an_apply(tmp_path):
    # The read-back is on the daemon fixture path, so every test that applies to a throwaway daemon gets it.
    with daemon(tmp_path) as d:
        registry, reg = make_apply_registry(tmp_path, d['my_id'])
        result = run_apply(apply_args(registry, (tmp_path / 'sync').resolve(), d, tmp_path / 'state'), environment(tmp_path), d['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert 'read_back' not in d
    peers = {n for _, _, names in NODE_FOLDERS for n in names}
    rows = {row['deviceID']: row['addresses'] for row in d['read_back']['devices']}
    assert rows == {d['my_id']: rows[d['my_id']], **{reg['devices'][n]['id']: reg['devices'][n]['addresses'] for n in peers}}
    assert all(LOOPBACK_ADDRESS.fullmatch(a) for addresses in rows.values() for a in addresses)
    assert [d['read_back']['options'][k] for k in OFF_OPTIONS] == [False] * 4


def test_throwaway_daemon_config_holds_only_loopback_addresses(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    add_hand_added_device(running, IDS['pad-01'])
    devices = configured_devices(running)
    peers = {n for _, _, names in NODE_FOLDERS for n in names}
    assert set(devices) == {running['my_id'], IDS['pad-01'], *(reg['devices'][n]['id'] for n in peers)}
    addresses = sorted({a for row in devices.values() for a in row['addresses']})
    assert addresses and all(LOOPBACK_ADDRESS.fullmatch(a) for a in addresses), addresses
    options = json.loads(request(running, '/rest/config/options'))
    assert (options['localAnnounceEnabled'], options['globalAnnounceEnabled']) == (False, False)


def test_unknown_node_is_refused_and_named(tmp_path):
    missing = tmp_path / 'missing'
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'nosuch', '--config', missing], environment(tmp_path))
    assert result.returncode == 3 and 'nosuch' in result.stderr and 'is not in the registry' in result.stderr
    assert str(missing) not in result.stderr


def test_daemon_down_warns_and_exits_3(tmp_path):
    port = free_port()
    key = 'stkey' + secrets.token_hex(16)
    config = tmp_path / 'config.xml'
    config.write_text(f'<configuration><gui tls="false"><address>127.0.0.1:{port}</address><apikey>{key}</apikey></gui></configuration>')
    start = time.monotonic()
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler', '--config', config, '--wait', '1'], environment(tmp_path), key)
    assert result.returncode == 3 and 'warning' in result.stderr and f'127.0.0.1:{port}' in result.stderr
    assert time.monotonic() - start < 10



@pytest.mark.parametrize(('port', 'accepted'), [
    ('0', False), ('65536', False), ('99999', False), ('08384', False),
    ('1', True), ('8384', True), ('65535', True),
])
def test_loopback_guard_accepts_only_a_real_port(port, accepted):
    address = 'tcp://127.0.0.1:' + port
    assert bool(LOOPBACK_ADDRESS.fullmatch(address)) is accepted
    assert loopback_list([address]) is accepted


def test_plan_prints_both_addresses_of_a_two_address_device(tmp_path, running):
    second = f'tcp://127.0.0.1:{free_port()}'
    registry, reg = make_registry(tmp_path, running['my_id'], lambda r: r['devices']['vertex']['addresses'].append(second))
    first = reg['devices']['vertex']['addresses'][0]
    assert loopback_list(reg['devices']['vertex']['addresses']) and first != second
    result = run_plan(plan_args(registry, (tmp_path / 'sync').resolve(), running), environment(tmp_path), running['key'])
    assert result.returncode == 2, result.stderr
    assert f'+device vertex {reg["devices"]["vertex"]["id"]} addresses {first},{second}' in result.stdout.splitlines()

def test_non_loopback_address_is_refused(tmp_path):
    config = tmp_path / 'config.xml'
    key = 'stkey' + secrets.token_hex(16)
    config.write_text(f'<configuration><gui><address>192.0.2.1:8384</address><apikey>{key}</apikey></gui></configuration>')
    start = time.monotonic()
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler', '--config', config], environment(tmp_path), key)
    assert result.returncode == 3 and 'not loopback' in result.stderr
    assert time.monotonic() - start < 5


def test_usage_error_exits_3(tmp_path):
    result = run_plan(['--registry', FIXTURES / 'registry-before.json'], environment(tmp_path))
    assert result.returncode == 3


def test_default_config_path_follows_os_family(tmp_path):
    import platform
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler'], environment(tmp_path))
    expected = tmp_path / ('Library/Application Support/Syncthing/config.xml' if platform.system() == 'Darwin' else '.local/state/syncthing/config.xml')
    assert result.returncode == 3 and str(expected) in result.stderr


@contextlib.contextmanager
def listener(tmp_path, answers):
    seen = []
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split('?')[0]
            seen.append((path, self.headers.get('X-API-Key')))
            if path not in answers:
                self.send_response(404)
                self.end_headers()
                return
            answer = answers[path]
            if callable(answer): answer = answer(self.headers.get('X-API-Key'))
            if isinstance(answer, tuple) and answer[0] == 'raw':
                self.wfile.write(answer[1])
                self.close_connection = True
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(answer if isinstance(answer, bytes) else json.dumps(answer).encode())
        def log_message(self, format, *args):
            pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    key = 'stkey' + secrets.token_hex(16)
    config = tmp_path / 'config.xml'
    config.write_text(f'<configuration><gui tls="false"><address>127.0.0.1:{server.server_port}</address><apikey>{key}</apikey></gui></configuration>')
    try:
        yield {'config': config, 'key': key, 'seen': seen}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def valid_answers():
    return {'/rest/noauth/health': {'status': 'OK'}, '/rest/system/status': {'myID': NODE_ID},
            '/rest/config/options': {}, '/rest/config/devices': [], '/rest/config/folders': []}


@pytest.mark.parametrize('value', ['365', True])
def test_non_integer_max_age_is_refused(tmp_path, value):
    registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['versioningPolicies']['staggered-1y'].__setitem__('maxAgeDays', value))
    missing = tmp_path / 'missing'
    key = 'stkey' + secrets.token_hex(16)
    result = run_plan(['--registry', registry, '--node', 'warbler', '--config', missing], environment(tmp_path), key)
    assert result.returncode == 3
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith('syncthing-converge: error:')
    assert 'staggered-1y' in lines[0] and 'maxAgeDays' in lines[0]
    assert 'Traceback' not in result.stderr and str(missing) not in result.stderr


@pytest.mark.parametrize('overrides', [
    {'/rest/system/status': {}},
    {'/rest/system/status': []},
    {'/rest/system/status': b'not json'},
    {'/rest/system/status': None},
    {'/rest/config/folders': [{'id': 'shelf', 'devices': [{'deviceID': 7}]}]},
    {'/rest/config/devices': {}},
    {'/rest/config/folders': ['shelf']},
    {'/rest/config/folders': [{'id': 'shelf', 'type': 'sendreceive'}], '/rest/db/ignores': []},
])
def test_wrong_shape_answer_exits_3(tmp_path, overrides):
    answers = valid_answers()
    answers.update(overrides)
    with listener(tmp_path, answers) as d:
        result = run_plan(plan_args(FIXTURES / 'registry-before.json', tmp_path, d), environment(tmp_path), d['key'])
    assert result.returncode == 3 and result.stdout == ''
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith('syncthing-converge: error:')
    assert 'Traceback' not in result.stderr
    if overrides.get('/rest/system/status', 'missing') == b'not json':
        assert lines[0].endswith('daemon answer to GET /rest/system/status is not JSON')
    if '/rest/system/status' in overrides and overrides['/rest/system/status'] is None:
        assert lines[0].endswith('daemon answer to GET /rest/system/status has an unexpected shape')
    if overrides.get('/rest/config/folders') == [{'id': 'shelf', 'devices': [{'deviceID': 7}]}]:
        assert lines[0].endswith('daemon answer to GET /rest/config/folders has an unexpected shape')


def test_health_probe_sends_no_api_key(tmp_path):
    with listener(tmp_path, valid_answers()) as d:
        result = run_plan(plan_args(FIXTURES / 'registry-before.json', tmp_path, d), environment(tmp_path), d['key'])
    assert result.returncode == 2
    health = [key for path, key in d['seen'] if path == '/rest/noauth/health']
    other = [key for path, key in d['seen'] if path != '/rest/noauth/health']
    health_ok = bool(health) and all(k is None for k in health)
    other_ok = bool(other) and all(k == d['key'] for k in other)
    assert health_ok and other_ok


def test_versioning_none_prints_one_none(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'], lambda r: r['devices']['warbler'].update(versioning='none', alwaysOn=False))
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    result = run_plan(plan_args(registry, root, running), environment(tmp_path), running['key'])
    lines = result.stdout.splitlines()
    assert result.returncode == 2, result.stderr
    assert {x for x in lines if x.startswith(('+', '-', '~'))} == {f'~folder {fid} versioning: staggered -> none' for fid, _, _ in NODE_FOLDERS}
    assert 'none none' not in result.stdout
    assert lines[-1] == 'drift: 4 changes, 0 removals'


def test_missing_daemon_parameter_prints_absent(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    edit_folder(running, 'shelf', versioning={'type': 'simple', 'params': {'keep': '5'}})
    result = run_plan(plan_args(registry, root, running), environment(tmp_path), running['key'])
    assert result.returncode == 2, result.stderr
    assert [x for x in result.stdout.splitlines() if x.startswith(('+', '-', '~'))] == ['~folder shelf versioning: simple maxAge=<absent> -> staggered-1y staggered maxAge=31536000']
    assert 'None' not in result.stdout


def test_drifted_folder_detail_lines(tmp_path, running):
    registry, reg = make_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    folder = json.loads(request(running, '/rest/config/folders/documents'))
    members = [d for d in folder['devices'] if d['deviceID'] != reg['devices']['vale']['id']]
    members.append({'deviceID': reg['devices']['mica']['id']})
    edit_folder(running, 'documents', devices=members,
                versioning={'type': 'staggered', 'params': {'maxAge': '2592000'}}, syncXattrs=True)
    before = running['config'].read_bytes()
    result = run_plan(plan_args(registry, root, running), environment(tmp_path), running['key'])
    assert result.returncode == 2, result.stderr
    lines = result.stdout.splitlines()
    assert [x for x in lines if x.startswith(('+', '-', '~'))] == [
        '~folder documents +member vale',
        '~folder documents versioning: staggered maxAge=2592000 -> staggered-1y staggered maxAge=31536000',
        '~folder documents syncXattrs: true -> false',
    ]
    assert 'by hand:' not in lines
    assert 'pending: folder documents member mica held at serial 41; removed at a serial above 41' in lines
    assert lines[-1] == 'drift: 3 changes, 0 removals'
    assert running['config'].read_bytes() == before


def answers_with_shelf(tmp_path, **fields):
    answers = valid_answers()
    answers['/rest/config/folders'] = [{'id': 'shelf', 'label': 'shelf', 'type': 'sendreceive', 'path': str(tmp_path / 'shared' / 'shelf'), 'devices': [{'deviceID': NODE_ID}], **fields}]
    answers['/rest/db/ignores'] = {'ignore': [], 'error': None}
    return answers


def assert_one_error(result, expected=None):
    assert result.returncode == 3 and result.stdout == ''
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith('syncthing-converge: error: ')
    assert 'Traceback' not in result.stderr
    if expected is not None: assert lines[0] == 'syncthing-converge: error: ' + expected


def run_listener_plan(tmp_path, answers, registry=None):
    with listener(tmp_path, answers) as d:
        return run_plan(plan_args(registry or FIXTURES / 'registry-before.json', tmp_path, d), environment(tmp_path), d['key'])


@pytest.mark.parametrize(('field', 'value'), [
    ('receiveOnlyChangedFiles', None), ('receiveOnlyChangedDirectories', -1),
    ('receiveOnlyChangedSymlinks', False), ('receiveOnlyChangedDeletes', 1),
    ('state', 'scanning'), ('state', None), ('state', ['idle']), ('error', 'folder error'),
    ('invalid', True), ('errors', 1), ('pullErrors', '0'), ('paused', True),

])
def test_live_plan_requires_clean_receive_only_counts(tmp_path, field, value):
    registry, reg = make_registry(tmp_path, NODE_ID)
    answers = answers_with_shelf(tmp_path, type='receiveonly', paused=value if field == 'paused' else False)
    answers['/rest/db/ignores'] = {'ignore': reg['ignoreSets']['base'], 'error': None}
    answers['/rest/db/completion'] = {'completion': 100, 'needBytes': 0, 'needDeletes': 0,
                                      'remoteState': 'valid', 'sequence': 1}
    answers['/rest/system/connections'] = {'connections': {reg['devices']['vertex']['id']: {'connected': True}}}
    counts = dict.fromkeys(('receiveOnlyChangedFiles', 'receiveOnlyChangedDirectories',
                            'receiveOnlyChangedSymlinks', 'receiveOnlyChangedDeletes'), 0)
    counts['state'] = 'idle'
    if value is None:
        del counts[field]
    else:
        counts[field] = value
    answers['/rest/db/status'] = counts
    result = run_listener_plan(tmp_path, answers, registry)
    assert result.returncode == 4, result.stdout + result.stderr
    assert 'folder shelf:' in result.stderr and field in result.stderr



EMPTY_PEER_HINT = '; a peer whose copy of the folder has never held a file sends no index, so add a file on a sendreceive peer, wait for this node to receive it, then re-run apply'


@pytest.mark.parametrize(('state', 'printed', 'hint'), [
    ('valid', 'valid', EMPTY_PEER_HINT),
    ('notSharing', 'notSharing', ''),
    ('paused', 'paused', ''),
    ('unknown', 'unknown', ''),
    ('\x1b[31mred', 'unrecognised state', ''),
    (None, 'unrecognised state', ''),  # None: the daemon reflects the API key as the state
])
def test_live_plan_refusal_names_each_connected_peer_state_without_its_index(tmp_path, state, printed, hint):
    registry, reg = make_registry(tmp_path, NODE_ID)
    answers = answers_with_shelf(tmp_path, type='receiveonly', paused=False)
    answers['/rest/db/ignores'] = {'ignore': reg['ignoreSets']['base'], 'error': None}
    answers['/rest/db/completion'] = lambda k: {'completion': 100, 'needBytes': 0, 'needDeletes': 0,
                                                'remoteState': k if state is None else state, 'sequence': 0}
    answers['/rest/system/connections'] = {'connections': {reg['devices']['vertex']['id']: {'connected': True}}}
    result = run_listener_plan(tmp_path, answers, registry)
    assert_one_refusal(result, f'folder shelf: no connected sendreceive peer has sent its index for the folder (vertex: {printed}, sequence 0); promotion to sendreceive refused{hint}')

def test_reflected_key_in_my_id_is_not_printed(tmp_path):
    answers = valid_answers()
    answers['/rest/system/status'] = lambda k: {'myID': k}
    assert_one_error(run_listener_plan(tmp_path, answers), 'daemon device ID has an unexpected form')


def test_reflected_key_in_ignores_error_is_not_printed(tmp_path):
    answers = answers_with_shelf(tmp_path)
    answers['/rest/db/ignores'] = lambda k: {'ignore': None, 'error': k}
    assert_one_error(run_listener_plan(tmp_path, answers), 'the daemon returned an error for the ignores of folder shelf')


def test_deeply_nested_answer_exits_3(tmp_path):
    answers = valid_answers()
    answers['/rest/system/status'] = b'[' * 10**6 + b']' * 10**6
    result = run_listener_plan(tmp_path, answers)
    assert_one_error(result)
    assert result.stderr.rstrip().endswith(('is nested too deeply', 'has an unexpected shape'))


@pytest.mark.parametrize('suffix', ['\nsyncthing-converge: error: forged', '\n'], ids=['embedded', 'trailing'])
def test_control_character_in_my_id_prints_one_line(tmp_path, suffix):
    answers = valid_answers()
    answers['/rest/system/status'] = {'myID': NODE_ID + suffix}
    assert_one_error(run_listener_plan(tmp_path, answers), 'daemon device ID has an unexpected form')


@pytest.mark.parametrize('value', [7, False, {'nested': 'x'}, b'{"ignore": null, "error": ' + b'[' * 10**5 + b']' * 10**5 + b'}'], ids=['int', 'false', 'object', 'deep'])
def test_non_string_ignores_error_exits_3(tmp_path, value):
    answers = answers_with_shelf(tmp_path)
    answers['/rest/db/ignores'] = value if isinstance(value, bytes) else {'ignore': None, 'error': value}
    result = run_listener_plan(tmp_path, answers)
    if isinstance(value, bytes):
        assert_one_error(result)
        assert result.stderr.rstrip().endswith(('has an unexpected shape', 'is nested too deeply'))
    else:
        assert_one_error(result, 'daemon answer to GET /rest/db/ignores?folder=shelf has an unexpected shape')


@pytest.mark.parametrize('case', ['folder-id', 'device-name', 'device-trailing', 'label', 'path', 'type', 'ignore', 'version', 'unicode'])
def test_control_character_in_daemon_string_is_refused(tmp_path, case):
    answers = valid_answers()
    path = '/rest/config/folders'
    if case == 'folder-id': answers[path] = [{'id': 'handmade\n-folder forged', 'path': '/x', 'devices': []}]
    elif case in ('device-name', 'device-trailing', 'unicode'):
        path = '/rest/config/devices'
        name = {'device-name': 'x\n+device forged', 'device-trailing': 'x\n', 'unicode': 'x\u2028forged'}[case]
        answers[path] = [{'deviceID': IDS['pad-01'], 'name': name}]
    elif case == 'ignore':
        answers = answers_with_shelf(tmp_path)
        answers['/rest/db/ignores'] = {'ignore': ['a\n~folder shelf -ignore forged']}
        path = '/rest/db/ignores?folder=shelf'
    else:
        fields = {'label': {'label': 'lab\tel'}, 'path': {'path': str(tmp_path / 'shared/shelf') + '\nforged'}, 'type': {'type': 'sendreceive\nforged'}, 'version': {'versioning': {'type': 'staggered', 'params': {'maxAge': '1\nforged'}}}}
        answers = answers_with_shelf(tmp_path, **fields[case])
    assert_one_error(run_listener_plan(tmp_path, answers), f'daemon answer to GET {path} holds a control character')


def test_invalid_http_answer_does_not_print_the_key(tmp_path):
    answers = valid_answers()
    answers['/rest/system/status'] = lambda k: ('raw', b'HTTP/1.1 ' + k.encode() + b'\r\n\r\n')
    assert_one_error(run_listener_plan(tmp_path, answers), 'GET /rest/system/status: the daemon answer is not valid HTTP')


@pytest.mark.parametrize('case', ['ignore-line', 'policy-key'])
def test_registry_string_with_control_character_is_refused(tmp_path, case):
    if case == 'ignore-line':
        registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['ignoreSets']['base'].append('x\n+device forged'))
        result = run_listener_plan(tmp_path, answers_with_shelf(tmp_path), registry)
        expected = '"/ignoreSets/base/6": value holds a control character [invariant: control-character]'
    else:
        registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['versioningPolicies']['staggered-1y'].__setitem__('x\nforged', 1))
        result = run_plan(['--registry', registry, '--node', 'warbler', '--config', tmp_path / 'missing'], environment(tmp_path))
        expected = '"/versioningPolicies/staggered-1y/x\\nforged": key holds a control character [invariant: control-character]'
    assert_one_error(result, expected)


def test_reflected_key_in_config_value_is_not_printed(tmp_path):
    answers = valid_answers()
    answers['/rest/config/options'] = lambda k: {'localAnnounceEnabled': k}
    assert_one_error(run_listener_plan(tmp_path, answers), 'a plan line holds the API key; refused')


def test_config_address_with_control_character_is_refused(tmp_path):
    key = 'stkey' + secrets.token_hex(16)
    config = tmp_path / 'config.xml'
    config.write_text(f'<configuration><gui tls="false"><address>[::1%x\nforged]:1</address><apikey>{key}</apikey></gui></configuration>')
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler', '--config', config, '--wait', '1'], environment(tmp_path), key)
    assert_one_error(result, 'config GUI address holds a control character')


@pytest.mark.parametrize('char', ['\u202e', '\u200b'], ids=['bidi', 'zero-width'])
def test_registry_bidi_or_zero_width_string_is_refused_without_daemon(tmp_path, char):
    registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['ignoreSets']['base'].append('x' + char + 'y'))
    result = run_plan(['--registry', registry, '--node', 'warbler', '--config', tmp_path / 'missing'],
                      environment(tmp_path))
    assert_one_error(result, '"/ignoreSets/base/6": value holds a control character [invariant: control-character]')


def test_deep_registry_is_refused_without_daemon(tmp_path):
    text = '[' * 10**6 + ']' * 10**6
    with pytest.raises(RecursionError):
        json.loads(text)
    registry = tmp_path / 'deep.json'
    registry.write_text(text)
    files = set(tmp_path.iterdir())

    result = run_plan(['--registry', registry, '--node', 'warbler', '--config', tmp_path / 'missing'],
                      environment(tmp_path))

    assert_one_error(result, '/: JSON is nested too deeply [invariant: schema]')
    assert registry.read_text() == text
    assert set(tmp_path.iterdir()) == files


def test_equal_deep_lists_in_registry_are_refused_without_daemon(tmp_path):
    # json.loads parses this depth; comparing the two equal lists for uniqueItems would recurse.
    reg = json.loads((FIXTURES / 'registry-before.json').read_text())
    reg['retired']['folders'] = ['@@', '@@']
    text = canonical(reg).replace('"@@"', '[' * 10**5 + ']' * 10**5)
    registry = tmp_path / 'deep.json'
    registry.write_text(text)
    files = set(tmp_path.iterdir())

    result = run_plan(['--registry', registry, '--node', 'warbler', '--config', tmp_path / 'missing'],
                      environment(tmp_path))

    assert_one_error(result, '/: JSON is nested too deeply [invariant: schema]')
    assert registry.read_text() == text
    assert set(tmp_path.iterdir()) == files


def test_sync_root_with_two_leading_slashes_keeps_the_slice(tmp_path):
    root = '//' + str(tmp_path / 'root').lstrip('/')
    missing = tmp_path / 'missing'
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler',
                       '--sync-root', root, '--config', missing], environment(tmp_path))
    assert_one_error(result)
    assert 'is not inside the sync root' not in result.stderr
    assert str(missing) in result.stderr


def loose_tool(tmp_path):
    """Copy the tool with a path pattern that admits the test paths.

    The looser schema lets paths that the shipped schema rejects reach desired_slice.
    """
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'syncthing_converge.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema = json.loads((ROOT / 'registry.schema.json').read_text())
    schema['$defs']['folderRow']['properties']['path']['pattern'] = '^.+$'
    (tool / 'registry.schema.json').write_text(json.dumps(schema))
    return tool / 'syncthing_converge.py'


def run_tool_plan(tool, registry, tmp_path):
    missing = tmp_path / 'missing'
    args = ['plan', '--registry', registry, '--node', 'warbler', '--sync-root', tmp_path / 'root', '--config', missing]
    result = subprocess.run([sys.executable, '-B', str(tool), *map(str, args)], capture_output=True, text=True, timeout=60, env=environment(tmp_path))
    return result, missing


@pytest.mark.parametrize('path', ['../outside', '../root-evil', 'shared/../..', 'shared/..', '.', '/etc/abs'])
def test_folder_path_outside_sync_root_is_refused(tmp_path, path):
    registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['folders']['shelf'].__setitem__('path', path))
    shipped, _ = run_tool_plan(CONVERGE, registry, tmp_path)
    assert_one_error(shipped)
    assert '/folders/shelf/path: pattern [invariant: schema]' in shipped.stderr
    result, missing = run_tool_plan(loose_tool(tmp_path), registry, tmp_path)
    assert_one_error(result, 'folder "shelf": path is not inside the sync root')
    assert str(missing) not in result.stderr


def test_loose_tool_passes_a_path_inside_the_sync_root(tmp_path):
    registry, _ = make_registry(tmp_path, NODE_ID, lambda r: r['folders']['shelf'].__setitem__('path', 'shared/../shelf-2'))
    result, missing = run_tool_plan(loose_tool(tmp_path), registry, tmp_path)
    assert_one_error(result)
    assert str(missing) in result.stderr


def run_apply(args, env, key=None):
    result = subprocess.run([sys.executable, str(CONVERGE), 'apply', *map(str, args)],
                            capture_output=True, text=True, timeout=60, env=env, cwd=env['HOME'])
    assert not (key and key in result.stdout + result.stderr), 'the API key appears in apply output'
    return result


def apply_args(registry, root, d, state):
    return plan_args(registry, root, d) + ['--state-dir', state]


def make_apply_registry(tmp_path, node_id, edit=None):
    def apply_options(reg):
        reg['options']['maxFolderConcurrency'] = 2
        # Ordinary apply fixtures exercise plain exclusions. The deletion
        # modifier on the estate policy has its own digest test below.
        rules = reg['ignoreSets']['base']
        rules[rules.index('(?d).fseventsd')] = '.fseventsd'
        if edit:
            edit(reg)

    return make_registry(tmp_path, node_id, apply_options)


def assert_one_refusal(result, expected):
    assert result.returncode == 4 and result.stdout == ''
    assert result.stderr.splitlines() == ['syncthing-converge: error: ' + expected]


def state_doc(state):
    return json.loads((state / 'state.json').read_text())


def write_state_doc(state, serial, paused=(), markers=(), owned=None):
    doc = {'schema': 1, 'node': 'warbler', 'serial': serial, 'pausedDevices': list(paused), 'memberMarkers': list(markers)}
    if owned is not None:
        doc.update(schema=2, ownedPauses=list(owned))
    state.mkdir(mode=0o700)
    (state / 'state.json').write_text(canonical(doc))


def wait_until(fn, timeout):
    deadline = time.monotonic() + timeout
    while not fn():
        assert time.monotonic() < deadline, f'condition did not become true within {timeout}s'
        time.sleep(0.5)


def completion(d, fid):
    return json.loads(request(d, '/rest/db/completion?folder=' + fid))


def state_changes(d, fid):
    """Every state change of one folder since the first call, one per line. The first call opens the event subscription and returns nothing."""
    events = json.loads(request(d, '/rest/events?events=StateChanged&since=0&timeout=1'))
    return ''.join(f"\n{e['time']} {fid}: {e['data']['from']} -> {e['data']['to']}" for e in events if e['data'].get('folder') == fid)


def listen_address(d):
    return json.loads(request(d, '/rest/config/options'))['listenAddresses'][0]


def retire_device(reg, name, serial):
    row = reg['devices'].pop(name)
    for members in reg['groups'].values():
        if name in members:
            members.remove(name)
    for folder in reg['folders'].values():
        folder['members'].pop(name, None)
    reg['retired']['devices'].append({'id': row['id'], 'name': name, 'retiredOn': '2026-11-25'})
    reg['serial'] = serial


def leave_folder(reg, fid, name, serial):
    del reg['folders'][fid]['members'][name]
    reg['serial'] = serial


@contextlib.contextmanager
def recording_proxy(tmp_path, d, fault=None, rewrite=None):
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def forward(self):
            size = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(size) if size else None
            seen.append((self.command, self.path, json.loads(body) if body else None))
            code = fault(self.command, self.path) if fault else None
            if code is not None:
                self.send_response(code)
                self.end_headers()
                self.wfile.write(b'{}' if code == 200 else b'injected fault')
                return
            headers = {name: self.headers[name] for name in ('X-API-Key', 'Content-Type') if name in self.headers}
            req = urllib.request.Request(f'http://127.0.0.1:{d["port"]}{self.path}',
                                         data=body, headers=headers, method=self.command)
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            try:
                response = opener.open(req, timeout=10)
            except urllib.error.HTTPError as e:
                response = e
            with response:
                payload = response.read()
                if rewrite and response.code == 200:
                    payload = rewrite(self.command, self.path, payload)
                self.send_response(response.code)
                if 'Content-Type' in response.headers:
                    self.send_header('Content-Type', response.headers['Content-Type'])
                self.end_headers()
                self.wfile.write(payload)

        do_GET = do_PUT = do_PATCH = do_POST = do_DELETE = forward

        def log_message(self, format, *args):
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    config = tmp_path / 'proxy-config.xml'
    try:
        config.write_text(f'<configuration><gui tls="false"><address>127.0.0.1:{server.server_port}</address><apikey>{d["key"]}</apikey></gui></configuration>')
        yield {'config': config, 'key': d['key'], 'seen': seen}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


def swallow_patch(path):
    return lambda method, request_path: 200 if (method, request_path) == ('PATCH', path) else None


def add_hand_added_device(d, device_id, name='handmade'):
    request(d, '/rest/config/devices/' + device_id, 'PUT',
            {'deviceID': device_id, 'name': name, 'addresses': [f'tcp://127.0.0.1:{free_port()}']})


def add_handmade_folder(d, root):
    path = root / 'handmade'
    path.mkdir()
    request(d, '/rest/config/folders/handmade', 'PUT', {
        'id': 'handmade', 'label': 'Hand made', 'path': str(path), 'type': 'sendreceive',
        'devices': [{'deviceID': d['my_id']}, {'deviceID': IDS['pad-01']}],
    })
    return path


def configured_devices(d):
    return {row['deviceID']: row for row in json.loads(request(d, '/rest/config/devices'))}


def configured_folders(d):
    return {row['id']: row for row in json.loads(request(d, '/rest/config/folders'))}


def apply_request_allowed(method, path):
    if (method, path) in {
        ('GET', '/rest/noauth/health'), ('GET', '/rest/system/status'),
        ('GET', '/rest/system/connections'),
        ('GET', '/rest/config/options'), ('PATCH', '/rest/config/options'),
        ('GET', '/rest/config/devices'), ('GET', '/rest/config/folders'),
    }:
        return True
    if method in ('GET', 'PUT', 'PATCH', 'DELETE') and path.startswith('/rest/config/devices/'):
        parts = path.removeprefix('/rest/config/devices/').split('-')
        return len(parts) == 8 and all(len(part) == 7 and set(part) <= set('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for part in parts)
    allowed_segment = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~%-')
    if method == 'GET' and path.startswith('/rest/db/completion?folder=') and '&device=' in path:
        folder, _, device = path.removeprefix('/rest/db/completion?folder=').partition('&device=')
        parts = device.split('-')
        return (bool(folder) and set(folder) <= allowed_segment and len(parts) == 8
                and all(len(part) == 7 and set(part) <= set('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for part in parts))
    for prefix, verbs in [
        ('/rest/config/folders/', ('GET', 'PUT', 'PATCH', 'DELETE')),
        ('/rest/db/ignores?folder=', ('GET', 'POST')),
        ('/rest/db/completion?folder=', ('GET',)),
        ('/rest/db/status?folder=', ('GET',)),
        ('/rest/db/localchanged?page=1&perpage=1&folder=', ('GET',)),
    ]:
        if method in verbs and path.startswith(prefix):
            suffix = path.removeprefix(prefix)
            return bool(suffix) and set(suffix) <= allowed_segment and (
                prefix != '/rest/config/folders/' or suffix not in ('.', '..'))
    return False


def assert_apply_body_has_no_forbidden_key(body):
    if isinstance(body, dict):
        assert body.keys().isdisjoint({'gui', 'ldap', 'apiKey', 'password', 'user'})
        for value in body.values():
            assert_apply_body_has_no_forbidden_key(value)
    elif isinstance(body, list):
        for value in body:
            assert_apply_body_has_no_forbidden_key(value)


def test_apply_then_plan_is_clean_on_fresh_daemon(tmp_path, running):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)
    result = run_apply(apply_args(registry, root, running, state), env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    assert lines[0] == 'apply: node warbler  serial 41'
    assert lines[-2:] == ['writes: 12 changes, 0 removals, 0 pending', 'read-back: clean']
    plan = run_plan(plan_args(registry, root, running), env, running['key'])
    assert plan.returncode == 0, plan.stderr
    assert plan.stdout == 'plan: node warbler  serial 41\nno change\n'
    assert state_doc(state) == {'schema': 2, 'ownedPauses': [], 'node': 'warbler', 'serial': 41, 'pausedDevices': [], 'memberMarkers': []}
    assert (state / 'state.json').stat().st_mode & 0o777 == 0o600
    assert state.stat().st_mode & 0o777 == 0o700
    assert {p.name for p in state.iterdir()} == {'state.json', 'ignore-backups'}
    backups = list((state / 'ignore-backups').iterdir())
    assert {p.name for p in backups} == {f'warbler.{fid}.absent' for fid, _, _ in NODE_FOLDERS}
    assert all(p.read_bytes() == b'' and p.stat().st_mode & 0o777 == 0o600 for p in backups)


@pytest.mark.parametrize('marker', ['absent', 'symlink'])
def test_new_folder_with_unmarked_data_requires_manual_adoption(tmp_path, running, marker):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    root, state = (tmp_path / 'sync').resolve(), tmp_path / 'state'
    folder = root / 'shared' / 'shelf'
    folder.mkdir(parents=True)
    data = folder / 'original'
    data.write_bytes(b'old local content')
    if marker == 'symlink':
        (folder / '.stfolder').symlink_to(data)
    args = apply_args(registry, root, running, state)
    initial = configured_folders(running)
    for run in (run_plan, run_apply):
        result = run(args, environment(tmp_path), running['key'])
        assert result.returncode == 4, result.stdout + result.stderr
        assert 'folder shelf: non-empty path' in result.stderr and 'adopt by hand' in result.stderr
        assert configured_folders(running) == initial
        assert data.read_bytes() == b'old local content'
        assert not state.exists()


@pytest.mark.parametrize('existing', ['empty', 'marked'])
def test_new_folder_can_adopt_empty_or_marked_directory(tmp_path, running, existing):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    folder = root / 'shared' / 'shelf'
    folder.mkdir(parents=True)
    if existing == 'marked':
        (folder / '.stfolder').mkdir()
        (folder / 'original').write_bytes(b'already managed')
    result = run_apply(apply_args(registry, root, running, tmp_path / 'state'), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert configured_folders(running)['shelf']['path'] == str(folder)


def test_apply_preserves_hand_added_peer_and_its_folder(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    add_hand_added_device(running, IDS['pad-01'])
    path = add_handmade_folder(running, root)
    kept = path / 'keep.txt'
    kept.write_bytes(b'keep these bytes\n')

    result = run_apply(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    lines = result.stdout.splitlines()
    assert f'by hand: device handmade {IDS["pad-01"]} kept for manual review (current shares: handmade)' in lines
    assert 'no change' in lines
    assert IDS['pad-01'] in configured_devices(running)
    assert any(member['deviceID'] == IDS['pad-01'] for member in configured_folders(running)['handmade']['devices'])
    assert path.is_dir() and kept.read_bytes() == b'keep these bytes\n'


def test_apply_preserves_unregistered_devices_and_shares_across_serials(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    added = {IDS['pad-01'], IDS['phone-01']}
    for device_id in sorted(added):
        add_hand_added_device(running, device_id)
    before = configured_devices(running)
    members = configured_folders(running)['shelf']['devices']
    edit_folder(running, 'shelf', syncXattrs=True,
                devices=[*members, *({'deviceID': i} for i in sorted(added))])
    shares = configured_folders(running)['shelf']['devices']
    for serial in (41, 42):
        registry.write_text(canonical({**reg, 'serial': serial}))
        result = run_apply(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert configured_devices(running) == before
        assert configured_folders(running)['shelf']['devices'] == shares
        assert state_doc(state)['pausedDevices'] == []
        assert state_doc(state)['memberMarkers'] == []


def test_apply_refuses_registry_serial_below_stored(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    state = tmp_path / 'state'
    args = apply_args(registry, (tmp_path / 'sync').resolve(), running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stderr
    registry.write_text(canonical({**reg, 'serial': 40}))
    result = run_apply(args, env, running['key'])
    assert_one_refusal(result, f'registry serial 40 is lower than the last applied serial 41 in {state / "state.json"}; refused')
    assert state_doc(state)['serial'] == 41
    registry.write_text(canonical(reg))
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stderr


def test_apply_promotion_waits_for_full_completion(tmp_path, running):
    a = running
    peer = tmp_path / 'peer'
    peer.mkdir()
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)
    with daemon(peer) as b:
        def receive_only(reg):
            reg['devices']['vertex'].update(id=b['my_id'], addresses=[listen_address(b)])
            reg['folders']['shelf']['members']['warbler'] = 'receiveonly'

        registry, reg = make_apply_registry(tmp_path, a['my_id'], receive_only)
        args = apply_args(registry, root, a, state)
        result = run_apply(args, env, a['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        edit_folder(a, 'shelf', minDiskFree={'value': 1000, 'unit': 'TB'})
        peer_shelf = peer / 'shelf'
        peer_shelf.mkdir()
        (peer_shelf / 'from-peer').write_bytes(b'x' * (64 * 1024))
        request(b, '/rest/config/devices/' + a['my_id'], 'PUT',
                {'deviceID': a['my_id'], 'name': 'warbler', 'addresses': [listen_address(a)]})
        request(b, '/rest/config/folders/shelf', 'PUT', {
            'id': 'shelf', 'label': 'shelf', 'path': str(peer_shelf), 'type': 'sendreceive',
            'devices': [{'deviceID': b['my_id']}, {'deviceID': a['my_id']}],
        })
        wait_until(lambda: completion(a, 'shelf')['completion'] < 100, 60)

        reg['serial'] = 42
        reg['folders']['shelf']['members']['warbler'] = 'sendreceive'
        registry.write_text(canonical(reg))
        result = run_apply(args, env, a['key'])
        assert result.returncode == 4 and result.stdout == ''
        lines = result.stderr.splitlines()
        assert len(lines) == 1
        assert lines[0].startswith('syncthing-converge: error: folder shelf: this node is at ')
        assert lines[0].endswith('promotion to sendreceive refused')
        assert configured_folders(a)['shelf']['type'] == 'receiveonly'
        assert state_doc(state)['serial'] == 41

        edit_folder(a, 'shelf', minDiskFree={'value': 1, 'unit': '%'})
        wait_until(lambda: completion(a, 'shelf')['completion'] == 100
                   and json.loads(request(a, '/rest/db/status?folder=shelf'))['state'] == 'idle', 120)
        result = run_apply(args, env, a['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert configured_folders(a)['shelf']['type'] == 'sendreceive'
        assert state_doc(state)['serial'] == 42


def reviewed_removal_digest(args, env, key):
    plan = run_plan(args, env, key)
    assert plan.returncode == 2, plan.stderr
    digest = re.search(r'^approval: --allow-removals ([0-9a-f]{64})$', plan.stdout, re.M)
    assert digest is not None, plan.stdout
    return digest.group(1)


def test_membership_budget_and_digest(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    for name in ('vista', 'vertex'):
        leave_folder(reg, 'shelf', name, 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env, key = environment(tmp_path), running['key']
    assert run_apply(args, env, key).returncode == 0
    registry.write_text(canonical({**reg, 'serial': 43}))
    digest = reviewed_removal_digest(args, env, key)
    before = configured_folders(running)
    assert run_apply(args, env, key).returncode == 4
    assert configured_folders(running) == before
    peer = reg['devices']['vista']['id']
    request(running, '/rest/config/devices/' + peer, 'PATCH', {'name': 'renamed'})
    assert run_apply([*args, '--allow-removals', digest], env, key).returncode == 4
    assert configured_folders(running) == before
    request(running, '/rest/config/devices/' + peer, 'PATCH', {'name': 'vista'})
    registry.write_text(canonical({**reg, 'serial': 44}))
    assert run_apply([*args, '--allow-removals', digest], env, key).returncode == 4
    assert configured_folders(running) == before
    fresh = reviewed_removal_digest(args, env, key)
    assert run_apply([*args, '--allow-removals', fresh], env, key).returncode == 0


@pytest.mark.parametrize('retired', [True, False], ids=['retired', 'registered-outside-slice'])
def test_three_due_devices_require_one_reviewed_batch(tmp_path, running, retired):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env, key = environment(tmp_path), running['key']
    converge_by_hand(running, reg, root)
    args = apply_args(registry, root, running, state)
    names = ('pad-01', 'phone-01', 'tundra')
    ids = {IDS[name] for name in names}
    for name in names:
        device_id = IDS[name]
        add_hand_added_device(running, device_id)
        if retired:
            reg['retired']['devices'].append({'name': name, 'id': device_id, 'retiredOn': '2026-11-25'})
        else:
            reg['devices'][name] = {**reg['devices']['vertex'], 'id': device_id}
    reg['serial'] = 42
    registry.write_text(canonical(reg))
    assert run_apply(args, env, key).returncode == 0
    assert all(configured_devices(running)[i]['paused'] for i in ids)
    pending = run_plan(args, env, key)
    assert pending.returncode == 0, pending.stderr
    assert sum(line.startswith('pending: device ') for line in pending.stdout.splitlines()) == 3
    registry.write_text(canonical({**reg, 'serial': 43}))
    state_before = (state / 'state.json').read_bytes()
    assert run_apply(args, env, key).returncode == 4
    assert ids <= configured_devices(running).keys()
    assert (state / 'state.json').read_bytes() == state_before
    digest = reviewed_removal_digest(args, env, key)
    assert run_apply([*args, '--allow-removals', digest], env, key).returncode == 0
    assert ids.isdisjoint(configured_devices(running))


def test_apply_retired_device_is_paused_then_removed(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f'pending: device vertex {device_id} paused at serial 42; removed at a serial above 42' in result.stdout.splitlines()
    assert configured_devices(running)[device_id]['paused'] is True
    assert state_doc(state)['pausedDevices'] == [{'id': device_id, 'serial': 42}]
    assert any(row['deviceID'] == device_id for row in configured_folders(running)['shelf']['devices'])

    registry.write_text(canonical({**reg, 'serial': 43}))
    digest = reviewed_removal_digest(args, env, running['key'])
    result = run_apply([*args, '--allow-removals', digest], env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f'-device vertex {device_id}' in result.stdout.splitlines()
    assert device_id not in configured_devices(running)
    assert state_doc(state)['pausedDevices'] == []
    assert not any(row['deviceID'] == device_id for row in configured_folders(running)['shelf']['devices'])


@pytest.mark.parametrize('malformed', ['missing-members', 'duplicate-folder', 'duplicate-member'])
def test_incomplete_removal_inventory_refuses_before_writes(tmp_path, running, malformed):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    def change_folders(method, path, payload):
        if (method, path) != ('GET', '/rest/config/folders'):
            return payload
        folders = json.loads(payload)
        if malformed == 'missing-members':
            del folders[0]['devices']
        elif malformed == 'duplicate-folder':
            folders.append(folders[0])
        else:
            folders[0]['devices'].append(folders[0]['devices'][0])
        return json.dumps(folders).encode()
    state = tmp_path / 'state'
    with recording_proxy(tmp_path, running, rewrite=change_folders) as proxy:
        args = apply_args(registry, root, proxy, state)
        for run in (run_plan, run_apply):
            result = run(args, environment(tmp_path), proxy['key'])
            assert_one_error(result, 'daemon answer to GET /rest/config/folders has an unexpected shape')
        assert all(method == 'GET' for method, _, _ in proxy['seen'])
    assert not state.exists()


@pytest.mark.parametrize('change', ['unpause', 'rename', 'new-share'])
def test_due_device_delete_rechecks_peer_and_memberships(tmp_path, running, change):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)
    converge_by_hand(running, reg, root)
    device_id = IDS['pad-01']
    endpoint = '/rest/config/devices/' + device_id
    add_hand_added_device(running, device_id)
    reg['retired']['devices'].append({'id': device_id, 'name': 'pad-01', 'retiredOn': '2026-11-25'})
    registry.write_text(canonical(reg))
    result = run_apply(apply_args(registry, root, running, state), env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert configured_devices(running)[device_id]['paused'] is True
    registry.write_text(canonical({**reg, 'serial': reg['serial'] + 1}))

    def operator_edit(method, path):
        if (method, path) == ('GET', endpoint):
            if change == 'new-share':
                members = configured_folders(running)['shelf']['devices']
                edit_folder(running, 'shelf', devices=[*members, {'deviceID': device_id}])
            else:
                changes = {'paused': False} if change == 'unpause' else {'name': 'edited'}
                request(running, endpoint, 'PATCH', changes)

    with recording_proxy(tmp_path, running, fault=operator_edit) as proxy:
        result = run_apply(apply_args(registry, root, proxy, state), env, proxy['key'])
    assert result.returncode == 4, result.stdout + result.stderr
    assert 'changed since review; re-plan' in result.stderr
    assert ('DELETE', endpoint, None) not in proxy['seen']
    assert device_id in configured_devices(running)
    if change == 'new-share':
        assert any(m['deviceID'] == device_id for m in configured_folders(running)['shelf']['devices'])


@pytest.mark.parametrize('method', ['PATCH', 'PUT', 'DELETE'])
def test_apply_rechecks_folder_before_writing_reviewed_row(tmp_path, running, method):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    fid = 'shelf'
    if method == 'PATCH':
        peer = reg['devices']['vista']['id']
        members = configured_folders(running)[fid]['devices']
        edit_folder(running, fid, devices=[m for m in members if m['deviceID'] != peer])
    elif method == 'PUT':
        reg['folders'][fid]['members']['warbler'] = 'receiveonly'
        registry.write_text(canonical(reg))
        version = {'type': 'staggered', 'params': {'maxAge': '86400'}}
        edit_folder(running, fid, type='receiveonly', versioning=version)
    else:
        fid = 'handmade'
        path = root / fid
        path.mkdir()
        request(running, '/rest/config/folders/' + fid, 'PUT', {
            'id': fid, 'label': fid, 'path': str(path), 'type': 'sendreceive',
            'devices': [{'deviceID': running['my_id']}],
        })
    endpoint = '/rest/config/folders/' + fid

    def operator_edit(verb, path):
        if (verb, path) == ('GET', endpoint):
            edit_folder(running, fid, label='operator edit')

    with recording_proxy(tmp_path, running, fault=operator_edit) as proxy:
        args = apply_args(registry, root, proxy, tmp_path / 'state')
        result = run_apply(args, environment(tmp_path), proxy['key'])
    assert result.returncode == 4, result.stdout + result.stderr
    assert f'folder {fid}: config changed since review; re-plan' in result.stderr
    assert not any((verb, path) == (method, endpoint) for verb, path, _ in proxy['seen'])
    assert configured_folders(running)[fid]['label'] == 'operator edit'


def test_apply_folder_leave_is_marked_then_removed(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vista']['id']
    before = configured_folders(running)['shelf']['devices']
    leave_folder(reg, 'shelf', 'vista', 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'pending: folder shelf member vista held at serial 42; removed at a serial above 42' in result.stdout.splitlines()
    assert configured_folders(running)['shelf']['devices'] == before
    assert state_doc(state)['memberMarkers'] == [{'folder': 'shelf', 'id': device_id, 'serial': 42}]

    registry.write_text(canonical({**reg, 'serial': 43}))
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert configured_folders(running)['shelf']['devices'] == [row for row in before if row['deviceID'] != device_id]
    assert device_id in configured_devices(running)
    assert state_doc(state)['memberMarkers'] == []


def test_apply_read_back_mismatch_exits_5(tmp_path, running):
    registry, _ = make_apply_registry(tmp_path, running['my_id'], lambda reg: reg['options'].update(noSuchOption=True))
    state = tmp_path / 'state'
    args = apply_args(registry, (tmp_path / 'sync').resolve(), running, state)
    result = run_apply(args, environment(tmp_path), running['key'])
    assert result.returncode == 5, result.stdout + result.stderr
    assert result.stderr.splitlines() == [
        'syncthing-converge: error: read-back differs from the registry slice: ~option noSuchOption: <absent> -> true',
    ]
    assert 'read-back: clean' not in result.stdout
    assert not (state / 'state.json').exists()


@pytest.mark.parametrize('lost', ['manual-device', 'manual-member', 'manual-pause', 'fsPath', 'cleanupIntervalS', 'params'])
def test_read_back_compares_retained_values_to_the_reviewed_write(tmp_path, running, lost):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    manual = IDS['pad-01']
    add_hand_added_device(running, manual)
    vertex = reg['devices']['vertex']['id']
    request(running, '/rest/config/devices/' + vertex, 'PATCH', {'paused': True})
    shelf = configured_folders(running)['shelf']
    old = {**shelf['versioning'], 'fsPath': '../custom-archive', 'cleanupIntervalS': 1800,
           'params': {'maxAge': '86400', 'custom': 'preserve'}}
    edit_folder(running, 'shelf', devices=[*shelf['devices'], {'deviceID': manual}], versioning=old)
    submitted = False

    def observe(method, path):
        nonlocal submitted
        if (method, path) == ('PUT', '/rest/config/folders/shelf'):
            submitted = True

    def lose_value(method, path, payload):
        if not submitted or method != 'GET':
            return payload
        if path == '/rest/config/devices' and lost in ('manual-device', 'manual-pause'):
            devices = json.loads(payload)
            if lost == 'manual-device':
                devices = [row for row in devices if row['deviceID'] != manual]
            else:
                next(row for row in devices if row['deviceID'] == vertex)['paused'] = False
            return json.dumps(devices).encode()
        if path == '/rest/config/folders' and lost not in ('manual-device', 'manual-pause'):
            folders = json.loads(payload)
            stack = next(row for row in folders if row['id'] == 'shelf')
            if lost == 'manual-member':
                stack['devices'] = [row for row in stack['devices'] if row['deviceID'] != manual]
            elif lost == 'params':
                del stack['versioning']['params']['custom']
            else:
                del stack['versioning'][lost]
            return json.dumps(folders).encode()
        return payload

    with recording_proxy(tmp_path, running, fault=observe, rewrite=lose_value) as proxy:
        result = run_apply(apply_args(registry, root, proxy, state), environment(tmp_path), proxy['key'])
    assert submitted
    assert result.returncode == 5, result.stdout + result.stderr
    detail = {'manual-device': 'manually paired device', 'manual-member': 'preserved folder shelf member',
              'manual-pause': 'manual pause on device'}.get(lost, 'versioning field ' + lost)
    assert detail in result.stderr
    assert 'read-back: clean' not in result.stdout
    assert not (state / 'state.json').exists()


@pytest.mark.parametrize(('flags', 'code'), [([], 3), (['--daemon-down-ok'], 0)])
def test_apply_daemon_down_ok_exits_0(tmp_path, flags, code):
    port = free_port()
    key = 'stkey' + secrets.token_hex(16)
    config = tmp_path / 'config.xml'
    config.write_text(f'<configuration><gui tls="false"><address>127.0.0.1:{port}</address><apikey>{key}</apikey></gui></configuration>')
    state = tmp_path / 'state'
    args = apply_args(FIXTURES / 'registry-before.json', tmp_path, {'config': config}, state)
    start = time.monotonic()
    result = run_apply([*args, '--wait', '1', *flags], environment(tmp_path), key)
    assert result.returncode == code and result.stdout == ''
    assert result.stderr == f'syncthing-converge: warning: no answer from the Syncthing daemon at 127.0.0.1:{port} within 1s\n'
    assert time.monotonic() - start < 10
    assert not state.exists()


def test_apply_writes_registry_ignores(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    args = apply_args(registry, (tmp_path / 'sync').resolve(), running, tmp_path / 'state')
    result = run_apply(args, environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    for fid, _, _ in NODE_FOLDERS:
        assert json.loads(request(running, '/rest/db/ignores?folder=' + fid))['ignore'] == reg['ignoreSets']['base']


def policy_digest(args, tmp_path, daemon):
    plan = run_plan(args, environment(tmp_path), daemon['key'])
    assert plan.returncode == 2, plan.stdout + plan.stderr
    match = re.search(r'^approval: --approve-changes ([a-f0-9]{64})$', plan.stdout, re.M)
    assert match, plan.stdout
    return match[1], plan.stdout


def test_version_switch_requires_review_and_keeps_custom_archive(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, archive = tmp_path / 'sync', tmp_path / 'previous-versions'
    converge_by_hand(running, reg, root)
    archive.mkdir()
    previous = archive / time.strftime('report~%Y%m%d-%H%M%S.txt')
    previous.write_bytes(b'older revision')
    edit_folder(running, 'shelf', versioning={'type': 'simple', 'params': {'keep': '12'},
                'fsType': 'basic', 'fsPath': str(archive), 'cleanupIntervalS': 43200})
    args = apply_args(registry, root, running, tmp_path / 'state')
    digest, plan = policy_digest(args, tmp_path, running)
    assert str(archive) in plan and '"kind": "versioning"' in plan
    refused = run_apply(args, environment(tmp_path), running['key'])
    assert refused.returncode == 4
    assert configured_folders(running)['shelf']['versioning']['type'] == 'simple'
    applied = run_apply([*args, '--approve-changes', digest], environment(tmp_path), running['key'])
    assert applied.returncode == 0, applied.stdout + applied.stderr
    version = configured_folders(running)['shelf']['versioning']
    assert (version['fsType'], version['fsPath'], version['cleanupIntervalS']) == ('basic', str(archive), 43200)
    assert version['type'] == 'staggered' and version['params'] == {'maxAge': '31536000'}
    assert previous.read_bytes() == b'older revision'


def test_new_folder_with_deletion_modifier_starts_only_after_ignores(tmp_path, running):
    registry, _ = make_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, root, proxy, state)
        digest, plan = policy_digest(args, tmp_path, proxy)
        assert '(?d).fseventsd' in plan
        refused = run_apply(args, environment(tmp_path), proxy['key'])
        assert refused.returncode == 4
        assert not root.exists() and not state.exists()
        assert all(method == 'GET' for method, _, _ in proxy['seen'])
        applied = run_apply([*args, '--approve-changes', digest], environment(tmp_path), proxy['key'])
        assert applied.returncode == 0, applied.stdout + applied.stderr
    for fid, _, _ in NODE_FOLDERS:
        endpoint = '/rest/config/folders/' + fid
        ignore = '/rest/db/ignores?folder=' + fid
        timeline = [(verb, path) for verb, path, _ in proxy['seen']]
        put = timeline.index(('PUT', endpoint))
        post = timeline.index(('POST', ignore), put)
        check = timeline.index(('GET', ignore), post)
        resume = timeline.index(('PATCH', endpoint), check)
        assert proxy['seen'][put][2]['paused'] is True
        assert proxy['seen'][resume][2] == {'paused': False}
        assert configured_folders(running)[fid]['paused'] is False
        assert (state / 'ignore-backups' / f'warbler.{fid}.absent').is_file()


def test_adopted_ignore_rules_backup_and_digest_bind_original_bytes(tmp_path, running):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    folder = root / 'shared' / 'shelf'
    (folder / '.stfolder').mkdir(parents=True)
    local = folder / '.stignore'
    local.write_bytes(b'private\r\n')
    args = apply_args(registry, root, running, state)
    first, plan = policy_digest(args, tmp_path, running)
    assert 'private' in plan
    original = b'private\n'
    local.write_bytes(original)
    stale = run_apply([*args, '--approve-changes', first], environment(tmp_path), running['key'])
    assert stale.returncode == 4 and local.read_bytes() == original
    assert 'shelf' not in configured_folders(running) and not state.exists()
    digest, _ = policy_digest(args, tmp_path, running)
    applied = run_apply([*args, '--approve-changes', digest], environment(tmp_path), running['key'])
    assert applied.returncode == 0, applied.stdout + applied.stderr
    backup = state / 'ignore-backups' / ('warbler.shelf.' + hashlib.sha256(original).hexdigest())
    assert backup.read_bytes() == original
    assert 'private' not in json.loads(request(running, '/rest/db/ignores?folder=shelf'))['ignore']


def test_interrupted_ignore_install_leaves_new_folder_paused_on_retry(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    endpoint = '/rest/db/ignores?folder=documents'

    def deny_post(method, path):
        if (method, path) == ('POST', endpoint):
            return 403

    with recording_proxy(tmp_path, running, fault=deny_post) as proxy:
        args = apply_args(registry, root, proxy, state)
        failed = run_apply(args, environment(tmp_path), proxy['key'])
        assert failed.returncode == 3 and 'daemon rejected the API key' in failed.stderr
        assert ('POST', endpoint, {'ignore': reg['ignoreSets']['base']}) in proxy['seen']
        folders = configured_folders(running)
        assert set(folders) == {fid for fid, _, _ in NODE_FOLDERS}
        assert all(row['paused'] is True for row in folders.values())
        assert not any(body == {'paused': False} for _, _, body in proxy['seen'])
        assert (state / 'ignore-backups' / 'warbler.documents.absent').read_bytes() == b''
        assert not (state / 'state.json').exists()
    args = apply_args(registry, root, running, state)
    retried = run_apply(args, environment(tmp_path), running['key'])
    assert retried.returncode == 0, retried.stdout + retried.stderr
    for fid, _, _ in NODE_FOLDERS:
        assert configured_folders(running)[fid]['paused'] is True
        assert f'paused: folder {fid}' in retried.stdout
        assert json.loads(request(running, '/rest/db/ignores?folder=' + fid))['ignore'] == reg['ignoreSets']['base']


def test_ignore_readback_mismatch_prevents_new_folder_activation(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    endpoint = '/rest/config/folders/documents'
    ignores = '/rest/db/ignores?folder=documents'

    def stale_rules(method, path, payload):
        if (method, path) == ('GET', ignores):
            return json.dumps({**json.loads(payload), 'ignore': []}).encode()
        return payload

    with recording_proxy(tmp_path, running, rewrite=stale_rules) as proxy:
        args = apply_args(registry, root, proxy, state)
        failed = run_apply(args, environment(tmp_path), proxy['key'])
    assert failed.returncode == 4, failed.stdout + failed.stderr
    assert 'ignore read-back differs before activation' in failed.stderr
    timeline = [(method, path) for method, path, _ in proxy['seen']]
    put = timeline.index(('PUT', endpoint))
    post = timeline.index(('POST', ignores), put)
    assert ('GET', ignores) in timeline[post + 1:]
    assert ('PATCH', endpoint) not in timeline
    assert configured_folders(running)['documents']['paused'] is True
    assert json.loads(request(running, ignores))['ignore'] == reg['ignoreSets']['base']
    assert (state / 'ignore-backups' / 'warbler.documents.absent').read_bytes() == b''
    assert not (state / 'state.json').exists()


def test_acknowledged_unpause_needs_activation_readback(tmp_path, running):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    endpoint = '/rest/config/folders/documents'
    with recording_proxy(tmp_path, running, fault=swallow_patch(endpoint)) as proxy:
        args = apply_args(registry, root, proxy, state)
        failed = run_apply(args, environment(tmp_path), proxy['key'])
    assert failed.returncode == 5, failed.stdout + failed.stderr
    assert 'folder documents: daemon did not confirm activation' in failed.stderr
    assert ('PATCH', endpoint, {'paused': False}) in proxy['seen']
    assert configured_folders(running)['documents']['paused'] is True
    assert 'read-back: clean' not in failed.stdout
    assert (state / 'ignore-backups' / 'warbler.documents.absent').read_bytes() == b''
    assert not (state / 'state.json').exists()


@pytest.mark.parametrize('restore', [False, True], ids=['new-membership', 'restore-paused-member'])
def test_active_folder_requires_ignore_scan_before_peer_can_connect(tmp_path, running, restore):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    converge_by_hand(running, reg, root)
    new_peer = reg['devices']['vertex']['id']
    membership = configured_folders(running)['shelf']['devices']
    if restore:
        assert new_peer in {entry['deviceID'] for entry in membership}
        request(running, '/rest/config/devices/' + new_peer, 'PATCH', {'paused': True})
        state.mkdir(mode=0o700)
        saved = {'schema': 2, 'node': 'warbler', 'serial': reg['serial'], 'ownedPauses': [new_peer],
                 'pausedDevices': [{'id': new_peer, 'serial': reg['serial']}], 'memberMarkers': []}
        (state / 'state.json').write_text(canonical(saved))
    else:
        membership = [entry for entry in membership if entry['deviceID'] != new_peer]
        edit_folder(running, 'shelf', devices=membership)
    post_ignores(running, 'shelf', ['private'])
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, root, proxy, state)
        digest, plan = policy_digest(args, tmp_path, proxy)
        assert 'blocked:' in plan and 'rescan' in plan
        refused = run_apply([*args, '--approve-changes', digest], environment(tmp_path), proxy['key'])
        assert refused.returncode == 4 and 'rescan' in refused.stderr
        assert all(method == 'GET' for method, _, _ in proxy['seen'])
    assert configured_folders(running)['shelf']['devices'] == membership
    if restore:
        assert configured_devices(running)[new_peer]['paused'] is True
        assert state_doc(state) == saved
    else:
        assert not state.exists()


def test_ignore_backup_failure_refuses_all_daemon_writes(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, state = tmp_path / 'sync', tmp_path / 'state'
    converge_by_hand(running, reg, root)
    post_ignores(running, 'shelf', ['private'])
    previous = (root / 'shared' / 'shelf' / '.stignore').read_bytes()
    state.mkdir()
    (state / 'ignore-backups').write_bytes(b'backup directory unavailable')
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, root, proxy, state)
        digest, _ = policy_digest(args, tmp_path, proxy)
        result = run_apply([*args, '--approve-changes', digest], environment(tmp_path), proxy['key'])
    assert result.returncode != 0
    assert all(method == 'GET' for method, _, _ in proxy['seen'])
    assert (root / 'shared' / 'shelf' / '.stignore').read_bytes() == previous
    assert not (state / 'state.json').exists()


def test_apply_refuses_non_loopback_address(tmp_path):
    config = tmp_path / 'config.xml'
    key = 'stkey' + secrets.token_hex(16)
    config.write_text(f'<configuration><gui><address>192.0.2.1:8384</address><apikey>{key}</apikey></gui></configuration>')
    state = tmp_path / 'state'
    args = apply_args(FIXTURES / 'registry-before.json', tmp_path, {'config': config}, state)
    start = time.monotonic()
    result = run_apply(args, environment(tmp_path), key)
    assert_one_error(result, 'daemon address 192.0.2.1:8384 is not loopback; refused')
    assert time.monotonic() - start < 5
    assert not state.exists()


@pytest.mark.parametrize('case', ['not-json', 'array', 'missing', 'extra', 'negative', 'bool', 'node-control', 'duplicate', 'bad-ownership', 'duplicate-ownership'])
def test_apply_refuses_malformed_state_file(tmp_path, running, case):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    state = tmp_path / 'state'
    state.mkdir()
    path = state / 'state.json'
    valid = {'schema': 1, 'node': 'warbler', 'serial': 41, 'pausedDevices': [], 'memberMarkers': []}
    missing = {name: value for name, value in valid.items() if name != 'memberMarkers'}
    record = {'id': reg['devices']['vertex']['id'], 'serial': 41}
    malformed = {
        'not-json': 'not json', 'array': '[]', 'missing': canonical(missing),
        'extra': canonical({**valid, 'extra': None}), 'negative': canonical({**valid, 'serial': -1}),
        'bool': canonical({**valid, 'serial': True}), 'node-control': canonical({**valid, 'node': 'ver\ntex'}),
        'duplicate': canonical({**valid, 'pausedDevices': [record, record]}),
        'bad-ownership': canonical({**valid, 'schema': 2, 'ownedPauses': [123]}),
        'duplicate-ownership': canonical({**valid, 'schema': 2, 'ownedPauses': [record['id'], record['id']]}),
    }
    path.write_text(malformed[case])
    before_state = path.read_bytes()
    before_config = running['config'].read_bytes()
    for run in (run_plan, run_apply):
        result = run(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
        assert_one_error(result, f'state file {path} is malformed; refused')
        assert path.read_bytes() == before_state
        assert running['config'].read_bytes() == before_config


def test_apply_rerun_same_serial_keeps_two_step_pending(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    plan = run_plan(args, env, running['key'])
    assert plan.returncode == 2, plan.stdout + plan.stderr
    assert not state.exists()
    assert '~device vertex paused: false -> true' in plan.stdout
    assert '-device vertex' not in plan.stdout
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    actions = lambda output: [line for line in output.splitlines() if line.startswith(('~', '+', '-', 'pending:'))]
    assert actions(result.stdout) == actions(plan.stdout)
    for _ in range(2):
        before = (state / 'state.json').read_bytes()
        pending = run_plan(args, env, running['key'])
        assert pending.returncode == 0, pending.stdout + pending.stderr
        assert actions(pending.stdout) == [f'pending: device vertex {device_id} paused at serial 42; removed at a serial above 42']
        assert (state / 'state.json').read_bytes() == before
        result = run_apply(args, env, running['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        assert actions(result.stdout) == actions(pending.stdout)
        assert configured_devices(running)[device_id]['paused'] is True
        assert state_doc(state)['pausedDevices'] == [{'id': device_id, 'serial': 42}]


def test_apply_never_touches_device_key_api_key_or_gui(tmp_path, running):
    def identity():
        gui = ET.parse(running['config']).getroot().find('gui')
        return (json.loads(request(running, '/rest/system/status'))['myID'],
                (running['home'] / 'key.pem').read_bytes(), (running['home'] / 'cert.pem').read_bytes(),
                ET.tostring(gui), gui.findtext('apikey'))

    before = identity()
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    args = apply_args(registry, (tmp_path / 'sync').resolve(), running, tmp_path / 'state')
    result = run_apply(args, environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert identity() == before


def test_apply_requests_stay_in_the_allowlist(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, root, proxy, state)
        result = run_apply(args, env, proxy['key'])
        assert result.returncode == 0, result.stdout + result.stderr
        add_hand_added_device(running, IDS['pad-01'])
        add_handmade_folder(running, root)
        shelf = configured_folders(running)['shelf']
        edit_folder(running, 'shelf', devices=[*shelf['devices'], {'deviceID': IDS['pad-01']}])
        registry.write_text(canonical({**reg, 'serial': 42}))
        result = run_apply(args, env, proxy['key'])
        assert result.returncode == 0, result.stdout + result.stderr

    seen = proxy['seen']
    for method, path, body in seen:
        assert apply_request_allowed(method, path), (method, path)
        assert_apply_body_has_no_forbidden_key(body)
    writes = [(method, path) for method, path, _ in seen if method != 'GET']
    assert ('DELETE', '/rest/config/folders/handmade') not in writes
    assert ('DELETE', '/rest/config/devices/' + IDS['pad-01']) not in writes
    assert any(member['deviceID'] == IDS['pad-01'] for member in configured_folders(running)['shelf']['devices'])


def test_apply_refuses_forbidden_request_key(tmp_path, running):
    registry, _ = make_apply_registry(tmp_path, running['my_id'], lambda reg: reg['options'].update(password=True))
    state = tmp_path / 'state'
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, (tmp_path / 'sync').resolve(), proxy, state)
        result = run_apply(args, environment(tmp_path), proxy['key'])
    assert result.returncode == 3
    assert result.stderr == 'syncthing-converge: error: request body for PATCH /rest/config/options holds the key password; refused\n'
    assert proxy['seen'] and all(method == 'GET' for method, _, _ in proxy['seen'])
    assert not state.exists()


@pytest.mark.parametrize('case', ['control', 'key', 'error-key'])
def test_apply_guards_output(tmp_path, running, case):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    if case == 'control':
        reg['ignoreSets']['base'].append('x\n+device forged')
        registry.write_text(canonical(reg))
        expected = '"/ignoreSets/base/6": value holds a control character [invariant: control-character]'
    elif case == 'key':
        request(running, '/rest/config/devices/' + running['my_id'], 'PATCH', {'name': running['key']})
        expected = 'an apply line holds the API key; refused'
    else:
        state = tmp_path / running['key']
        state.mkdir()
        (state / 'state.json').write_text('not json')
        expected = 'the error message holds the API key; refused'
    with recording_proxy(tmp_path, running) as proxy:
        result = run_apply(apply_args(registry, root, proxy, state), environment(tmp_path), proxy['key'])
    assert_one_error(result, expected)
    if case == 'control':
        assert proxy['seen'] == []
    else:
        assert proxy['seen'] and all(method == 'GET' for method, _, _ in proxy['seen'])


@pytest.mark.parametrize('guard', ['guard_apply_line', 'guard_plan_line'])
@pytest.mark.parametrize('line', ['x\udc80y', 'x\ud800', 'x\ny', 'x\u202ey'], ids=['low-surrogate', 'high-surrogate', 'newline', 'bidi'])
def test_output_line_guards_refuse_the_same_characters(guard, line):
    # Both guards call registry_model.unprintable: a control character of CONTROL or a lone surrogate.
    module = converge_module()
    verb = guard.split('_')[1]
    with pytest.raises(module['ConvergeError'], match=f'^an? {verb} line holds a control character; refused$'):
        module[guard](line, 'stkey0123456789abcdef')
    module[guard]('a printable line \u00e9', 'stkey0123456789abcdef')


def test_apply_module_names_no_forbidden_endpoint():
    source = CONVERGE.read_text()
    for path in ('/rest/db/revert', '/rest/db/override', '/rest/system/reset', '/rest/folder/versions',
                 '/rest/config/gui', '/rest/config/ldap', '/rest/system/restart', '/rest/system/shutdown',
                 '/rest/system/pause', '/rest/db/scan', "'/rest/config'", '"/rest/config"'):
        assert path not in source


def converge_module():
    """The module namespace, for a direct call into a guard that no command can reach with the same input."""
    sys.path.insert(0, str(ROOT))
    try:
        return run_path(str(CONVERGE))
    finally:
        sys.path.remove(str(ROOT))


@pytest.mark.parametrize(('method', 'path'), [
    ('DELETE', '/rest/config/folders/..%2Fdevices%2F' + IDS['pad-01']),
    ('DELETE', '/rest/config/folders/..%2fdevices%2f' + IDS['pad-01']),
    ('PUT', '/rest/config/folders/a%2Fb'),
    ('GET', '/rest/config/folders/%2E%2E'),
    ('GET', '/rest/config/folders/%2e'),
], ids=['encoded-slash', 'lower-case-escape', 'one-slash', 'encoded-dot-dot', 'encoded-dot'])
def test_allowlist_refuses_an_encoded_slash_or_dot_segment(method, path):
    module = converge_module()
    with pytest.raises(module['ConvergeError'], match='^' + re.escape(f'request {method} {path} is not in the allowlist; refused') + '$'):
        module['check_request'](method, path, None)


def test_allowlist_keeps_an_escaped_folder_id_without_a_slash():
    # Pin: an escape that is not a slash or a dot segment stays allowed, in the path and in a query.
    check_request = converge_module()['check_request']
    check_request('DELETE', '/rest/config/folders/a%20b', None)
    check_request('GET', '/rest/db/ignores?folder=a%2Fb', None)


@pytest.mark.parametrize('body', [
    {'GUI': {}}, {'Gui': {}}, {'APIKEY': 'x'}, {'devices': [{'Password': 'x'}]}, {'LDAP': {}}, {'USER': 'x'},
    {'u\u017fer': 'x'}, {'pa\u017f\u017fword': 'x'}, {'api\u212aey': 'x'},
], ids=['GUI', 'Gui', 'APIKEY', 'nested-Password', 'LDAP', 'USER', 'long-s-user', 'long-s-password', 'kelvin-apikey'])
def test_forbidden_request_key_is_refused_in_any_case(body):
    module = converge_module()
    name = next(iter(body if 'devices' not in body else body['devices'][0]))
    with pytest.raises(module['ConvergeError'], match=f'^request body for PATCH /rest/config/options holds the key {name}; refused$'):
        module['check_request']('PATCH', '/rest/config/options', body)


def test_forbidden_request_key_inside_a_tuple_is_refused():
    module = converge_module()
    assert list(module['body_keys'](({'gui': 1}, [({'user': 2},)]))) == ['gui', 'user']
    with pytest.raises(module['ConvergeError'], match='^request body for PATCH /rest/config/options holds the key gui; refused$'):
        module['check_request']('PATCH', '/rest/config/options', {'x': ({'gui': 1},)})


@pytest.mark.parametrize('case', ['symlink', 'world-writable'])
def test_write_state_refuses_a_state_directory_that_appears_after_the_first_check(tmp_path, case):
    # Another user who can write the parent places the directory between the check and the write.
    module = converge_module()
    scope = module['write_state'].__globals__
    directory, target, real_guard, calls = tmp_path / 'state', tmp_path / 'real', scope['guard_state_dir'], []

    def guard_then_race(path):
        real_guard(path)
        calls.append(path)
        if len(calls) == 1:
            if case == 'symlink':
                target.mkdir(mode=0o700)
                directory.symlink_to(target)
            else:
                directory.mkdir()
                directory.chmod(0o777)

    scope['guard_state_dir'] = guard_then_race
    try:
        with pytest.raises(module['GuardRefusal'], match='^state directory .* refused$'):
            module['write_state'](str(directory / 'state.json'), 'alpha', 1, {}, {}, set())
    finally:
        scope['guard_state_dir'] = real_guard
    assert not (directory / 'state.json').exists() and not (target / 'state.json').exists()


@pytest.mark.parametrize('case', ['group-readable', 'world-writable', 'symlink', 'dangling-symlink', 'file'])
def test_write_state_refuses_a_state_directory_that_is_not_private(tmp_path, case):
    module = converge_module()
    directory = tmp_path / 'state'
    target = tmp_path / 'real'
    expected = f'state directory {directory} must be private and owned by the current user; refused'
    if case == 'symlink':
        target.mkdir(mode=0o700)
        directory.symlink_to(target)
    elif case == 'dangling-symlink':
        directory.symlink_to(target)
    elif case == 'file':
        directory.write_text('')
    else:
        directory.mkdir()
        directory.chmod(0o750 if case == 'group-readable' else 0o702)
    if 'symlink' in case:
        expected = f'state directory {directory} is a symbolic link; refused'
    before = directory.lstat().st_mode
    with pytest.raises(module['GuardRefusal'], match='^' + re.escape(expected) + '$'):
        module['write_state'](str(directory / 'state.json'), 'warbler', 41, {}, {}, set())
    assert directory.lstat().st_mode == before
    assert not target.exists() or list(target.iterdir()) == []
    assert case == 'file' or 'symlink' in case or list(directory.iterdir()) == []


def test_write_state_keeps_a_private_state_directory(tmp_path):
    # Pin: a directory with mode 0700 and a directory that does not exist are both written.
    write_state = converge_module()['write_state']
    for name in ('existing', 'new'):
        directory = tmp_path / name
        if name == 'existing':
            directory.mkdir(mode=0o700)
        write_state(str(directory / 'state.json'), 'warbler', 41, {}, {}, set())
        assert directory.stat().st_mode & 0o777 == 0o700
        assert state_doc(directory)['serial'] == 41


@pytest.mark.parametrize('case', ['group-readable', 'symlink'])
def test_apply_refuses_a_state_directory_that_is_not_private_before_any_write(tmp_path, running, case):
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    state = tmp_path / 'state'
    if case == 'symlink':
        (tmp_path / 'real').mkdir(mode=0o700)
        state.symlink_to(tmp_path / 'real')
        expected = f'state directory {state} is a symbolic link; refused'
    else:
        state.mkdir()
        state.chmod(0o750)
        expected = f'state directory {state} must be private and owned by the current user; refused'
    before = running['config'].read_bytes()
    with recording_proxy(tmp_path, running) as proxy:
        result = run_apply(apply_args(registry, (tmp_path / 'sync').resolve(), proxy, state), environment(tmp_path), proxy['key'])
    assert_one_refusal(result, expected)
    assert proxy['seen'] and all(method == 'GET' for method, _, _ in proxy['seen'])
    assert running['config'].read_bytes() == before
    assert list((tmp_path / 'real').iterdir() if case == 'symlink' else state.iterdir()) == []


@pytest.mark.parametrize('direction', ['to-receiveencrypted', 'from-receiveencrypted'])
def test_apply_prints_an_ignores_change_exactly_when_it_sends_one(tmp_path, running, direction):
    # One predicate, the slice type, gates the printed ignores lines and the ignores POST.
    # Syncthing 2 answers 500 to a type change to or from receiveencrypted on an existing folder, and apply
    # sends that PATCH before the POST. The proxy answers the PATCH itself, so apply goes on to its ignores step.
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    converge_by_hand(running, reg, root)
    rules = reg['ignoreSets']['base']
    endpoint = '/rest/config/folders/shelf'
    if direction == 'to-receiveencrypted':
        post_ignores(running, 'shelf', [*rules, 'by-hand'])
        live_type, wanted = 'sendreceive', 'receiveencrypted'
    else:
        folder = configured_folders(running)['shelf']
        request(running, endpoint, 'DELETE')
        (root / 'shared/shelf/.stignore').unlink()
        request(running, endpoint, 'PUT', {**folder, 'type': 'receiveencrypted'})
        live_type, wanted = 'receiveencrypted', 'receiveonly'
    assert configured_folders(running)['shelf']['type'] == live_type
    reg['folders']['shelf']['members']['warbler'] = wanted
    registry.write_text(canonical({**reg, 'serial': 42}))
    env = environment(tmp_path)
    plan = run_plan(plan_args(registry, root, running), env, running['key'])
    with recording_proxy(tmp_path, running, swallow_patch(endpoint)) as proxy:
        result = run_apply(apply_args(registry, root, proxy, tmp_path / 'state'), env, proxy['key'])
    assert (plan.returncode, result.returncode) == (2, 5), plan.stdout + plan.stderr + result.stdout + result.stderr
    lines = result.stdout.splitlines()
    changes = [line for line in lines if line.startswith(('+', '-', '~'))]
    writes = [(method, path, body) for method, path, body in proxy['seen'] if method != 'GET']
    ignores = [line for line in changes if line.startswith(('~folder shelf ignores:', '~folder shelf +ignore ', '~folder shelf -ignore '))]
    patch = ('PATCH', endpoint, {'type': wanted})
    if direction == 'to-receiveencrypted':
        assert (writes, ignores) == ([patch], [])
    else:
        assert writes == [patch, ('POST', '/rest/db/ignores?folder=shelf', {'ignore': rules})]
        assert ignores == [f'~folder shelf ignores: 0 lines -> set base ({len(rules)} lines)', *(f'~folder shelf +ignore {x}' for x in rules)]
    assert changes == [f'~folder shelf type: {live_type} -> {wanted}', *ignores]
    assert lines[-1] == f'writes: {len(changes)} changes, 0 removals, 0 pending'
    assert plan.stdout.splitlines() == ['plan: node warbler  serial 42', *changes, f'drift: {len(changes)} changes, 0 removals']
    # The folder keeps its live type behind the proxy, so the read-back differs. That is the fault the proxy injects.
    assert result.stderr.startswith(f'syncthing-converge: error: read-back differs from the registry slice: ~folder shelf type: {live_type} -> {wanted}')


@pytest.mark.parametrize('already_paused', [False, True])
def test_restored_device_resumes_only_a_tool_owned_pause(tmp_path, running, already_paused):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    original = registry.read_text()
    device_id = reg['devices']['vertex']['id']
    if already_paused:
        request(running, '/rest/config/devices/' + device_id, 'PATCH', {'paused': True})
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert configured_devices(running)[device_id]['paused'] is True
    assert state_doc(state)['ownedPauses'] == ([] if already_paused else [device_id])
    registry.write_text(canonical({**json.loads(original), 'serial': 43}))
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert ('~device vertex paused: true -> false' in result.stdout.splitlines()) == (not already_paused)
    assert configured_devices(running)[device_id]['paused'] is already_paused
    assert state_doc(state)['ownedPauses'] == []
    assert state_doc(state)['pausedDevices'] == []


def test_operator_pause_arriving_before_patch_is_never_claimed(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, state = (tmp_path / 'sync').resolve(), tmp_path / 'state'
    env = environment(tmp_path)
    converge_by_hand(running, reg, root)
    original = registry.read_text()
    device_id = reg['devices']['vertex']['id']
    endpoint = '/rest/config/devices/' + device_id
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))

    def operator_pause(method, path):
        if (method, path) == ('GET', endpoint):
            request(running, endpoint, 'PATCH', {'paused': True})

    with recording_proxy(tmp_path, running, fault=operator_pause) as proxy:
        args = apply_args(registry, root, proxy, state)
        result = run_apply(args, env, proxy['key'])
    assert result.returncode == 4, result.stdout + result.stderr
    assert 'config or pause changed since review' in result.stderr
    assert ('PATCH', endpoint, {'paused': True}) not in proxy['seen']
    assert not (state / 'state.json').exists()
    args = apply_args(registry, root, running, state)
    assert run_apply(args, env, running['key']).returncode == 0
    assert state_doc(state)['ownedPauses'] == []
    registry.write_text(canonical({**json.loads(original), 'serial': 43}))
    assert run_apply(args, env, running['key']).returncode == 0
    assert configured_devices(running)[device_id]['paused'] is True


def test_failed_resume_is_checked_and_permission_is_spent(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    original = registry.read_text()
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    endpoint = '/rest/config/devices/' + device_id
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    env = environment(tmp_path)
    result = run_apply(apply_args(registry, root, running, state), env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert state_doc(state)['ownedPauses'] == [device_id]
    registry.write_text(canonical({**json.loads(original), 'serial': 43}))
    with recording_proxy(tmp_path, running, fault=swallow_patch(endpoint)) as proxy:
        result = run_apply(apply_args(registry, root, proxy, state), env, proxy['key'])
    assert result.returncode == 5, result.stdout + result.stderr
    assert ('PATCH', endpoint, {'paused': False}) in proxy['seen']
    assert '~device vertex paused: true -> false' in result.stderr
    assert state_doc(state)['ownedPauses'] == []
    result = run_apply(apply_args(registry, root, running, state), env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f'by hand: device vertex {device_id} remains paused' in result.stdout.splitlines()
    assert configured_devices(running)[device_id]['paused'] is True


def test_apply_refuses_folder_path_move(tmp_path, running):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    other = tmp_path / 'other'
    other.mkdir()
    edit_folder(running, 'shelf', path=str(other))
    for run in (run_plan, run_apply):
        result = run(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
        assert_one_refusal(result, f'folder shelf: the daemon path {other} is not the registry path {root / "shared/shelf"}; apply does not move a folder; refused')
    assert Path(configured_folders(running)['shelf']['path']) == other
    assert not state.exists()


def test_apply_stale_device_record_restarts_the_delay(tmp_path, running):
    # Fix rule 1 / item 1: a stale pausedDevices record and a live unpaused device -> pause and record S, never remove.
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    write_state_doc(state, 41, paused=[{'id': device_id, 'serial': 41}])
    assert configured_devices(running)[device_id]['paused'] is False
    result = run_apply(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f'pending: device vertex {device_id} paused at serial 42; removed at a serial above 42' in result.stdout.splitlines()
    assert configured_devices(running)[device_id]['paused'] is True
    assert state_doc(state)['pausedDevices'] == [{'id': device_id, 'serial': 42}]


def test_apply_member_marker_is_dropped_by_a_failed_run(tmp_path, running):
    # Fix rule 2 / item 2: a run that sees the member back in the slice drops its marker even when it then fails.
    registry, reg = make_apply_registry(tmp_path, running['my_id'], lambda r: r['options'].update(noSuchOption=True))
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vista']['id']
    write_state_doc(state, 41, markers=[{'folder': 'shelf', 'id': device_id, 'serial': 41}])
    registry.write_text(canonical({**reg, 'serial': 42}))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 5, result.stdout + result.stderr
    assert state_doc(state) == {'schema': 2, 'ownedPauses': [], 'node': 'warbler', 'serial': 41, 'pausedDevices': [], 'memberMarkers': []}
    del reg['options']['noSuchOption']
    leave_folder(reg, 'shelf', 'vista', 43)
    registry.write_text(canonical(reg))
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'pending: folder shelf member vista held at serial 43; removed at a serial above 43' in result.stdout.splitlines()
    assert any(row['deviceID'] == device_id for row in configured_folders(running)['shelf']['devices'])
    assert state_doc(state)['memberMarkers'] == [{'folder': 'shelf', 'id': device_id, 'serial': 43}]


def test_apply_device_record_is_dropped_by_a_failed_run(tmp_path, running):
    # A legacy retirement marker supplies no resume permission, even if a later read-back fails.
    registry, reg = make_apply_registry(tmp_path, running['my_id'], lambda r: r['options'].update(noSuchOption=True))
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    request(running, '/rest/config/devices/' + device_id, 'PATCH', {'paused': True})
    write_state_doc(state, 41, paused=[{'id': device_id, 'serial': 41}])
    registry.write_text(canonical({**reg, 'serial': 42}))
    env = environment(tmp_path)
    with recording_proxy(tmp_path, running) as proxy:
        args = apply_args(registry, root, proxy, state)
        result = run_apply(args, env, proxy['key'])
        assert result.returncode == 5, result.stdout + result.stderr
        assert result.stderr.splitlines() == [
            'syncthing-converge: error: read-back differs from the registry slice: ~option noSuchOption: <absent> -> true',
        ]
        assert state_doc(state) == {'schema': 2, 'ownedPauses': [], 'node': 'warbler', 'serial': 41, 'pausedDevices': [], 'memberMarkers': []}
        assert configured_devices(running)[device_id]['paused'] is True
        del reg['options']['noSuchOption']
        retire_device(reg, 'vertex', 43)
        registry.write_text(canonical(reg))
        result = run_apply(args, env, proxy['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert f'pending: device vertex {device_id} paused at serial 43; removed at a serial above 43' in result.stdout.splitlines()
    assert device_id in configured_devices(running)
    assert state_doc(state)['pausedDevices'] == [{'id': device_id, 'serial': 43}]


def test_apply_pauses_again_and_holds_a_device_unpaused_by_hand_after_step_1(tmp_path, running):
    # D.2 row 6: a device outside the slice, a record at the current serial, and live paused not true.
    # The hand unpause comes after step 1, not during step 2 as in test_due_device_delete_rechecks_peer_and_memberships.
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    retire_device(reg, 'vertex', 42)
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env = environment(tmp_path)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    held = {'schema': 2, 'ownedPauses': [device_id], 'node': 'warbler', 'serial': 42,
            'pausedDevices': [{'id': device_id, 'serial': 42}], 'memberMarkers': []}
    assert state_doc(state) == held
    request(running, '/rest/config/devices/' + device_id, 'PATCH', {'paused': False})
    folders = configured_folders(running)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == [
        'apply: node warbler  serial 42',
        '~device vertex paused: false -> true',
        f'pending: device vertex {device_id} paused at serial 42; removed at a serial above 42',
        'writes: 1 changes, 0 removals, 1 pending',
        'read-back: clean',
    ]
    assert configured_devices(running)[device_id]['paused'] is True
    assert configured_folders(running) == folders
    assert state_doc(state) == held


EARLY_DROP_FAILURE = ['syncthing-converge: error: read-back differs from the registry slice: ~option noSuchOption: <absent> -> true']


@pytest.mark.parametrize('case', ['folder-not-live', 'folder-outside-slice', 'device-outside-slice', 'node-itself', 'member-gone'])
def test_early_step_drops_a_member_marker_that_holds_nothing_even_when_the_run_fails(tmp_path, running, case):
    # D.1, one marker drop condition per case. The early drop write keeps serial 41; the read-back then exits 5.
    registry, reg = make_apply_registry(tmp_path, running['my_id'], lambda r: r['options'].update(noSuchOption=True))
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    vista = reg['devices']['vista']['id']
    leave_folder(reg, 'shelf', 'vista', 42)  # vista stays outside shelf, as when the marker of 41 was written
    member = running['my_id'] if case == 'node-itself' else vista
    write_state_doc(state, 41, markers=[{'folder': 'shelf', 'id': member, 'serial': 41}])
    if case == 'folder-not-live':
        request(running, '/rest/config/folders/shelf', 'DELETE')
        (root / 'shared/shelf/.stfolder').mkdir(exist_ok=True)  # the kept directory is adopted again, not refused
    elif case == 'folder-outside-slice':
        del reg['folders']['shelf']['members']['warbler']
    elif case == 'device-outside-slice':
        retire_device(reg, 'vista', 42)
    elif case == 'member-gone':
        members = configured_folders(running)['shelf']['devices']
        edit_folder(running, 'shelf', devices=[m for m in members if m['deviceID'] != vista])
    registry.write_text(canonical(reg))
    args = apply_args(registry, root, running, state)
    env, key = environment(tmp_path), running['key']
    if case == 'folder-outside-slice':
        args += ['--allow-removals', reviewed_removal_digest(args, env, key)]
    result = run_apply(args, env, key)
    assert result.returncode == 5, result.stdout + result.stderr
    assert result.stderr.splitlines() == EARLY_DROP_FAILURE
    assert state_doc(state) == {'schema': 2, 'ownedPauses': [], 'node': 'warbler', 'serial': 41, 'pausedDevices': [], 'memberMarkers': []}


@pytest.mark.parametrize('case', ['device-gone', 'unknown-to-registry', 'unpaused-by-hand'])
def test_early_step_drops_a_device_record_or_pause_ownership_that_holds_nothing_even_when_the_run_fails(tmp_path, running, case):
    # D.1 device rows and pause ownership. The seeded state is what an apply at 41 writes when it pauses the device.
    registry, reg = make_apply_registry(tmp_path, running['my_id'], lambda r: r['options'].update(noSuchOption=True))
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    if case == 'unknown-to-registry':
        device_id = IDS['pad-01']  # retired at 41; the registry of 42 no longer lists it
        add_hand_added_device(running, device_id)
        reg['serial'] = 42
    else:
        device_id = reg['devices']['vertex']['id']
        retire_device(reg, 'vertex', 42)
    endpoint = '/rest/config/devices/' + device_id
    write_state_doc(state, 41, paused=[{'id': device_id, 'serial': 41}], owned=[device_id])
    if case == 'device-gone':
        request(running, endpoint, 'DELETE')
    elif case == 'unknown-to-registry':
        request(running, endpoint, 'PATCH', {'paused': True})
    else:
        assert configured_devices(running)[device_id]['paused'] is False
    registry.write_text(canonical(reg))
    result = run_apply(apply_args(registry, root, running, state), environment(tmp_path), running['key'])
    assert result.returncode == 5, result.stdout + result.stderr
    assert result.stderr.splitlines() == EARLY_DROP_FAILURE
    # A record survives for any live device outside the slice; pause ownership also needs a registry label and a live pause.
    kept = [] if case == 'device-gone' else [{'id': device_id, 'serial': 41}]
    assert state_doc(state) == {'schema': 2, 'ownedPauses': [], 'node': 'warbler', 'serial': 41, 'pausedDevices': kept, 'memberMarkers': []}


@pytest.mark.parametrize('legacy_marker', [False, True])
def test_manual_pause_survives_plan_and_apply(tmp_path, running, legacy_marker):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    converge_by_hand(running, reg, root)
    device_id = reg['devices']['vertex']['id']
    request(running, '/rest/config/devices/' + device_id, 'PATCH', {'paused': True})
    if legacy_marker:
        write_state_doc(state, 41, paused=[{'id': device_id, 'serial': 41}])
    notice = f'by hand: device vertex {device_id} remains paused'
    with recording_proxy(tmp_path, running) as proxy:
        plan = run_plan(apply_args(registry, root, proxy, state), environment(tmp_path), proxy['key'])
        assert plan.returncode == (2 if legacy_marker else 0), plan.stdout + plan.stderr
        assert notice in plan.stdout.splitlines()
        result = run_apply(apply_args(registry, root, proxy, state), environment(tmp_path), proxy['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert notice in result.stdout.splitlines()
    assert all(method == 'GET' for method, _, _ in proxy['seen'])
    assert configured_devices(running)[device_id]['paused'] is True
    assert state_doc(state)['ownedPauses'] == []


def test_apply_guards_unexpected_answer_shape():
    # Fix rule 4 / item 4: no daemon answer reaches the handler today (§J), so the guard is pinned in the source.
    source = CONVERGE.read_text()
    body = source[source.index('\ndef cmd_live('):]
    body = body[:body.index('\ndef ', 1)]
    assert body.count('except (KeyError, TypeError, AttributeError) as e:') == 2
    assert body.count("raise ConvergeError(f'daemon answers have an unexpected shape ({type(e).__name__})') from None") == 2


def test_apply_checks_every_write_before_the_first(tmp_path, running):
    # Fix rule 5 / item 6: a refused DELETE of folder '..' is caught before any write is sent.
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    state = tmp_path / 'state'
    dotdot = tmp_path / 'dotdot'

    def add_dotdot(method, path, payload):
        if (method, path) != ('GET', '/rest/config/folders'):
            return payload
        rows = json.loads(payload)
        rows.append({'id': '..', 'label': 'dotdot', 'path': str(dotdot), 'type': 'sendreceive',
                     'devices': [{'deviceID': running['my_id']}]})
        return json.dumps(rows).encode()

    with recording_proxy(tmp_path, running, rewrite=add_dotdot) as proxy:
        args = apply_args(registry, (tmp_path / 'sync').resolve(), proxy, state)
        result = run_apply(args, environment(tmp_path), proxy['key'])
    assert_one_error(result, 'request DELETE /rest/config/folders/.. is not in the allowlist; refused')
    assert proxy['seen'] and all(method == 'GET' for method, _, _ in proxy['seen'])
    assert configured_folders(running) == {}
    assert configured_devices(running)[running['my_id']]['name'] == 'fresh-node'
    assert not state.exists()


def test_apply_read_back_waits_for_a_new_folder_with_no_ignores(tmp_path, running):
    # Fix rule 6 / item 5: the read-back GET of a just-added folder retries, even with an empty ignore set.
    registry, _ = make_apply_registry(tmp_path, running['my_id'],
                                      lambda r: r['folders']['photo-proofs'].__setitem__('ignores', 'none'))
    target = ('GET', '/rest/db/ignores?folder=photo-proofs')
    faults = []
    activated = False

    def not_started(method, path):
        nonlocal activated
        if (method, path) == ('PATCH', '/rest/config/folders/photo-proofs'):
            activated = True
        if activated and (method, path) == target and len(faults) < 3:
            faults.append(path)
            return 404
        return None

    with recording_proxy(tmp_path, running, fault=not_started) as proxy:
        args = apply_args(registry, (tmp_path / 'sync').resolve(), proxy, tmp_path / 'state')
        result = run_apply(args, environment(tmp_path), proxy['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines()[-1] == 'read-back: clean'
    assert len(faults) == 3
    requests = [(method, path) for method, path, _ in proxy['seen']]
    assert requests.count(target) >= 4
    assert ('POST', '/rest/db/ignores?folder=photo-proofs') not in requests


def test_apply_refuses_empty_state_dir(tmp_path):
    # Item 7: --state-dir '' is refused with one line before any request.
    with listener(tmp_path, {}) as d:
        args = apply_args(FIXTURES / 'registry-before.json', tmp_path, d, '')
        result = run_apply([*args, '--wait', '1'], environment(tmp_path), d['key'])
        assert d['seen'] == []
    assert_one_error(result, '--state-dir is empty; refused')
    assert not (tmp_path / 'state.json').exists()



def test_argparse_error_with_newline_prints_one_line(tmp_path):
    result = run_plan(['--registry', 'R', '--node', 'warbler', 'x\nsyncthing-converge: error: forged'], environment(tmp_path))
    assert_one_error(result, 'the error message holds a control character; refused')


@pytest.mark.parametrize('case', ['plan-stray', 'plan-missing', 'apply-missing'])
def test_argparse_error_prints_one_line_without_usage(tmp_path, case):
    args = ['--registry', 'R']
    if case == 'plan-stray': args += ['--node', 'warbler', 'x']
    result = (run_apply if case == 'apply-missing' else run_plan)(args, environment(tmp_path))
    expected = 'unrecognized arguments: x' if case == 'plan-stray' else 'the following arguments are required: --node'
    assert_one_error(result, expected)


def test_plan_closed_stdout_exits_3_without_traceback(tmp_path):
    with listener(tmp_path, valid_answers()) as d:
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            result = subprocess.run([sys.executable, str(CONVERGE), 'plan', *map(str, plan_args(FIXTURES / 'registry-before.json', tmp_path, d))], stdout=write_fd, stderr=subprocess.PIPE, env=environment(tmp_path), timeout=60)
        finally:
            os.close(write_fd)
        assert result.returncode == 3
        assert result.stderr == b'syncthing-converge: error: stdout is closed; the plan was not written\n'
        assert d['key'].encode() not in result.stderr


def run_with_closed_fd(tmp_path, command, args, fd):
    # The child starts with fd 1 or fd 2 closed, so Python sets that stream to None.
    kept = {'stderr': subprocess.PIPE} if fd == 1 else {'stdout': subprocess.PIPE}
    return subprocess.run([sys.executable, str(CONVERGE), command, *map(str, args)], preexec_fn=lambda: os.close(fd),
                          timeout=60, env=environment(tmp_path), cwd=tmp_path, **kept)


@pytest.mark.parametrize('fd', [1, 2])
def test_plan_started_with_a_closed_stream_keeps_its_exit_code(tmp_path, fd):
    with listener(tmp_path, valid_answers()) as d:
        args = plan_args(FIXTURES / 'registry-before.json', tmp_path, d)
        expected = run_plan(args, environment(tmp_path), d['key']).returncode
        result = run_with_closed_fd(tmp_path, 'plan', args, fd)
    output = (result.stderr if fd == 1 else result.stdout).decode('utf-8', 'replace')
    assert result.returncode == expected
    assert 'Traceback' not in output
    assert d['key'] not in output


@pytest.mark.parametrize('command', ['plan', 'apply'])
def test_refusal_with_stdout_closed_at_start_prints_one_line(tmp_path, command):
    args = ['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler', '--config', tmp_path / 'missing']
    result = run_with_closed_fd(tmp_path, command, args, 1)
    lines = result.stderr.decode('utf-8', 'replace').splitlines()
    assert result.returncode == 3
    assert len(lines) == 1 and lines[0].startswith('syncthing-converge: error: ')
    assert 'Traceback' not in result.stderr.decode('utf-8', 'replace')


def test_daemon_folder_without_type_is_refused(tmp_path):
    answers = answers_with_shelf(tmp_path)
    del answers['/rest/config/folders'][0]['type']
    result = run_listener_plan(tmp_path, answers)
    assert_one_error(result, 'daemon answer to GET /rest/config/folders has an unexpected shape')
    assert 'None' not in result.stdout + result.stderr


@pytest.mark.parametrize('case', ['non-ascii', 'lone-surrogate'])
def test_plan_output_does_not_depend_on_pythonioencoding(tmp_path, case):
    answers = valid_answers()
    if case == 'non-ascii':
        answers['/rest/config/devices'] = [{'deviceID': IDS['pad-01'], 'name': 'café'}]
    else:
        answers['/rest/config/devices'] = ('[{{"deviceID": "{}", "name": "x\\udc80y"}}]'.format(IDS['pad-01'])).encode()
    with listener(tmp_path, answers) as d:
        result = subprocess.run([sys.executable, str(CONVERGE), 'plan', *map(str, plan_args(FIXTURES / 'registry-before.json', tmp_path, d))], capture_output=True, timeout=60, env={**environment(tmp_path), 'PYTHONIOENCODING': 'ascii'})
        stdout, stderr = result.stdout.decode('utf-8'), result.stderr.decode('utf-8')
        assert d['key'] not in stdout + stderr
        if case == 'non-ascii':
            assert result.returncode == 2 and f"by hand: device café {IDS['pad-01']}" in stdout and stderr == ''
        else:
            assert result.returncode == 3 and stdout == ''
            assert stderr == 'syncthing-converge: error: daemon answer to GET /rest/config/devices holds a control character\n'


@pytest.mark.parametrize('length', [1, 15, 16])
def test_api_key_shorter_than_16_is_refused(tmp_path, length):
    key = '1' if length == 1 else 'stkey' + secrets.token_hex(6)[:length - 5]
    with listener(tmp_path, valid_answers()) as d:
        text = d['config'].read_text().replace(d['key'], key)
        d['config'].write_text(text)
        result = run_plan(plan_args(FIXTURES / 'registry-before.json', tmp_path, d), environment(tmp_path), key)
        if length < 16:
            assert_one_error(result, 'config GUI API key has an unexpected form')
            assert d['seen'] == []
        else:
            assert result.returncode == 2 and result.stdout.splitlines()[-1].startswith('drift:') and result.stderr == ''


@pytest.mark.parametrize('case', ['warning', 'error'])
def test_plan_stderr_never_holds_the_api_key(tmp_path, case):
    key = 'stkey' + secrets.token_hex(16)
    address = f'[::1%{key}]:1' if case == 'warning' else f'{key}:1'
    config = tmp_path / 'config.xml'
    config.write_text(f'<configuration><gui><address>{address}</address><apikey>{key}</apikey></gui></configuration>')
    result = run_plan(['--registry', FIXTURES / 'registry-before.json', '--node', 'warbler', '--config', config, '--wait', '1'], environment(tmp_path), key)
    expected = 'a plan line holds the API key; refused' if case == 'warning' else 'the error message holds the API key; refused'
    assert_one_error(result, expected)


def test_dashless_key_as_my_id_is_refused(tmp_path):
    key = ''.join(secrets.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for _ in range(56))
    dashed = '-'.join(key[i:i + 7] for i in range(0, 56, 7))
    answers = valid_answers()
    answers['/rest/system/status'] = {'myID': dashed}
    with listener(tmp_path, answers) as d:
        d['config'].write_text(d['config'].read_text().replace(d['key'], key))
        result = run_plan(plan_args(FIXTURES / 'registry-before.json', tmp_path, d), environment(tmp_path), key)
        assert_one_error(result, 'daemon device ID has an unexpected form')
        assert dashed not in result.stderr


@pytest.mark.parametrize('char', ['\u202a', '\u202e', '\u2066', '\u2069', '\u200b', '\u200c', '\u200d', '\ufeff'])
def test_bidi_or_zero_width_daemon_string_is_refused(tmp_path, char):
    answers = valid_answers()
    answers['/rest/config/devices'] = [{'deviceID': IDS['pad-01'], 'name': 'x' + char + 'y'}]
    assert_one_error(run_listener_plan(tmp_path, answers), 'daemon answer to GET /rest/config/devices holds a control character')


def peer_connected(a, b):
    row = json.loads(request(a, '/rest/system/connections'))['connections'].get(b['my_id'])
    return bool(row and row['connected'])


def peer_completion(a, fid, b):
    return json.loads(request(a, '/rest/db/completion?folder=' + fid + '&device=' + b['my_id']))


def promotion_registry(tmp_path, a, b):
    # As test_apply_promotion_waits_for_full_completion: vertex is daemon b, warbler starts receiveonly in shelf.
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)

    def receive_only(reg):
        reg['devices']['vertex'].update(id=b['my_id'], addresses=[listen_address(b)])
        reg['folders']['shelf']['members']['warbler'] = 'receiveonly'

    registry, reg = make_apply_registry(tmp_path, a['my_id'], receive_only)
    result = run_apply(apply_args(registry, root, a, state), env, a['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    reg['serial'] = 42
    reg['folders']['shelf']['members']['warbler'] = 'sendreceive'
    registry.write_text(canonical(reg))
    return registry, root, state, env


def connect_peer(a, b):
    request(b, '/rest/config/devices/' + a['my_id'], 'PUT',
            {'deviceID': a['my_id'], 'name': 'warbler', 'addresses': [listen_address(a)]})
    wait_until(lambda: peer_connected(a, b), 60)


def share_shelf_from_peer(peer, a, b):
    peer_shelf = peer / 'shelf'
    peer_shelf.mkdir()
    (peer_shelf / 'from-peer').write_bytes(b'x' * (64 * 1024))
    (peer_shelf / 'edited').write_bytes(b'original')
    request(b, '/rest/config/folders/shelf', 'PUT', {
        'id': 'shelf', 'label': 'shelf', 'path': str(peer_shelf), 'type': 'sendreceive',
        'devices': [{'deviceID': b['my_id']}, {'deviceID': a['my_id']}],
    })


def test_apply_promotion_refused_while_sendreceive_peer_not_connected(tmp_path, running):
    a = running
    peer = tmp_path / 'peer'
    peer.mkdir()
    with daemon(peer) as b:
        registry, root, state, env = promotion_registry(tmp_path, a, b)
    # b has stopped. A running b with no device row for a refuses each dial from a only after the
    # hello exchange, so a shows b as connected for about a second per dial; a stopped b refuses the
    # TCP connection, so the not-connected state holds.
    wait_until(lambda: not peer_connected(a, b), 60)
    assert completion(a, 'shelf')['completion'] == 100  # the hole: no peer index, local view reads 100
    result = run_apply(apply_args(registry, root, a, state), env, a['key'])
    assert_one_refusal(result, 'folder shelf: no sendreceive peer is connected (tank1, vertex, vista); promotion to sendreceive refused')
    assert configured_folders(a)['shelf']['type'] == 'receiveonly'
    assert state_doc(state)['serial'] == 41


def test_apply_promotion_refused_while_connected_peer_index_not_held(tmp_path, running):
    a = running
    peer = tmp_path / 'peer'
    peer.mkdir()
    with daemon(peer) as b:
        registry, root, state, env = promotion_registry(tmp_path, a, b)
        connect_peer(a, b)  # b knows a but does not share shelf: no index can arrive
        wait_until(lambda: peer_completion(a, 'shelf', b)['remoteState'] == 'notSharing', 60)
        assert peer_completion(a, 'shelf', b)['sequence'] == 0
        assert completion(a, 'shelf')['completion'] == 100
        result = run_apply(apply_args(registry, root, a, state), env, a['key'])
        assert_one_refusal(result, 'folder shelf: no connected sendreceive peer has sent its index for the folder (vertex: notSharing, sequence 0); promotion to sendreceive refused')
        assert configured_folders(a)['shelf']['type'] == 'receiveonly'
        assert state_doc(state)['serial'] == 41


def test_apply_promotion_applied_once_peer_index_held(tmp_path, running):
    a = running
    peer = tmp_path / 'peer'
    peer.mkdir()
    with daemon(peer) as b:
        registry, root, state, env = promotion_registry(tmp_path, a, b)
        state_changes(a, 'shelf')
        connect_peer(a, b)
        share_shelf_from_peer(peer, a, b)
        wait_until(lambda: peer_completion(a, 'shelf', b)['remoteState'] == 'valid'
                   and peer_completion(a, 'shelf', b)['sequence'] > 0, 60)
        wait_until(lambda: completion(a, 'shelf')['completion'] == 100
                   and completion(a, 'shelf')['globalBytes'] > 0, 120)
        local = Path(configured_folders(a)['shelf']['path']) / 'from-peer'
        edited = local.with_name('edited')
        wait_until(lambda: local.is_file() and edited.is_file(), 60)
        local.unlink()
        edited.write_bytes(b'locally changed')
        request(a, '/rest/db/scan?folder=shelf', 'POST')
        wait_until(lambda: json.loads(request(a, '/rest/db/status?folder=shelf'))['receiveOnlyChangedDeletes'] > 0, 60)
        refused = run_apply(apply_args(registry, root, a, state), env, a['key'])
        assert refused.returncode == 4
        assert configured_folders(a)['shelf']['type'] == 'receiveonly'
        assert (peer / 'shelf' / 'from-peer').read_bytes() == b'x' * (64 * 1024)
        assert (peer / 'shelf' / 'edited').read_bytes() == b'original'
        def mask_summary_counts(method, path, payload):
            if (method, path) == ('GET', '/rest/db/status?folder=shelf'):
                status = json.loads(payload)
                for field in status:
                    if field.startswith('receiveOnly'):
                        status[field] = 0
                return json.dumps(status).encode()
            return payload

        wait_until(lambda: json.loads(request(a, '/rest/db/status?folder=shelf'))['state'] == 'idle', 60)
        with recording_proxy(tmp_path, a, rewrite=mask_summary_counts) as masked:
            refused = run_apply(apply_args(registry, root, masked, state), env, a['key'])
        assert refused.returncode == 4 and 'local change list is non-empty' in refused.stderr
        assert all(method == 'GET' for method, _, _ in masked['seen'])
        request(a, '/rest/db/revert?folder=shelf', 'POST')
        def reverted_and_idle():
            status = json.loads(request(a, '/rest/db/status?folder=shelf'))
            return local.is_file() and status['receiveOnlyTotalItems'] == 0 and status['state'] == 'idle'

        wait_until(reverted_and_idle, 60)
        # A daemon omitting the receive-only counts cannot authorize the promotion.
        def omit_status(method, path):
            if (method, path) == ('GET', '/rest/db/status?folder=shelf'):
                return 200  # recording_proxy returns an empty JSON object

        with recording_proxy(tmp_path, a, fault=omit_status) as incomplete:
            refused = run_apply(apply_args(registry, root, incomplete, state), env, a['key'])
        assert refused.returncode == 4 and 'missing or invalid receiveOnlyChangedFiles' in refused.stderr
        assert all(method == 'GET' for method, _, _ in incomplete['seen'])
        assert state_doc(state)['serial'] == 41
        for code, message in ((404, 'cannot read local changes'), (200, 'invalid local change list')):
            def fail_localchanged(method, path):
                if (method, path) == ('GET', '/rest/db/localchanged?page=1&perpage=1&folder=shelf'):
                    return code

            with recording_proxy(tmp_path, a, fault=fail_localchanged) as failed:
                refused = run_apply(apply_args(registry, root, failed, state), env, a['key'])
            assert refused.returncode == 4 and message in refused.stderr
            assert all(method == 'GET' for method, _, _ in failed['seen'])
        n_status = 0

        def scan_starts_before_write(method, path, payload):
            nonlocal n_status
            if (method, path) == ('GET', '/rest/db/status?folder=shelf'):
                n_status += 1
                if n_status == 2:
                    return json.dumps({**json.loads(payload), 'state': 'scanning'}).encode()
            return payload

        with recording_proxy(tmp_path, a, rewrite=scan_starts_before_write) as changed:
            refused = run_apply(apply_args(registry, root, changed, state), env, a['key'])
        assert refused.returncode == 4 and 'not idle' in refused.stderr
        assert n_status == 2 and configured_folders(a)['shelf']['type'] == 'receiveonly'
        assert state_doc(state)['serial'] == 41
        # This wait narrows the time in which the folder can leave `idle` before the apply reads it. It does
        # not close it: the guard reads the state after this line. The fixture removes the known cause.
        wait_until(lambda: json.loads(request(a, '/rest/db/status?folder=shelf'))['state'] == 'idle', 60)
        with recording_proxy(tmp_path, a) as proxy:
            result = run_apply(apply_args(registry, root, proxy, state), env, a['key'])
        assert result.returncode == 0, result.stdout + result.stderr + state_changes(a, 'shelf')
        lines = result.stdout.splitlines()
        assert '~folder shelf type: receiveonly -> sendreceive' in lines
        assert lines[-1] == 'read-back: clean'
        assert configured_folders(a)['shelf']['type'] == 'sendreceive'
        assert state_doc(state)['serial'] == 42
        gets = [path for method, path, _ in proxy['seen'] if method == 'GET']
        assert gets.count('/rest/db/status?folder=shelf') == 2
        assert gets.count('/rest/db/localchanged?page=1&perpage=1&folder=shelf') == 2
        assert '/rest/system/connections' in gets
        assert '/rest/db/completion?folder=shelf&device=' + b['my_id'] in gets
        for method, path, body in proxy['seen']:
            assert apply_request_allowed(method, path), (method, path)
            assert_apply_body_has_no_forbidden_key(body)


def test_throwaway_folder_is_scanned_only_on_request(tmp_path, running):
    # The red side: with the daemon defaults, the watcher scans a folder about 10 s after a file change.
    registry, _ = make_apply_registry(tmp_path, running['my_id'])
    result = run_apply(apply_args(registry, (tmp_path / 'sync').resolve(), running, tmp_path / 'state'), environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    folders = configured_folders(running)
    assert folders
    for fid, row in folders.items():
        assert (row['fsWatcherEnabled'], row['rescanIntervalS']) == (False, 0), fid


def test_apply_promotion_refused_without_another_sendreceive_member(tmp_path, running):
    root = (tmp_path / 'sync').resolve()
    state = tmp_path / 'state'
    env = environment(tmp_path)
    registry, reg = make_apply_registry(tmp_path, running['my_id'],
                                        lambda reg: reg['folders']['shelf']['members'].update(warbler='receiveonly'))
    args = apply_args(registry, root, running, state)
    result = run_apply(args, env, running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    reg['serial'] = 42
    reg['folders']['shelf']['minCopies'] = 1
    reg['folders']['shelf']['members'] = {'tank1': 'receiveonly', 'vertex': 'receiveonly',
                                           'vista': 'receiveonly', 'warbler': 'sendreceive'}
    registry.write_text(canonical(reg))
    result = run_apply(args, env, running['key'])
    assert_one_refusal(result, 'folder shelf: the registry lists no other sendreceive member, so no peer can confirm the data; promotion to sendreceive refused')
    assert configured_folders(running)['shelf']['type'] == 'receiveonly'
    assert state_doc(state)['serial'] == 41


@pytest.fixture
def capture_replay(tmp_path):
    source_bytes = CAPTURE_REGISTRY.read_bytes()
    capture_bytes = NODE_CAPTURE.read_bytes()
    capture = json.loads(capture_bytes)
    gui = capture['gui']
    assert isinstance(gui, dict) and gui
    assert {'apikey', 'password', 'passwordhash'}.isdisjoint(key.casefold() for key in gui)
    registry = tmp_path / 'registry.json'
    home = tmp_path / 'home'
    home.mkdir()
    registry.write_bytes(source_bytes)
    yield registry, home, json.loads(source_bytes), capture
    assert CAPTURE_REGISTRY.read_bytes() == source_bytes
    assert NODE_CAPTURE.read_bytes() == capture_bytes


def replay_capture(registry, home, capture=NODE_CAPTURE):
    return run_plan(['--registry', registry, '--node', 'warbler', '--config-json', capture], environment(home))


def replay_copy(registry, home, name, data):
    path = registry.with_name(name + '.json')
    path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
    return replay_capture(registry, home, path)


def sealed_device_ids(source):
    return {**{name: device['id'] for name, device in source['devices'].items()},
            **{device['name']: device['id'] for device in source['retired']['devices']}}


def expected_capture_debt(source):
    ids = sealed_device_ids(source)
    lines = [
        'plan: node warbler  serial 1',
        '~option autoUpgradeIntervalH: 12 -> 0',
        '~option crashReportingEnabled: true -> false',
        '~option globalAnnounceEnabled: true -> false',
        '~device n-nas name: "tank-2" -> "n-nas"',
        '~device n-nas addresses: ["dynamic"] -> ["tcp://tank-2.example.net:22000", "dynamic"]',
        '~device s-nas name: "tank1" -> "s-nas"',
        '~device s-nas addresses: ["dynamic"] -> ["tcp://tank1.example.net:22000", "dynamic"]',
        '~device vale addresses: ["dynamic"] -> ["tcp://vale.example.net:22000", "dynamic"]',
        '~device vertex addresses: ["dynamic"] -> ["tcp://vertex.example.net:22000", "dynamic"]',
        '~device vista addresses: ["dynamic"] -> ["tcp://vista.example.net:22000", "dynamic"]',
        *(f'-device {name} {ids[name]}' for name in ('mica', 'pilot', 'tundra')),
    ]
    for fid in sorted(source['folders']):
        lines.append(f'~folder {fid} -member mica {ids["mica"]}')
        if fid not in ('shelf', 'video-store'):
            lines.append(f'~folder {fid} -member pilot {ids["pilot"]}')
        if fid == 'library':
            lines.append(f'~folder library -member vista {ids["vista"]}')
        lines.extend([
            f'~folder {fid} ignores: 0 lines -> set base (6 lines)',
            f'~folder {fid} +ignore .DS_Store',
            f'~folder {fid} +ignore ._*',
            f'~folder {fid} +ignore .Spotlight-V100',
            f'~folder {fid} +ignore .Trashes',
            f'~folder {fid} +ignore (?d).fseventsd',
            f'~folder {fid} +ignore *.sync-conflict-*',
            f'~folder {fid} versioning: none -> staggered-1y staggered maxAge=31536000',
            f'~folder {fid} syncXattrs: true -> false',
        ])
    return lines + ['drift: 353 changes, 64 removals']


def capture_plan_lines(result):
    assert result.returncode == 2, result.stdout + result.stderr
    assert result.stderr == ''
    return result.stdout.splitlines()


def assert_ordered_plan(actual, expected):
    if actual != expected:
        delta = difflib.unified_diff(expected, actual, fromfile='expected', tofile='actual', lineterm='')
        raise AssertionError('\n' + '\n'.join(delta))


def by_hand_block(lines):
    return lines[lines.index('by hand:'):-1] if 'by hand:' in lines else []


def test_capture_debt(capture_replay):
    registry, home, source, _ = capture_replay
    assert list(home.iterdir()) == []
    actual = capture_plan_lines(replay_capture(registry, home))
    assert_ordered_plan(actual, expected_capture_debt(source))
    assert list(home.iterdir()) == []


def test_capture_exempt_device_plans_no_versioning(capture_replay):
    registry, home, source, capture = capture_replay
    reg = json.loads(registry.read_text())
    reg['devices']['warbler']['versioning'] = 'exempt'
    reg['folders']['shelf']['versioning'] = 'staggered-1y'
    registry.write_text(canonical(reg))
    # The capture holds no versioning: an exempt node plans none, also for a folder that names a policy.
    expected = [line for line in expected_capture_debt(source) if ' versioning: ' not in line]
    assert len(expected) == len(expected_capture_debt(source)) - 31
    expected[-1] = 'drift: 322 changes, 64 removals'
    assert_ordered_plan(capture_plan_lines(replay_capture(registry, home)), expected)
    # A live versioner goes, and a new folder is planned without one. Both lines read exempt, not none.
    shelf = next(row for row in capture['folders'] if row['id'] == 'shelf')
    shelf['versioning'] = {**shelf['versioning'], 'type': 'staggered', 'params': {'maxAge': '31536000'}}
    capture['folders'] = [row for row in capture['folders'] if row['id'] != 'documents']
    lines = capture_plan_lines(replay_copy(registry, home, 'exempt', capture))
    assert [line for line in lines if ' versioning' in line] == [
        next(line for line in lines if line.startswith('+folder documents ')),
        '~folder shelf versioning: staggered -> exempt',
    ]
    assert lines[lines.index('~folder shelf versioning: staggered -> exempt') - 1].startswith('~folder shelf ')
    assert next(line for line in lines if line.startswith('+folder documents ')).endswith(' ignores base versioning exempt')


def test_capture_extra_difference(capture_replay):
    registry, home, source, capture = capture_replay
    expected = expected_capture_debt(source)
    assert_ordered_plan(capture_plan_lines(replay_capture(registry, home)), expected)
    assert capture['options']['relaysEnabled'] is False
    capture['options']['relaysEnabled'] = True
    actual = capture_plan_lines(replay_copy(registry, home, 'extra-option', capture))
    with pytest.raises(AssertionError) as mismatch:
        assert_ordered_plan(actual, expected)
    extra = '~option relaysEnabled: true -> false'
    assert '+' + extra in str(mismatch.value).splitlines()
    assert_ordered_plan(actual, [*expected[:4], extra, *expected[4:-1], 'drift: 354 changes, 64 removals'])

    args = ['--registry', registry, '--node', 'warbler']
    missing_xml = home / 'config.xml'
    assert not missing_xml.exists()
    result = run_plan([*args, '--config', missing_xml], environment(home))
    assert_one_error(result)
    assert str(missing_xml) in result.stderr
    result = run_plan([*args, '--config', missing_xml, '--config-json', NODE_CAPTURE], environment(home))
    assert_one_error(result)
    assert '--config-json' in result.stderr and 'not allowed with argument --config' in result.stderr
    result = run_apply([*args, '--config-json', NODE_CAPTURE], environment(home))
    assert_one_error(result)
    assert 'unrecognized arguments: --config-json' in result.stderr
    assert list(home.iterdir()) == []


def test_capture_invalid_structure(capture_replay):
    registry, home, source, capture = capture_replay
    ids = sealed_device_ids(source)
    folder_index = next(i for i, row in enumerate(capture['folders']) if row['id'] == 'capture-in')
    folder_field = f'folders[{folder_index}]'
    member_field = folder_field + '.devices'
    folder_context = 'folder "capture-in"'

    def refuse(name, data, *expected):
        result = replay_copy(registry, home, name, data)
        assert_one_error(result)
        for text in expected:
            assert text in result.stderr

    for label, value, shown in [
        ('bad-id', 'bad-id', '"bad-id"'),
        ('absent', None, '<absent>'),
        ('number', 7, 'got 7'),
        ('object', {}, 'got object'),
        ('control', 'bad\n-id', r'"bad\n-id"'),
        ('surrogate', 'bad\ud800-id', r'"bad\ud800-id"'),
    ]:
        for target in ('device', 'member'):
            data = copy.deepcopy(capture)
            if target == 'device':
                row, field, context = data['devices'][0], 'devices[0].deviceID', ()
            else:
                row = data['folders'][folder_index]['devices'][0]
                field, context = member_field + '[0].deviceID', (folder_context,)
            if label == 'absent':
                del row['deviceID']
            else:
                row['deviceID'] = value
            refuse(f'{target}-{label}', data, field, shown, *context)

    mica = ids['mica']
    bad_check = mica[:-1] + ('B' if mica.endswith('A') else 'A')
    id_pattern = json.loads((ROOT / 'registry.schema.json').read_bytes())['$defs']['deviceId']['pattern']
    device_id_ok = run_path(str(ROOT / 'registry_model.py'))['device_id_ok']
    assert re.fullmatch(id_pattern, bad_check)
    assert device_id_ok(mica) and not device_id_ok(bad_check)
    data = copy.deepcopy(capture)
    index = next(i for i, row in enumerate(data['devices']) if row['deviceID'] == mica)
    data['devices'][index]['deviceID'] = bad_check
    refuse('device-check-char', data, f'devices[{index}].deviceID', bad_check)
    data = copy.deepcopy(capture)
    members = data['folders'][folder_index]['devices']
    index = next(i for i, row in enumerate(members) if row['deviceID'] == mica)
    members[index]['deviceID'] = bad_check
    refuse('member-check-char', data, f'{member_field}[{index}].deviceID', bad_check, folder_context)

    data = copy.deepcopy(capture)
    devices = data['devices']
    devices.append(next(row for row in devices if row['deviceID'] == ids['vale']))
    refuse('duplicate-device', data, f'devices[{len(devices) - 1}].deviceID', 'duplicate device ID', ids['vale'])
    data = copy.deepcopy(capture)
    data['folders'].append(data['folders'][folder_index])
    refuse('duplicate-folder', data, f'folders[{len(data["folders"]) - 1}].id', 'duplicate folder ID', '"capture-in"')
    data = copy.deepcopy(capture)
    members = data['folders'][folder_index]['devices']
    members.append(members[0])
    refuse('duplicate-member', data, f'{member_field}[{len(members) - 1}].deviceID',
           'duplicate device ID', members[0]['deviceID'], folder_context)

    for label in ('no-self', 'absent', 'empty', 'wrong-type', 'malformed-member'):
        data = copy.deepcopy(capture)
        folder = data['folders'][folder_index]
        missing_self = ('missing self', 'node "warbler"', ids['warbler'])
        if label == 'no-self':
            folder['devices'] = [row for row in folder['devices'] if row['deviceID'] != ids['warbler']]
            expected = (*missing_self, 'got array')
        elif label == 'absent':
            del folder['devices']
            expected = (*missing_self, '<absent>')
        elif label == 'empty':
            folder['devices'] = []
            expected = (*missing_self, 'got array')
        elif label == 'wrong-type':
            folder['devices'] = {}
            expected = ('expected a member array', 'got object')
        else:
            folder['devices'][0] = []
            expected = (member_field + '[0]', 'expected a device object', 'got array')
        refuse(f'members-{label}', data, member_field, folder_context, *expected)

    for label, value, shown in [
        ('absent', None, '<absent>'),
        ('empty', '', 'got ""'),
        ('array', [], 'got array'),
        ('control', 'bad\n-folder', r'"bad\n-folder"'),
        ('surrogate', 'bad\ud800-folder', r'"bad\ud800-folder"'),
    ]:
        data = copy.deepcopy(capture)
        folder = data['folders'][folder_index]
        if label == 'absent':
            del folder['id']
        else:
            folder['id'] = value
        refuse(f'folder-{label}', data, folder_field + '.id', 'invalid folder ID', shown)
    data = copy.deepcopy(capture)
    data['folders'][folder_index] = []
    refuse('malformed-folder', data, folder_field, 'expected a folder object', 'got array')
    data = copy.deepcopy(capture)
    data['devices'][0] = []
    refuse('malformed-device', data, 'devices[0]', 'expected a device object', 'got array')
    data = copy.deepcopy(capture)
    data['folders'].append({'id': 'capture-only', 'type': 'sendreceive', 'path': '~/capture-only', 'devices': []})
    refuse('observed-only-no-self', data, f'folders[{len(data["folders"]) - 1}].devices',
           'folder "capture-only"', 'node "warbler"', ids['warbler'])

    refuse('malformed-json', b'{"devices":', 'cannot read capture')
    refuse('too-deep', b'[' * 65 + b']' * 65, 'JSON is nested too deeply')
    refuse('decoder-too-deep', b'[' * 2000 + b']' * 2000, 'JSON is nested too deeply')
    refuse('duplicate-json-key', br'{"bad\n\ud800":1,"bad\n\ud800":2}', r'duplicate JSON key "bad\n\ud800"')
    refuse('malformed-root', [], 'capture $', 'expected a config object', 'got array')
    refuse('malformed-options', {**capture, 'options': []}, 'capture options', 'expected an options object')
    refuse('malformed-devices', {**capture, 'devices': {}}, 'capture devices', 'expected a device array')
    refuse('missing-folders', {k: v for k, v in capture.items() if k != 'folders'}, 'capture folders', '<absent>')
    result = replay_capture(registry, home, registry.with_name('missing.json'))
    assert_one_error(result)
    assert 'cannot read capture' in result.stderr and 'missing.json' in result.stderr


def test_capture_same_label_members(capture_replay):
    registry, home, source, capture = capture_replay
    ids = sealed_device_ids(source)
    for row in capture['devices']:
        if row['deviceID'] in {ids['mica'], ids['tundra']}:
            row['name'] = 'same-label'
    before = capture_plan_lines(replay_copy(registry, home, 'same-label-A', capture))
    folder = next(row for row in capture['folders'] if row['id'] == 'documents')
    assert ids['tundra'] not in {row['deviceID'] for row in folder['devices']}
    member = next(row for row in folder['devices'] if row['deviceID'] == ids['mica'])
    member['deviceID'] = ids['tundra']
    after = capture_plan_lines(replay_copy(registry, home, 'same-label-B', capture))

    mica_line = f'~folder documents -member same-label {ids["mica"]}'
    tundra_line = f'~folder documents -member same-label {ids["tundra"]}'
    assert before.count(mica_line) == after.count(tundra_line) == 1
    assert tundra_line not in before and mica_line not in after
    assert before[-1] == after[-1] == 'drift: 353 changes, 64 removals'
    assert by_hand_block(before) == by_hand_block(after)
    assert_ordered_plan(after, [tundra_line if line == mica_line else line for line in before])
    with pytest.raises(AssertionError) as mismatch:
        assert_ordered_plan(after, before)
    assert '-' + mica_line in str(mismatch.value).splitlines()
    assert '+' + tundra_line in str(mismatch.value).splitlines()


def test_capture_manual_share_is_advisory(capture_replay):
    registry, home, source, capture = capture_replay
    ids = sealed_device_ids(source)
    peer_id = '-'.join(['AAAAAAA'] * 8)  # Synthetic checksum-valid offline identity.
    assert peer_id not in {row['deviceID'] for row in capture['devices']}
    capture['devices'].append({'deviceID': peer_id, 'name': 'manual-device'})
    folder = next(row for row in capture['folders'] if row['id'] == 'documents')
    folder['devices'].append({'deviceID': peer_id})
    capture['folders'].append({'id': 'manual-only', 'path': '~/manual', 'type': 'sendreceive',
                               'devices': [{'deviceID': ids['warbler']}, {'deviceID': peer_id}]})
    actual = capture_plan_lines(replay_copy(registry, home, 'manual-pair', capture))
    expected = expected_capture_debt(source)
    expected.insert(1, f'by hand: device manual-device {peer_id} kept for manual review (current shares: documents, manual-only)')
    assert_ordered_plan(actual, expected)


def test_capture_removed_folder_members(capture_replay):
    registry, home, source, capture = capture_replay
    ids = sealed_device_ids(source)
    for row in capture['devices']:
        if row['deviceID'] in {ids['mica'], ids['tundra']}:
            row['name'] = 'same-label'
    capture['folders'].append({
        'id': 'capture-only', 'path': '~/capture-only', 'type': 'sendreceive',
        'devices': [{'deviceID': ids['warbler']}, {'deviceID': ids['mica']}],
    })
    before = capture_plan_lines(replay_copy(registry, home, 'removed-folder-A', capture))
    capture['folders'][-1]['devices'][1]['deviceID'] = ids['tundra']
    after = capture_plan_lines(replay_copy(registry, home, 'removed-folder-B', capture))

    removal = '-folder capture-only at ~/capture-only'
    mica_line = f'~folder capture-only -member same-label {ids["mica"]}'
    tundra_line = f'~folder capture-only -member same-label {ids["tundra"]}'
    for actual, expected_member in ((before, mica_line), (after, tundra_line)):
        index = actual.index(removal)
        assert actual[index - 1] == expected_member
        assert [line for line in actual if line.startswith('~folder capture-only -member ')] == [expected_member]
        assert ids['warbler'] not in expected_member
        assert actual[-1] == 'drift: 355 changes, 66 removals'
    assert_ordered_plan(after, [tundra_line if line == mica_line else line for line in before])


@pytest.mark.parametrize(('name', 'old'), [
    ('vale', 'true'), ('warbler', 'true'), ('vale', '<absent>'), ('vale', 'null'),
])
def test_capture_paused(capture_replay, name, old):
    registry, home, source, capture = capture_replay
    expected = expected_capture_debt(source)
    assert_ordered_plan(capture_plan_lines(replay_capture(registry, home)), expected)
    device_id = sealed_device_ids(source)[name]
    row = next(row for row in capture['devices'] if row['deviceID'] == device_id)
    assert row['paused'] is False
    if old == '<absent>':
        del row['paused']
    else:
        row['paused'] = json.loads(old)
    actual = capture_plan_lines(replay_copy(registry, home, 'paused', capture))
    if old == 'true':
        expected.insert(1, f'by hand: device {name} {device_id} remains paused')
    assert_ordered_plan(actual, expected)


def test_capture_ignore_map(capture_replay):
    registry, home, source, capture = capture_replay
    expected = expected_capture_debt(source)
    assert_ordered_plan(capture_plan_lines(replay_capture(registry, home)), expected)

    folder = next(row for row in capture['folders'] if row['id'] == 'capture-in')
    assert folder['type'] == 'sendreceive'
    folder['type'] = 'receiveencrypted'
    actual = capture_plan_lines(replay_copy(registry, home, 'encrypted-observation', capture))
    # The registry type gates the ignores lines, as it gates the ignores write.
    lines = expected[:-1]
    insertion = next(i for i, line in enumerate(lines) if line.startswith('~folder capture-in '))
    lines.insert(insertion, '~folder capture-in type: receiveencrypted -> sendreceive')
    assert_ordered_plan(actual, [*lines, 'drift: 354 changes, 64 removals'])
    assert by_hand_block(actual) == by_hand_block(expected)

    reg = json.loads(registry.read_bytes())
    members = reg['folders']['documents']['members']
    kind = members.pop('@macs')
    members.update(dict.fromkeys(reg['groups']['macs'], kind))
    members['warbler'] = 'receiveencrypted'
    encrypted_registry = registry.with_name('encrypted-registry.json')
    encrypted_registry.write_text(canonical(reg))
    actual = capture_plan_lines(replay_capture(encrypted_registry, home))
    lines = [line for line in expected[:-1]
             if not line.startswith(('~folder documents ignores:', '~folder documents +ignore '))]
    insertion = next(i for i, line in enumerate(lines) if line.startswith('~folder documents '))
    lines.insert(insertion, '~folder documents type: sendreceive -> receiveencrypted')
    assert_ordered_plan(actual, [*lines, 'drift: 347 changes, 64 removals'])
    assert by_hand_block(actual) == by_hand_block(expected)


def test_tilde_folder_path_refused_in_offline_diff(capture_replay):
    registry, home, _, capture = capture_replay
    next(folder for folder in capture['folders'] if folder['id'] == 'shelf')['path'] = '~user/shelf'
    result = replay_copy(registry, home, 'tilde-folder', capture)
    assert result.returncode == 4 and 'unsupported tilde prefix' in result.stderr


@pytest.mark.parametrize('new_folder', [False, True], ids=['existing-folder', 'new-folder'])
def test_archive_restored_before_registration_or_version_write_requires_review(tmp_path, running, new_folder):
    registry, reg = make_apply_registry(tmp_path, running['my_id'])
    root, archive, state = tmp_path / 'sync', tmp_path / 'archive', tmp_path / 'state'
    converge_by_hand(running, reg, root)
    endpoint = '/rest/config/folders/shelf'
    if new_folder:
        request(running, endpoint, 'DELETE')
        reg['folders']['shelf']['path'] = 'fresh-shelf'
    else:
        edit_folder(running, 'shelf', versioning={'type': ''})
    reg['versioningPolicies']['guarded-store'] = {
        'type': 'staggered', 'maxAgeDays': 365, 'fsPath': str(archive)}
    reg['folders']['shelf']['versioning'] = 'guarded-store'
    registry.write_text(canonical(reg))
    archive.mkdir()
    saved = archive / 'restored-version'
    def restore(method, path):
        if (method, path) == ('GET', endpoint):
            saved.write_bytes(b'restored history')

    with recording_proxy(tmp_path, running, fault=restore) as proxy:
        args = apply_args(registry, root, proxy, state)
        result = run_apply(args, environment(tmp_path), proxy['key'])
    assert saved.exists(), result.stdout + result.stderr
    assert saved.read_bytes() == b'restored history'
    assert result.returncode == 4 and 'version store changed' in result.stderr, result.stdout + result.stderr
    assert not any((method, path) == ('PUT', endpoint) for method, path, _ in proxy['seen'])
    assert not (state / 'state.json').exists()
    args = apply_args(registry, root, running, state)
    digest, plan = policy_digest(args, tmp_path, running)
    assert '"kind": "versioning"' in plan and str(archive) in plan
    result = run_apply([*args, '--approve-changes', digest], environment(tmp_path), running['key'])
    assert result.returncode == 0, result.stdout + result.stderr
    assert configured_folders(running)['shelf']['versioning']['fsPath'] == str(archive)
