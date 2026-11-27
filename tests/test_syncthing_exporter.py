"""Scrape-boundary tests for the exporter against a fake Syncthing API on loopback."""
import contextlib
import http.server
import importlib.util
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
import urllib.error
import urllib.parse
import urllib.request

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXPORTER = ROOT / 'exporter' / 'syncthing_exporter.py'
DASHBOARD = ROOT / 'dashboards' / 'syncthing-plane.json'
NODE_CAPTURE = ROOT / 'tests' / 'fixtures' / 'workstation-rest-config.json'

# Device IDs come from the fixture set. The tests invent none.
DEVICE_A, DEVICE_B = sorted(d['deviceID'] for d in json.loads(NODE_CAPTURE.read_text())['devices'])[:2]

P = 'syncthing_plane_'
KEY_ENV = 'ST_EXPORTER_TEST_KEY'
KEY = 'key-' + secrets.token_hex(12)  # a new key for each run; no test may see it in output
MARKER = 'marker-' + secrets.token_hex(8)  # response content that no label may carry
API_PATHS = {'/rest/system/status', '/rest/system/connections', '/rest/config/folders', '/rest/db/status'}

FOLDERS = [{'id': 'alpha', 'label': 'Alpha'}, {'id': 'beta', 'label': 'Beta docs'}]
DB = {
    'alpha': {'needBytes': 0, 'globalBytes': 1000, 'inSyncBytes': 1000, 'state': 'idle'},
    'beta': {'needBytes': 250, 'globalBytes': 1000, 'inSyncBytes': 750, 'state': 'syncing'},
}


def load_exporter():
    spec = importlib.util.spec_from_file_location('syncthing_exporter', EXPORTER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


exporter = load_exporter()


# --- fake Syncthing API -----------------------------------------------------

def ok(obj):
    return 200, json.dumps(obj).encode()


def db_path(folder_id):
    return '/rest/db/status?' + urllib.parse.urlencode({'folder': folder_id})


def routes(folders=FOLDERS, replace=None):
    table = {
        '/rest/system/status': ok({'uptime': 4242}),
        '/rest/system/connections': ok({'connections': {DEVICE_A: {'connected': True}, DEVICE_B: {'connected': False}}}),
        '/rest/config/folders': ok(folders),
    }
    for folder in folders:
        if 'id' in folder:
            table[db_path(folder['id'])] = ok(DB.get(folder['id'], DB['alpha']))
    table.update(replace or {})
    return table


class FakeSyncthing:
    """A loopback HTTP server. It answers from a route table and records every request."""

    def __init__(self, table):
        self.table = table
        self.requests = []  # (method, path with query, headers)
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def answer(self):
                fake.requests.append((self.command, self.path, self.headers))
                route = fake.table.get(self.path, (404, b'not found'))
                if callable(route):
                    route = route()
                status, body = route[:2]
                self.send_response(status)
                for name, value in (route[2] if len(route) > 2 else {}).items():
                    self.send_header(name, value)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = answer

            def log_message(self, fmt, *args):
                return

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.01,), daemon=True)  # short poll: fast shutdown

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def paths(self):
        return [urllib.parse.urlsplit(path).path for _, path, _ in self.requests]


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


# --- exporter under test ----------------------------------------------------

def target(url, name='nas-a', site='site-a', env=KEY_ENV):
    return {'name': name, 'site': site, 'url': url, 'apiKeyEnv': env}


def config(*targets, timeout=5):
    return {'timeoutSeconds': timeout, 'targets': list(targets)}


PROXY_VARS = ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy')
DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@pytest.fixture(autouse=True)
def no_proxy_from_the_caller(monkeypatch):
    """The tests do not depend on the proxy settings of the shell that runs them."""
    for name in PROXY_VARS:
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.upper(), raising=False)


def http_get(url):
    try:
        with DIRECT.open(url, timeout=30) as response:
            return response.status, response.read().decode('utf-8')
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode('utf-8')


def scrape(cfg, environ=None, path='/metrics', module=None, **options):
    """Start the exporter in this process, read one path, stop the exporter."""
    server = (module or exporter).make_server(cfg, {KEY_ENV: KEY} if environ is None else environ, '127.0.0.1', 0, **options)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)  # short poll: fast shutdown
    thread.start()
    try:
        return http_get(f'http://127.0.0.1:{server.server_address[1]}{path}')
    finally:
        server.shutdown()
        server.server_close()


@contextlib.contextmanager
def exporter_process(tmp_path, cfg, env, args=('--port', '0')):
    """Start the exporter as a command. After the block, the result holds stdout and stderr."""
    path = tmp_path / 'exporter.json'
    path.write_text(json.dumps(cfg))
    proc = subprocess.Popen([sys.executable, '-B', str(EXPORTER), '--config', str(path), *args],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            env={'PATH': os.environ.get('PATH', ''), **env})
    first = proc.stderr.readline()
    run = SimpleNamespace(stdout='', stderr=first, host=None, port=None)
    try:
        match = re.search(r'listening on (\S+):([0-9]+)', first)
        if match:
            run.host, run.port = match.group(1), int(match.group(2))
        yield run
    finally:
        proc.terminate()
        out, err = proc.communicate(timeout=20)
        run.stdout, run.stderr = out, first + err


@pytest.fixture(autouse=True)
def no_key_in_output(capfd):
    """No test may leave the API key on stdout or stderr of this process."""
    yield
    out, err = capfd.readouterr()
    assert KEY not in out + err


# --- exposition parser ------------------------------------------------------

SAMPLE = re.compile(r'([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(.*)\})? (-?[0-9]+(?:\.[0-9]+)?)')
LABEL = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\\n]|\\[\\"n])*)"(?:,|$)')


def unescape(value):
    return re.sub(r'\\(.)', lambda m: '\n' if m.group(1) == 'n' else m.group(1), value)


def parse(text):
    """Return {(name, sorted label pairs): value}. Refuse a malformed line or a duplicate series."""
    samples = {}
    for line in text.splitlines():
        if not line or line.startswith('#'):
            continue
        match = SAMPLE.fullmatch(line)
        assert match, f'malformed sample line: {line!r}'
        labels, body, pos = {}, match.group(2) or '', 0
        while pos < len(body):
            pair = LABEL.match(body, pos)
            assert pair, f'malformed labels: {line!r}'
            labels[pair.group(1)] = unescape(pair.group(2))
            pos = pair.end()
        key = (match.group(1), tuple(sorted(labels.items())))
        assert key not in samples, f'duplicate series: {line!r}'
        samples[key] = float(match.group(3))
    return samples


def series(name, **labels):
    return P + name, tuple(sorted(labels.items()))


T = {'target': 'nas-a', 'site': 'site-a'}


def folder_labels(folder_id, label):
    return {**T, 'folder': folder_id, 'folder_label': label}


def reasons(samples, name):
    return {dict(labels)['reason'] for (metric, labels), value in samples.items() if metric == P + name and value == 1}


# --- happy path -------------------------------------------------------------

def test_happy_path_one_target_two_folders_two_connections():
    with FakeSyncthing(routes()) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200
    alpha, beta = folder_labels('alpha', 'Alpha'), folder_labels('beta', 'Beta docs')
    assert parse(text) == {
        series('target_up', **T): 1,
        series('target_error', **T, reason='none'): 0,
        series('uptime_seconds', **T): 4242,
        series('device_connected', **T, device=DEVICE_A[:7]): 1,
        series('device_connected', **T, device=DEVICE_B[:7]): 0,
        series('connected_devices', **T): 1,
        series('folder_up', **alpha): 1,
        series('folder_need_bytes', **alpha): 0,
        series('folder_global_bytes', **alpha): 1000,
        series('folder_in_sync_bytes', **alpha): 1000,
        series('folder_in_sync', **alpha): 1,
        series('folder_state', **alpha, state='idle'): 1,
        series('folder_up', **beta): 1,
        series('folder_need_bytes', **beta): 250,
        series('folder_global_bytes', **beta): 1000,
        series('folder_in_sync_bytes', **beta): 750,
        series('folder_in_sync', **beta): 0,
        series('folder_state', **beta, state='syncing'): 1,
    }
    assert f'{P}folder_need_bytes{{target="nas-a",site="site-a",folder="beta",folder_label="Beta docs"}} 250' in text.splitlines()


def test_root_path_serves_the_metrics():
    with FakeSyncthing(routes()) as fake:
        assert scrape(config(target(fake.url)), path='/')[0] == 200


# --- the key ----------------------------------------------------------------

def test_key_goes_in_the_header_and_nowhere_in_the_scrape():
    with FakeSyncthing(routes()) as fake:
        status, text = scrape(config(target(fake.url)))
        assert len(fake.requests) == 5
        assert all(headers.get('X-API-Key') == KEY for _, _, headers in fake.requests)
        assert all(KEY not in path for _, path, _ in fake.requests)
    assert status == 200 and KEY not in text


def test_command_never_prints_the_key(tmp_path):
    """One healthy target, one target that fails, one target with no key: the key stays out of all output."""
    broken = routes(replace={'/rest/system/status': (500, KEY.encode())})  # a daemon that echoes the key
    with FakeSyncthing(routes()) as good, FakeSyncthing(broken) as bad:
        cfg = config(target(good.url), target(bad.url, name='nas-b'), target(good.url, name='nas-c', env='ST_EXPORTER_UNSET'))
        with exporter_process(tmp_path, cfg, {KEY_ENV: KEY}) as run:
            assert run.port, run.stderr
            status, text = http_get(f'http://127.0.0.1:{run.port}/metrics')
            http_get(f'http://127.0.0.1:{run.port}/nothing-here')
        assert good.requests and bad.requests
    samples = parse(text)
    assert status == 200
    assert samples[series('target_up', **T)] == 1
    assert samples[series('target_up', target='nas-b', site='site-a')] == 0
    assert samples[series('target_up', target='nas-c', site='site-a')] == 0
    assert KEY not in text + run.stdout + run.stderr
    assert 'Traceback' not in run.stderr


def test_redirect_is_not_followed_so_the_key_stays_with_the_target():
    with FakeSyncthing(routes()) as other:
        moved = routes(replace={'/rest/system/status': (302, b'', {'Location': other.url + '/rest/system/status'})})
        with FakeSyncthing(moved) as fake:
            status, text = scrape(config(target(fake.url)))
        assert other.requests == []
    samples = parse(text)
    assert status == 200 and samples[series('target_up', **T)] == 0
    assert reasons(samples, 'target_error') == {'http_error'}


# --- read-only --------------------------------------------------------------

def test_exporter_sends_get_only_and_only_to_the_four_paths():
    failing = routes(replace={db_path('beta'): (500, b'boom'), '/rest/system/connections': ok({'connections': None})})
    with FakeSyncthing(routes()) as good, FakeSyncthing(failing) as partial, FakeSyncthing({}) as empty:
        for fake in (good, partial, empty):
            assert scrape(config(target(fake.url)))[0] == 200
        seen = good.requests + partial.requests + empty.requests
        assert {method for method, _, _ in seen} == {'GET'}
        assert set(good.paths()) == API_PATHS
        assert set(good.paths() + partial.paths() + empty.paths()) <= API_PATHS
        assert sorted(path for _, path, _ in good.requests) == sorted([
            '/rest/system/status', '/rest/system/connections', '/rest/config/folders', db_path('alpha'), db_path('beta')])
    assert set(exporter.API_PATHS) == API_PATHS


# --- failures ---------------------------------------------------------------

def test_missing_key_marks_the_target_down_and_sends_nothing():
    with FakeSyncthing(routes()) as fake:
        for environ in ({}, {KEY_ENV: ''}):
            status, text = scrape(config(target(fake.url)), environ=environ)
            assert status == 200
            assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='missing_api_key'): 1}
        assert fake.requests == []


def test_target_down_connection_refused():
    status, text = scrape(config(target(f'http://127.0.0.1:{free_port()}')))
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='connection_error'): 1}


def test_target_timeout():
    def slow():
        time.sleep(1.5)
        return ok({'uptime': 1})
    with FakeSyncthing(routes(replace={'/rest/system/status': slow})) as fake:
        started = time.monotonic()
        status, text = scrape(config(target(fake.url), timeout=0.2))
        assert time.monotonic() - started < 1.4
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='timeout'): 1}


def test_http_error_from_target():
    with FakeSyncthing(routes(replace={'/rest/system/status': (403, b'forbidden')})) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='http_error'): 1}


def test_one_folder_fails_and_the_other_still_reports():
    with FakeSyncthing(routes(replace={db_path('beta'): (500, b'boom')})) as fake:
        status, text = scrape(config(target(fake.url)))
    samples = parse(text)
    alpha, beta = folder_labels('alpha', 'Alpha'), folder_labels('beta', 'Beta docs')
    assert status == 200 and samples[series('target_up', **T)] == 1
    assert samples[series('folder_up', **alpha)] == 1 and samples[series('folder_need_bytes', **alpha)] == 0
    assert samples[series('folder_up', **beta)] == 0
    assert samples[series('folder_error', **beta, reason='http_error')] == 1
    assert series('folder_need_bytes', **beta) not in samples
    assert series('folder_error', **alpha, reason='http_error') not in samples


def assert_target_error(text, reason):
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason=reason): 1}


def assert_beta_error(text, reason):
    samples = parse(text)
    alpha, beta = folder_labels('alpha', 'Alpha'), folder_labels('beta', 'Beta docs')
    assert samples[series('target_up', **T)] == 1
    assert samples[series('folder_up', **alpha)] == 1
    assert samples[series('folder_up', **beta)] == 0
    assert samples[series('folder_error', **beta, reason=reason)] == 1
    assert not [key for key in samples if dict(key[1]).get('folder') == 'beta' and key[0] not in (P + 'folder_up', P + 'folder_error')]


NOT_JSON = (200, b'<html>' + MARKER.encode() + b'</html>')


@pytest.mark.parametrize('path', ['/rest/system/status', '/rest/system/connections', '/rest/config/folders'])
def test_non_json_body_from_a_target_call(path):
    with FakeSyncthing(routes(replace={path: NOT_JSON})) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200 and MARKER not in text
    assert_target_error(text, 'invalid_json')


@pytest.mark.parametrize('body', [NOT_JSON, (200, b'\xff\xfe\x00'), (200, b'')])
def test_non_json_body_from_a_folder_call(body):
    with FakeSyncthing(routes(replace={db_path('beta'): body})) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200 and MARKER not in text
    assert_beta_error(text, 'invalid_json')


@pytest.mark.parametrize(('path', 'shape'), [
    ('/rest/system/status', []),
    ('/rest/system/status', 'text'),
    ('/rest/system/status', {'uptime': 'soon'}),
    ('/rest/system/status', {'uptime': {}}),
    ('/rest/system/connections', []),
    ('/rest/system/connections', {'connections': []}),
    ('/rest/system/connections', {'connections': {DEVICE_A: 'connected'}}),
    ('/rest/system/connections', {'connections': {DEVICE_A: None}}),
    ('/rest/config/folders', {}),
    ('/rest/config/folders', {'alpha': {'id': 'alpha'}}),
    ('/rest/config/folders', None),
    ('/rest/config/folders', ['alpha']),
    ('/rest/config/folders', [{'id': 'alpha'}, 7]),
    ('/rest/config/folders', [{'id': ['alpha']}]),
])
def test_wrongly_shaped_json_from_a_target_call(path, shape):
    with FakeSyncthing(routes(replace={path: ok(shape)})) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200
    assert_target_error(text, 'invalid_shape')


@pytest.mark.parametrize('shape', [
    [], None, 'idle', {'needBytes': 'many'}, {'needBytes': {}}, {'globalBytes': []}, {'inSyncBytes': '1e3'},
    {'needBytes': 0, 'state': ['idle']}, {'needBytes': True},
])
def test_wrongly_shaped_json_from_a_folder_call(shape):
    with FakeSyncthing(routes(replace={db_path('beta'): ok(shape)})) as fake:
        status, text = scrape(config(target(fake.url)))
    assert status == 200
    assert_beta_error(text, 'invalid_shape')


def test_absent_and_null_fields_keep_the_source_defaults():
    table = routes(replace={
        '/rest/system/status': ok({}),
        '/rest/system/connections': ok({'connections': None}),
        db_path('alpha'): ok({'needBytes': None}),
        db_path('beta'): ok({}),
    })
    with FakeSyncthing(table) as fake:
        status, text = scrape(config(target(fake.url)))
    samples = parse(text)
    assert status == 200
    assert samples[series('uptime_seconds', **T)] == 0
    assert samples[series('connected_devices', **T)] == 0
    for labels in (folder_labels('alpha', 'Alpha'), folder_labels('beta', 'Beta docs')):
        assert samples[series('folder_in_sync', **labels)] == 1
        assert samples[series('folder_state', **labels, state='unknown')] == 1


def test_reason_comes_from_a_closed_set_and_never_from_response_content():
    table = routes(replace={'/rest/system/status': (500, MARKER.encode())})
    folder_table = routes(replace={db_path('alpha'): (500, MARKER.encode()), db_path('beta'): NOT_JSON})
    texts = []
    with FakeSyncthing(table) as down, FakeSyncthing(folder_table) as partial:
        texts.append(scrape(config(target(down.url + '/' + MARKER)))[1])
        texts.append(scrape(config(target(partial.url)))[1])
    texts.append(scrape(config(target(f'http://127.0.0.1:{free_port()}/{MARKER}')))[1])
    texts.append(scrape(config(target('http://192.0.2.1:1')), environ={})[1])
    seen = set()
    for text in texts:
        assert MARKER not in text and '127.0.0.1' not in text
        samples = parse(text)
        seen |= reasons(samples, 'target_error') | reasons(samples, 'folder_error')
    assert seen == {'http_error', 'invalid_json', 'connection_error', 'missing_api_key'}
    assert seen < set(exporter.REASONS)
    assert all(re.fullmatch(r'[a-z_]+', reason) for reason in exporter.REASONS)


# --- exposition format ------------------------------------------------------

def test_label_values_are_escaped():
    odd = 'a"b\\c\nd'
    folders = [{'id': 'alpha', 'label': odd}, {'id': 'be"ta\\x\n', 'label': 'Beta'}]
    with FakeSyncthing(routes(folders=folders)) as fake:
        status, text = scrape(config(target(fake.url, name='nas"a\\', site='site\na')))
        assert db_path('be"ta\\x\n') in [path for _, path, _ in fake.requests]
    assert status == 200
    assert 'folder_label="a\\"b\\\\c\\nd"' in text
    assert 'target="nas\\"a\\\\",site="site\\na"' in text
    samples = parse(text)
    labels = {'target': 'nas"a\\', 'site': 'site\na'}
    assert samples[series('folder_up', **labels, folder='alpha', folder_label=odd)] == 1
    assert samples[series('folder_up', **labels, folder='be"ta\\x\n', folder_label='Beta')] == 1


def test_unknown_path_gives_404():
    with FakeSyncthing(routes()) as fake:
        for path in ('/nothing-here', '/metrics/extra', '/rest/system/status', '/favicon.ico'):
            status, text = scrape(config(target(fake.url)), path=path)
            assert status == 404 and P not in text
        assert fake.requests == []


def test_two_targets_where_one_fails():
    with FakeSyncthing(routes()) as fake:
        cfg = config(target(f'http://127.0.0.1:{free_port()}', name='nas-a', site='site-a'),
                     target(fake.url, name='nas-b', site='site-b'))
        status, text = scrape(cfg)
    samples = parse(text)
    b = {'target': 'nas-b', 'site': 'site-b'}
    assert status == 200
    assert samples[series('target_up', **T)] == 0
    assert samples[series('target_error', **T, reason='connection_error')] == 1
    assert samples[series('target_up', **b)] == 1
    assert samples[series('target_error', **b, reason='none')] == 0
    assert samples[series('folder_need_bytes', **b, folder='beta', folder_label='Beta docs')] == 250
    assert not [key for key in samples if dict(key[1])['target'] == 'nas-a' and key[0] not in (P + 'target_up', P + 'target_error')]


def assert_grouped(text):
    """Each family: one HELP, one TYPE, then its samples, in one block. Return the families with samples."""
    assert text.endswith('\n')
    closed, current, helped, typed, with_samples = set(), None, set(), set(), set()
    for line in text.splitlines():
        if line.startswith('# HELP ') or line.startswith('# TYPE '):
            kind, name = line.split(' ')[1:3]
            if name != current:
                assert name not in closed, f'family {name} appears in two blocks'
                closed.add(current)
                current = name
            if kind == 'HELP':
                assert name not in helped and name not in typed and len(line.split(' ', 3)[3]) > 10
                helped.add(name)
            else:
                assert name in helped and name not in typed and line.split(' ')[3] == 'gauge'
                typed.add(name)
            continue
        name = SAMPLE.fullmatch(line).group(1)
        assert name == current and name in typed, f'sample outside its family block: {line!r}'
        with_samples.add(name)
    assert helped == typed
    return with_samples


def test_exposition_is_grouped_per_family_with_help_and_type():
    failing = routes(replace={db_path('beta'): (500, b'boom')})
    with FakeSyncthing(routes()) as good, FakeSyncthing(failing) as partial:
        cfg = config(target(good.url), target(partial.url, name='nas-b', site='site-b'),
                     target(f'http://127.0.0.1:{free_port()}', name='nas-c', site='site-b'))
        status, text = scrape(cfg)
    assert status == 200
    parse(text)  # no malformed line, no duplicate series
    emitted = assert_grouped(text)
    assert emitted == set(exporter.METRIC_FAMILIES), 'this scrape reaches every family the exporter declares'
    assert all(name.startswith(P) for name in emitted)


def test_duplicate_series_never_reach_the_exposition():
    """Two folders with one ID, and two device IDs with one short form, give one series each."""
    folders = [{'id': 'alpha', 'label': 'Alpha'}, {'id': 'alpha', 'label': 'Alpha'}]
    peers = {DEVICE_A: {'connected': True}, DEVICE_A[:7] + '-SECOND': {'connected': True}}
    table = routes(folders=folders, replace={'/rest/system/connections': ok({'connections': peers})})
    with FakeSyncthing(table) as fake:
        status, text = scrape(config(target(fake.url)))
    samples = parse(text)
    assert status == 200
    assert samples[series('connected_devices', **T)] == 2
    assert samples[series('folder_up', **folder_labels('alpha', 'Alpha'))] == 1


# --- review hardening -------------------------------------------------------

def test_proxy_settings_are_ignored_so_the_key_stays_with_the_target(monkeypatch):
    """A proxy from the environment would receive the key header of every plain-http request."""
    with FakeSyncthing({}) as proxy, FakeSyncthing(routes()) as fake:
        monkeypatch.setenv('http_proxy', proxy.url)
        monkeypatch.setenv('HTTP_PROXY', proxy.url)
        status, text = scrape(config(target(fake.url)), module=load_exporter())
        assert proxy.requests == []
        assert len(fake.requests) == 5
    assert status == 200 and parse(text)[series('target_up', **T)] == 1


LONE_SURROGATE = '\ud800'


@pytest.mark.parametrize('where', ['folder-label', 'state', 'device-id'])
def test_lone_surrogate_in_a_response_does_not_break_the_scrape(where):
    replace = {}
    folders = FOLDERS
    if where == 'folder-label':
        folders = [{'id': 'alpha', 'label': 'A' + LONE_SURROGATE}]
    elif where == 'state':
        replace[db_path('alpha')] = ok({**DB['alpha'], 'state': 'idle' + LONE_SURROGATE})
    else:
        replace['/rest/system/connections'] = ok({'connections': {LONE_SURROGATE + DEVICE_A: {'connected': True}}})
    with FakeSyncthing(routes()) as healthy, FakeSyncthing(routes(folders=folders, replace=replace)) as odd:
        status, text = scrape(config(target(healthy.url), target(odd.url, name='nas-b', site='site-b')))
    assert status == 200
    text.encode('utf-8')
    samples = parse(text)
    assert samples[series('target_up', **T)] == 1
    assert samples[series('target_up', target='nas-b', site='site-b')] == 1


class DripServer:
    """A loopback server that sends the headers at once and then one body byte each interval."""

    def __init__(self, length=200, interval=0.05):
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.url = f'http://127.0.0.1:{self.sock.getsockname()[1]}'
        self.length, self.interval, self.stop = length, interval, threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.drip, args=(conn,), daemon=True).start()

    def drip(self, conn):
        try:
            conn.recv(65536)
            conn.sendall(f'HTTP/1.1 200 OK\r\nContent-Length: {self.length}\r\n\r\n'.encode())
            for _ in range(self.length):
                if self.stop.wait(self.interval):
                    break
                conn.sendall(b' ')
        except OSError:
            pass
        finally:
            conn.close()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.stop.set()
        self.sock.close()


def test_timeout_bounds_one_whole_request_not_one_read():
    """A body that arrives one byte at a time never trips a per-read limit."""
    with DripServer() as drip:  # the whole body would take 10 s
        started = time.monotonic()
        status, text = scrape(config(target(drip.url), timeout=0.3))
        elapsed = time.monotonic() - started
    assert status == 200
    assert elapsed < 2.0
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='timeout'): 1}


def test_response_size_is_capped(monkeypatch):
    module = load_exporter()
    monkeypatch.setattr(module, 'MAX_RESPONSE_BYTES', 2000)
    big = (200, b'{"uptime": 1, "pad": "' + b'x' * 4000 + b'"}')
    with FakeSyncthing(routes(replace={'/rest/system/status': big})) as fake:
        status, text = scrape(config(target(fake.url)), module=module)
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='response_too_large'): 1}


def test_targets_are_scraped_in_parallel():
    """The scrape time follows the slowest target, not the sum of all targets."""
    def slow():
        time.sleep(0.6)
        return ok({'uptime': 1})
    with contextlib.ExitStack() as stack:
        fakes = [stack.enter_context(FakeSyncthing(routes(replace={'/rest/system/status': slow}))) for _ in range(4)]
        started = time.monotonic()
        status, text = scrape(config(*(target(fake.url, name=f'nas-{i}') for i, fake in enumerate(fakes)), timeout=5))
        elapsed = time.monotonic() - started
    samples = parse(text)
    assert status == 200
    assert [samples[series('target_up', target=f'nas-{i}', site='site-a')] for i in range(4)] == [1, 1, 1, 1]
    assert elapsed < 1.8, elapsed  # in series: 2.4 s or more
    assert [line for line in text.splitlines() if line.startswith(P + 'target_up{')] == [
        f'{P}target_up{{target="nas-{i}",site="site-a"}} 1' for i in range(4)]


def test_concurrent_scrapes_do_not_multiply_the_load_on_a_target():
    """One scrape runs at a time, so a target sees one request at a time however many clients ask."""
    lock, state = threading.Lock(), {'now': 0, 'peak': 0}

    def tracked():
        with lock:
            state['now'] += 1
            state['peak'] = max(state['peak'], state['now'])
        time.sleep(0.05)
        with lock:
            state['now'] -= 1
        return ok({'uptime': 1})
    with FakeSyncthing(routes(replace={'/rest/system/status': tracked})) as fake:
        server = exporter.make_server(config(target(fake.url)), {KEY_ENV: KEY}, '127.0.0.1', 0)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        try:
            url = f'http://127.0.0.1:{server.server_address[1]}/metrics'
            results = []
            clients = [threading.Thread(target=lambda: results.append(http_get(url)[0])) for _ in range(8)]
            for client in clients:
                client.start()
            for client in clients:
                client.join(30)
        finally:
            server.shutdown()
            server.server_close()
    assert results == [200] * 8
    assert state['peak'] == 1


def raw_request(port, data, wait=5.0):
    """Send bytes to the exporter and return everything it answers until it closes the connection."""
    with socket.create_connection(('127.0.0.1', port), timeout=wait) as sock:
        if data:
            sock.sendall(data)
        chunks = []
        try:
            while chunk := sock.recv(65536):
                chunks.append(chunk)
        except TimeoutError:
            chunks.append(b'<still open>')
        return b''.join(chunks)


def test_malformed_request_target_gets_an_answer_and_no_traceback(capfd):
    server = exporter.make_server(config(target('http://nas-a.example.net:8384')), {}, '127.0.0.1', 0)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        answer = raw_request(server.server_address[1], b'GET http://[x/metrics HTTP/1.0\r\n\r\n')
    finally:
        server.shutdown()
        server.server_close()
    assert answer.startswith(b'HTTP/1.0 404 ')
    assert 'Traceback' not in capfd.readouterr().err


def test_idle_client_is_dropped():
    server = exporter.make_server(config(target('http://nas-a.example.net:8384')), {}, '127.0.0.1', 0, client_timeout=0.3)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        started = time.monotonic()
        answer = raw_request(server.server_address[1], b'', wait=5.0)
        elapsed = time.monotonic() - started
    finally:
        server.shutdown()
        server.server_close()
    assert b'<still open>' not in answer
    assert elapsed < 3.0


@pytest.mark.parametrize('folder', [{}, {'label': 'No id'}, {'id': ''}, {'id': 7}])
def test_folder_without_an_id_is_a_wrong_shape(folder):
    """The exporter asks a target only for folder IDs that the target declared."""
    with FakeSyncthing(routes(folders=[FOLDERS[0], folder])) as fake:
        status, text = scrape(config(target(fake.url)))
        assert '/rest/db/status' not in fake.paths()
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='invalid_shape'): 1}


@pytest.mark.parametrize('state', ['Idle', 'has space', 'x' * 40, '', MARKER + '!'])
def test_folder_state_outside_the_expected_form_becomes_other(state):
    with FakeSyncthing(routes(replace={db_path('alpha'): ok({**DB['alpha'], 'state': state})})) as fake:
        status, text = scrape(config(target(fake.url)))
    samples = parse(text)
    assert status == 200
    assert samples[series('folder_state', **folder_labels('alpha', 'Alpha'), state='other')] == 1
    assert MARKER not in text


@pytest.mark.parametrize('kind', ['folders', 'devices'])
def test_row_count_is_capped(monkeypatch, kind):
    module = load_exporter()
    monkeypatch.setattr(module, 'MAX_ROWS', 3)
    folders, replace = FOLDERS, {}
    if kind == 'folders':
        folders = [{'id': f'f{i}', 'label': f'F{i}'} for i in range(4)]
    else:
        ids = sorted(d['deviceID'] for d in json.loads(NODE_CAPTURE.read_text())['devices'])[:4]
        replace['/rest/system/connections'] = ok({'connections': {i: {'connected': True} for i in ids}})
    with FakeSyncthing(routes(folders=folders, replace=replace)) as fake:
        status, text = scrape(config(target(fake.url)), module=module)
    assert status == 200
    assert parse(text) == {series('target_up', **T): 0, series('target_error', **T, reason='invalid_shape'): 1}


# --- command ----------------------------------------------------------------

def test_default_bind_address_is_loopback(tmp_path):
    with FakeSyncthing(routes()) as fake:
        with exporter_process(tmp_path, config(target(fake.url)), {KEY_ENV: KEY}) as run:
            assert run.host == '127.0.0.1', run.stderr
            assert http_get(f'http://127.0.0.1:{run.port}/metrics')[0] == 200
    help_text = subprocess.run([sys.executable, '-B', str(EXPORTER), '--help'], capture_output=True, text=True, timeout=30)
    assert help_text.returncode == 0 and '127.0.0.1' in help_text.stdout and '9174' in help_text.stdout


@pytest.mark.parametrize('edit', [
    lambda cfg: cfg.update(targets=[]),
    lambda cfg: cfg.update(targets='nas-a'),
    lambda cfg: cfg.update(timeoutSeconds=0),
    lambda cfg: cfg.update(timeoutSeconds='5'),
    lambda cfg: cfg['targets'].append(dict(cfg['targets'][0])),  # one name twice
    lambda cfg: cfg['targets'][0].update(url='file:///etc/hosts'),
    lambda cfg: cfg['targets'][0].update(url='nas-a.example.net:8384'),
    lambda cfg: cfg['targets'][0].update(url='http://nas-a.example.net:8384/?x=1'),
    lambda cfg: cfg['targets'][0].update(url='http://nas-a.example.net:8384/#part'),
    lambda cfg: cfg['targets'][0].update(url='http://user:' + KEY + chr(64) + 'nas-a.example.net:8384'),
    lambda cfg: cfg['targets'][0].update(url='http://user' + chr(64) + 'nas-a.example.net:8384'),
    lambda cfg: cfg['targets'][0].update(apiKeyEnv=KEY),  # a key where a variable name belongs
    lambda cfg: cfg['targets'][0].pop('site'),
    lambda cfg: cfg['targets'][0].update(name=7),
])
def test_command_refuses_a_bad_config_without_echoing_values(tmp_path, edit):
    cfg = config(target('http://nas-a.example.net:8384'))
    edit(cfg)
    with exporter_process(tmp_path, cfg, {KEY_ENV: KEY}) as run:
        assert run.port is None
    assert 'config' in run.stderr and 'Traceback' not in run.stderr
    assert KEY not in run.stdout + run.stderr


def test_command_refuses_a_config_that_is_not_json(tmp_path):
    path = tmp_path / 'broken.json'
    path.write_text('{not json')
    result = subprocess.run([sys.executable, '-B', str(EXPORTER), '--config', str(path), '--port', '0'],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 2 and 'config' in result.stderr and 'Traceback' not in result.stderr


# --- dashboard --------------------------------------------------------------

IDENT = re.compile(r'[a-zA-Z_:][a-zA-Z0-9_:]*')
PROMQL_WORDS = {'by', 'without', 'on', 'ignoring', 'group_left', 'group_right', 'bool', 'and', 'or', 'unless', 'offset'}


def metric_names(expr):
    """Metric names in a PromQL expression: every identifier that is not a function, a keyword or a label."""
    expr = re.sub(r'"(?:[^"\\]|\\.)*"', '""', expr)  # string literals
    expr = re.sub(r'\b(by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)', ' ', expr)  # label lists
    expr = re.sub(r'\{[^}]*\}', ' ', expr)  # label matchers
    expr = re.sub(r'\[[^\]]*\]', ' ', expr)  # range selectors
    expr = re.sub(r'\$\{?\w+\}?', ' ', expr)  # dashboard variables
    names = set()
    for match in IDENT.finditer(expr):
        if expr[match.end():].lstrip().startswith('(') or match.group() in PROMQL_WORDS:
            continue
        names.add(match.group())
    return names


def walk(node):
    yield node
    for child in (node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()):
        yield from walk(child)


def test_dashboard_queries_use_only_metrics_the_exporter_emits():
    raw = DASHBOARD.read_text()
    board = json.loads(raw)
    families = set(exporter.METRIC_FAMILIES)
    assert board['uid'] == 'syncthing-plane' and board['title'] == 'Syncthing plane'

    exprs = [node['expr'] for node in walk(board) if isinstance(node, dict) and 'expr' in node]
    assert len(exprs) >= 8
    for expr in exprs:
        names = metric_names(expr)
        assert names and names <= families, f'{expr!r} uses {sorted(names - families)}'
    assert set(re.findall(r'\b[a-z]+_syncthing_[a-z_]+|\bsyncthing_[a-z_]+', raw)) <= families  # also the variable queries
    assert metric_names('sum by (target) (rate(other_metric{a="b"}[5m])) / on (x) syncthing_plane_target_up') == {
        'other_metric', P + 'target_up'}

    # No hard-coded datasource: every datasource reference is the dashboard variable.
    sources = [node['datasource'] for node in walk(board) if isinstance(node, dict) and 'datasource' in node]
    assert sources and all(source == {'type': 'prometheus', 'uid': '${DS_PROMETHEUS}'} for source in sources)
    variables = {v['name']: v for v in board['templating']['list']}
    assert variables['DS_PROMETHEUS']['type'] == 'datasource' and variables['DS_PROMETHEUS']['query'] == 'prometheus'
    assert not variables['DS_PROMETHEUS'].get('current')
    assert all('datasource' in panel and panel['targets'] for panel in board['panels'])
