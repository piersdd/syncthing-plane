"""Tests for the read API: two JSON paths over a registry checkout, read-only."""
import contextlib
import http
import http.client
import importlib.util
import json
import os
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'syncthing_plane_api.py'
EXAMPLE = ROOT / 'examples' / 'registry.json'

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
import registry_model as model  # noqa: E402


def load_api():
    spec = importlib.util.spec_from_file_location('syncthing_plane_api', API)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


api = load_api()

GIT_VARS = ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY', 'GIT_CEILING_DIRECTORIES')
GIT_ID = ['-c', 'user.name=test', '-c', 'user.email=test@example.com', '-c', 'commit.gpgsign=false']


@pytest.fixture(autouse=True)
def hermetic_git(monkeypatch):
    """Git reads no system or user config, so the caller's settings change no result."""
    monkeypatch.setenv('GIT_CONFIG_NOSYSTEM', '1')
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', os.devnull)
    for name in GIT_VARS:
        monkeypatch.delenv(name, raising=False)


def git(cwd, *args):
    return subprocess.run(['git', '-C', str(cwd), *GIT_ID, *args], check=True, capture_output=True, text=True,
                          timeout=60).stdout.strip()


def commit_registry(repo, data, message='registry'):
    (repo / 'registry.json').write_bytes(data)
    git(repo, 'add', 'registry.json')
    git(repo, 'commit', '-q', '-m', message)
    return git(repo, 'rev-parse', 'HEAD')


def new_checkout(tmp_path, data=None):
    repo = tmp_path / 'registry'
    repo.mkdir()
    git(repo, '-c', 'init.defaultBranch=main', 'init', '-q')
    sha = commit_registry(repo, EXAMPLE.read_bytes() if data is None else data)
    return SimpleNamespace(repo=repo, path=repo / 'registry.json', sha=sha)


@pytest.fixture
def checkout(tmp_path):
    return new_checkout(tmp_path)


def changed_registry(**changes):
    reg = json.loads(EXAMPLE.read_text())
    reg.update(changes)
    return model.canonical(reg).encode('utf-8')


# --- in-process server ------------------------------------------------------

@contextlib.contextmanager
def serving(path):
    server = api.make_server(api.load_registry(path), '127.0.0.1', 0)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)  # short poll: fast shutdown
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def request(port, method, path, body=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
    try:
        conn.request(method, path, body=body)
        response = conn.getresponse()
        return SimpleNamespace(status=response.status, headers=response.headers, body=response.read())
    finally:
        conn.close()


def raw_request(port, data, wait=5.0):
    """Send bytes and return everything the service answers until it closes the connection."""
    with socket.create_connection(('127.0.0.1', port), timeout=wait) as sock:
        if data:
            sock.sendall(data)
        chunks = []
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)
        except socket.timeout:
            chunks.append(b'<still open>')
        return b''.join(chunks)


def get_json(port, path):
    response = request(port, 'GET', path)
    assert response.status == 200, response.body
    assert response.headers['Content-Type'] == 'application/json'
    return json.loads(response.body)


# --- the two paths ----------------------------------------------------------

def test_intent_serves_serial_commit_devices_and_folders(checkout):
    reg = model.load(checkout.path)
    with serving(checkout.path) as port:
        body = get_json(port, '/v1/intent')
    assert body == {'serial': reg['serial'], 'commit': checkout.sha,
                    'devices': reg['devices'], 'folders': reg['folders']}


def test_matrix_is_the_st_registry_matrix(checkout):
    reg = model.load(checkout.path)
    with serving(checkout.path) as port:
        body = get_json(port, '/v1/matrix')
    assert body['serial'] == reg['serial'] and body['commit'] == checkout.sha
    assert body['devices'] == sorted(reg['devices'])
    assert [row['id'] for row in body['folders']] == sorted(reg['folders'])
    # The same table as `st-registry matrix`, rebuilt from the JSON.
    devs = body['devices']
    lines = ['| folder | ' + ' | '.join(devs) + ' |', '|---|' + '---|' * len(devs)]
    for row in body['folders']:
        lines.append('| ' + ' | '.join([row['id']] + [row['members'].get(dev, '-') for dev in devs]) + ' |')
    assert '\n'.join(lines) + '\n' == model.matrix(reg)


def test_matrix_resolves_groups_to_devices(checkout):
    reg = model.load(checkout.path)
    with serving(checkout.path) as port:
        rows = {row['id']: row['members'] for row in get_json(port, '/v1/matrix')['folders']}
    for fid in reg['folders']:
        assert rows[fid] == model.resolve_members(reg, fid)
        assert not any(member.startswith('@') for member in rows[fid])


def test_a_query_string_does_not_change_the_answer(checkout):
    with serving(checkout.path) as port:
        assert request(port, 'GET', '/v1/intent?serial=1').body == request(port, 'GET', '/v1/intent').body


def test_the_registry_is_read_once_at_start(checkout):
    """A commit after start changes no response: each answer names the commit it was built from."""
    with serving(checkout.path) as port:
        before = get_json(port, '/v1/intent')
        commit_registry(checkout.repo, changed_registry(serial=before['serial'] + 1))
        assert get_json(port, '/v1/intent') == before
        assert get_json(port, '/v1/matrix')['commit'] == checkout.sha


def test_responses_are_not_cached_and_not_sniffed(checkout):
    with serving(checkout.path) as port:
        response = request(port, 'GET', '/v1/matrix')
    assert response.headers['Cache-Control'] == 'no-store'
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert response.headers['Content-Length'] == str(len(response.body))
    assert 'Python' not in response.headers['Server']


# --- refusals at the request ------------------------------------------------

@pytest.mark.parametrize('path', ['/', '/v1', '/v1/', '/v1/intent/', '/v1/drift', '/v1/INTENT', '/v1//intent',
                                  '/v1/intent/../matrix', '/v1/matrix%2F', '/metrics', '*'])
def test_any_other_path_gives_404(checkout, path):
    with serving(checkout.path) as port:
        response = request(port, 'GET', path)
    assert response.status == 404
    assert json.loads(response.body) == {'error': 'not found'}


@pytest.mark.parametrize('method', ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'TRACE', 'CONNECT'])
@pytest.mark.parametrize('path', ['/v1/intent', '/v1/matrix', '/nope'])
def test_any_other_method_gives_405_and_writes_nothing(checkout, method, path):
    before = checkout.path.read_bytes(), checkout.path.stat().st_mtime_ns
    with serving(checkout.path) as port:
        response = request(port, method, path, body=b'{"serial": 99}')
        assert get_json(port, '/v1/intent')['serial'] == model.load(checkout.path)['serial']
    assert response.status == 405
    assert response.headers['Allow'] == 'GET'
    assert json.loads(response.body) == {'error': 'method not allowed'}
    assert (checkout.path.read_bytes(), checkout.path.stat().st_mtime_ns) == before
    assert git(checkout.repo, 'status', '--porcelain') == ''
    assert git(checkout.repo, 'rev-parse', 'HEAD') == checkout.sha


def test_head_gives_405_with_no_body(checkout):
    # A raw socket: http.client reads no body after HEAD, so it would hide one.
    with serving(checkout.path) as port:
        answer = raw_request(port, b'HEAD /v1/intent HTTP/1.0\r\n\r\n')
    head, _, body = answer.partition(b'\r\n\r\n')
    assert head.startswith(b'HTTP/1.0 405 Method Not Allowed\r\n')
    assert body == b''


@pytest.mark.parametrize('data, status', [
    (b'BR\x01EW /v1/intent HTTP/1.0\r\n\r\n', 501),
    (b'BREW /v1/intent HTTP/1.0\r\n\r\n', 501),
    (b'GET /v1/a b HTTP/1.1\r\n\r\n', 400),
    (b'GET /' + b'x' * 70000 + b' HTTP/1.0\r\n\r\n', 414),
], ids=['control-character-method', 'unknown-method', 'bad-request-line', 'long-request-line'])
def test_a_request_that_cannot_be_parsed_gets_a_json_error_with_no_request_content(checkout, data, status):
    with serving(checkout.path) as port:
        answer = raw_request(port, data)
    head, _, body = answer.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    # The standard reason phrase of this Python version; 414's phrase changed in 3.13.
    assert lines[0] == b'HTTP/1.0 %d %s' % (status, http.HTTPStatus(status).phrase.encode('ascii'))
    assert json.loads(body) == {'status': status}
    for header in (b'Content-Type: application/json', b'Cache-Control: no-store', b'X-Content-Type-Options: nosniff'):
        assert header in lines
    assert b'BR' not in head and b'/v1' not in head and b'xxxx' not in head


def test_malformed_request_target_gets_an_answer_and_no_traceback(checkout, capfd):
    with serving(checkout.path) as port:
        answer = raw_request(port, b'GET http://[x/v1/intent HTTP/1.0\r\n\r\n')
    assert answer.startswith(b'HTTP/1.0 404 ')
    assert 'Traceback' not in capfd.readouterr().err


def test_idle_client_is_dropped(checkout):
    server = api.make_server(api.load_registry(checkout.path), '127.0.0.1', 0, client_timeout=0.3)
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


# --- refusals at start ------------------------------------------------------

def refused(path, match):
    with pytest.raises((api.StartError, model.RegistryError), match=match):
        api.load_registry(path)


def test_an_uncommitted_change_is_refused(checkout):
    checkout.path.write_bytes(changed_registry(serial=8))
    refused(checkout.path, 'differs from its commit')


def test_an_untracked_registry_is_refused(checkout):
    other = checkout.repo / 'other.json'
    other.write_bytes(EXAMPLE.read_bytes())
    refused(other, 'not committed at HEAD')


def test_a_registry_outside_git_is_refused(tmp_path):
    path = tmp_path / 'registry.json'
    path.write_bytes(EXAMPLE.read_bytes())
    refused(path, 'not in a git work tree')


def test_a_missing_registry_is_refused(tmp_path):
    refused(tmp_path / 'absent.json', 'cannot read the registry file')


def test_an_invalid_committed_registry_is_refused(tmp_path):
    reg = json.loads(EXAMPLE.read_text())
    reg['serial'] = 'seven'
    checkout = new_checkout(tmp_path, model.canonical(reg).encode('utf-8'))
    refused(checkout.path, 'invariant: schema')


def test_a_registry_that_is_not_canonical_is_refused(tmp_path):
    checkout = new_checkout(tmp_path, json.dumps(json.loads(EXAMPLE.read_text())).encode('utf-8'))
    refused(checkout.path, 'invariant: canonical-form')


def test_a_checkout_that_another_user_owns_names_the_cause(checkout, monkeypatch):
    # git refuses a repository that another user owns unless safe.directory
    # names it. The refusal carries git's reason, not only "not in a git work tree".
    monkeypatch.setenv('GIT_TEST_ASSUME_DIFFERENT_OWNER', '1')
    refused(checkout.path, 'dubious ownership')


def test_git_location_variables_are_not_passed_to_git(checkout, tmp_path, monkeypatch):
    parent = tmp_path / 'other'
    parent.mkdir()
    other = new_checkout(parent, changed_registry(serial=8))
    monkeypatch.setenv('GIT_DIR', str(other.repo / '.git'))
    monkeypatch.setenv('GIT_WORK_TREE', str(other.repo))
    snapshot = api.load_registry(checkout.path)
    assert (snapshot.commit, snapshot.serial) == (checkout.sha, 7)


def test_a_registry_in_a_subdirectory_is_served(tmp_path):
    repo = tmp_path / 'repo'
    (repo / 'sub').mkdir(parents=True)
    git(repo, '-c', 'init.defaultBranch=main', 'init', '-q')
    shutil.copy(EXAMPLE, repo / 'sub' / 'registry.json')
    git(repo, 'add', 'sub/registry.json')
    git(repo, 'commit', '-q', '-m', 'registry')
    with serving(repo / 'sub' / 'registry.json') as port:
        assert get_json(port, '/v1/intent')['commit'] == git(repo, 'rev-parse', 'HEAD')


# --- command ----------------------------------------------------------------

def run_command(*args, env=None, timeout=60):
    return subprocess.run([sys.executable, '-B', str(API), *args], capture_output=True, text=True, timeout=timeout,
                          env=env)


@contextlib.contextmanager
def api_process(argv, env=None, cwd=None):
    """Start a command. After the block, the result holds stdout and stderr."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=cwd)
    ready, _, _ = select.select([proc.stderr], [], [], 60)  # a child that never prints does not hang the suite
    first = proc.stderr.readline() if ready else ''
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


def test_default_bind_address_is_loopback(checkout):
    with api_process([sys.executable, '-B', str(API), '--registry', str(checkout.path), '--port', '0']) as run:
        assert run.host == '127.0.0.1', run.stderr
        assert checkout.sha[:12] in run.stderr
        assert get_json(run.port, '/v1/intent')['commit'] == checkout.sha
    help_text = run_command('--help')
    assert help_text.returncode == 0 and '127.0.0.1' in help_text.stdout and '9175' in help_text.stdout


@pytest.mark.parametrize('address', ['localhost', '::1', '127.0.0.1:80', ''])
def test_listen_address_must_be_an_ipv4_address(checkout, address):
    result = run_command('--registry', str(checkout.path), '--listen-address', address, '--port', '0', timeout=20)
    assert result.returncode == 2
    assert 'IPv4' in result.stderr and 'listening' not in result.stderr


def test_command_refusal_exits_2_with_one_line(checkout):
    checkout.path.write_bytes(changed_registry(serial=8))
    result = run_command('--registry', str(checkout.path), '--port', '0', timeout=20)
    assert result.returncode == 2
    assert result.stderr.count('\n') == 1
    assert result.stderr.startswith('syncthing-plane-api: refused: ')


# --- no Syncthing config, no connection, no write ---------------------------

AUDIT_WRAPPER = '''
import json, os, runpy, sys
log = open(sys.argv[1], 'w', buffering=1)
log.write(json.dumps(['prefixes', sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix]) + '\\n')
WATCH = {'open', 'os.listdir', 'os.scandir', 'os.chdir', 'sqlite3.connect', 'ctypes.dlopen', 'glob.glob',
         'socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname', 'socket.gethostbyname_ex',
         'socket.gethostbyaddr', 'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg', 'http.client.connect',
         'urllib.Request', 'subprocess.Popen', 'os.system', 'os.posix_spawn', 'os.spawn', 'os.fork',
         'os.remove', 'os.rename', 'os.rmdir', 'os.mkdir', 'os.truncate', 'os.symlink', 'os.link', 'os.utime',
         'os.chmod', 'os.chown', 'shutil.rmtree', 'shutil.copyfile', 'shutil.move'}

def plain(value):
    if isinstance(value, (str, int, type(None))):
        return value
    if isinstance(value, bytes):
        return os.fsdecode(value)
    if isinstance(value, (list, tuple)):
        return [plain(item) for item in value]
    return repr(value)

def hook(event, args):
    if event in WATCH or event.startswith('os.exec'):
        log.write(json.dumps([event] + [plain(a) for a in args]) + '\\n')

sys.addaudithook(hook)
script = sys.argv[2]
sys.path.insert(0, os.path.dirname(script))
sys.argv = sys.argv[2:]
runpy.run_path(script, run_name='__main__')
'''

NETWORK = {'socket.connect', 'socket.getaddrinfo', 'socket.gethostbyname', 'socket.gethostbyname_ex',
           'socket.gethostbyaddr', 'socket.getnameinfo', 'socket.sendto', 'socket.sendmsg', 'http.client.connect',
           'urllib.Request'}
READS = {'open', 'os.listdir', 'os.scandir'}
SPAWNS = {'subprocess.Popen', 'os.posix_spawn'}
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def plant_syncthing_config(tmp_path, gui_port):
    """A Syncthing config at every place that Syncthing or a tool looks for one."""
    home = tmp_path / 'home'
    places = {
        'home': home,
        'STCONFDIR': tmp_path / 'stconf',
        'STHOMEDIR': tmp_path / 'sthome',
    }
    dirs = [places['STCONFDIR'], places['STHOMEDIR'], home / 'Library' / 'Application Support' / 'Syncthing',
            home / '.local' / 'state' / 'syncthing', home / '.config' / 'syncthing']
    key = 'key-' + secrets.token_hex(12)
    for d in dirs:
        d.mkdir(parents=True)
        (d / 'config.xml').write_text(
            f'<configuration><gui><address>127.0.0.1:{gui_port}</address><apikey>{key}</apikey></gui></configuration>\n')
    return places


def under(path, roots):
    return any(path == root or path.startswith(root.rstrip(os.sep) + os.sep) for root in roots)


def test_the_service_reads_no_syncthing_config_opens_no_connection_and_writes_nothing(checkout, tmp_path):
    # A listener stands in for the daemon at the address that every planted config names.
    with socket.socket() as daemon:
        daemon.bind(('127.0.0.1', 0))
        daemon.listen(8)
        places = plant_syncthing_config(tmp_path, daemon.getsockname()[1])
        wrapper = tmp_path / 'audit_wrapper.py'
        wrapper.write_text(AUDIT_WRAPPER)
        log = tmp_path / 'audit.jsonl'
        cwd = tmp_path / 'cwd'  # an empty working directory, outside every allowed root
        cwd.mkdir()
        env = {'PATH': os.environ.get('PATH', ''), 'HOME': str(places['home']),
               'STCONFDIR': str(places['STCONFDIR']), 'STHOMEDIR': str(places['STHOMEDIR']),
               'XDG_CONFIG_HOME': str(places['home'] / '.config'), 'XDG_STATE_HOME': str(places['home'] / '.local' / 'state'),
               'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull}
        before = checkout.path.read_bytes(), checkout.path.stat().st_mtime_ns
        argv = [sys.executable, '-I', '-B', str(wrapper), str(log), str(API),
                '--registry', str(checkout.path), '--port', '0']
        with api_process(argv, env=env, cwd=cwd) as run:
            assert run.port, run.stderr
            assert get_json(run.port, '/v1/intent')['commit'] == checkout.sha
            assert get_json(run.port, '/v1/matrix')['commit'] == checkout.sha
            for method in ('POST', 'PUT', 'PATCH', 'DELETE'):
                assert request(run.port, method, '/v1/intent', body=b'{}').status == 405
            assert request(run.port, 'GET', '/rest/config').status == 404
            assert request(run.port, 'BREW', '/v1/intent').status == 501
        readable, _, _ = select.select([daemon], [], [], 0)
        assert readable == [], 'something connected to the daemon address'

    lines = [json.loads(line) for line in log.read_text().splitlines()]
    assert lines[0][0] == 'prefixes'
    events = lines[1:]
    assert any(e[0] == 'open' and str(e[1]).endswith('registry.json') for e in events), 'the audit hook saw nothing'

    assert [e for e in events if e[0] in NETWORK] == []

    # An allowlist: the service reads only the interpreter, its own directory and the registry checkout.
    raw_roots = [*lines[0][1:], str(ROOT), str(checkout.repo)]
    roots = sorted({r for root in raw_roots for r in (os.path.normpath(root), os.path.realpath(root))})

    def allowed(path):
        if isinstance(path, int):  # an open of a file descriptor: a pipe or a socket
            return True
        full = os.path.normpath(os.path.join(str(cwd), path))
        return full == os.devnull or under(full, roots) or under(os.path.realpath(full), roots)
    assert [e[:2] for e in events if e[0] in READS and not allowed(e[1])] == []

    opened = [e for e in events if e[0] == 'open' and isinstance(e[1], str)]
    syncthing_dirs = [str(p) for p in places.values()]
    assert [e[1] for e in opened if any(e[1].startswith(d) for d in syncthing_dirs)] == []
    assert [e[1] for e in opened if os.path.basename(e[1]) == 'config.xml'] == []

    def writes(e):
        mode, flags = e[2], e[3]
        by_mode = isinstance(mode, str) and any(c in mode for c in 'wax+')
        by_flags = isinstance(flags, int) and flags & WRITE_FLAGS
        return (by_mode or by_flags) and e[1] != os.devnull
    assert [e[1] for e in events if e[0] == 'open' and writes(e)] == []

    spawned = [e for e in events if e[0] == 'subprocess.Popen']
    assert spawned, 'the commit comes from git'
    for e in spawned:
        argv_ = e[2]
        assert os.path.basename(argv_[0]) == 'git' and argv_[1] == '-C' and argv_[3] in ('rev-parse', 'cat-file'), argv_
        assert os.path.realpath(argv_[2]) == os.path.realpath(checkout.repo), argv_
    assert [e for e in events if e[0] == 'os.posix_spawn' and os.path.basename(str(e[1])) != 'git'] == []
    others = [e for e in events if e[0] not in NETWORK | READS | SPAWNS]
    assert others == []

    assert (checkout.path.read_bytes(), checkout.path.stat().st_mtime_ns) == before
    assert git(checkout.repo, 'status', '--porcelain') == ''


def test_the_source_names_no_syncthing_endpoint_or_key():
    source = API.read_text()
    for needle in ('8384', 'config.xml', 'STCONFDIR', 'STHOMEDIR', 'X-API-Key', 'apikey', '/rest/'):
        assert needle not in source, needle
