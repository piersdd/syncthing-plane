#!/usr/bin/env python3
"""Read-only JSON API over a registry checkout: intent and the membership matrix.

Usage:

    syncthing-plane-api --registry FILE [--listen-address A] [--port N]

FILE is the registry file in a git checkout of the registry repository. At
start the service reads FILE once, takes the commit from the checkout's HEAD,
and checks that FILE holds exactly the bytes of that commit. It refuses to
start when FILE differs from HEAD, is not committed, is not in a git work
tree, or fails a registry check (the same checks as `st-registry`). A
refusal exits 2 and prints one line to stderr in the form
`syncthing-plane-api: refused: <message>`.

The service serves two paths, GET only:

    /v1/intent   {"serial", "commit", "devices", "folders"}
    /v1/matrix   {"serial", "commit", "devices": [names],
                  "folders": [{"id", "members": {device: type}}]}

`serial` is the registry serial and `commit` is the full commit ID that the
answer was built from. Intent is the devices and folders of the registry as
they are written. The matrix resolves each folder's members to devices with
the computation that `st-registry matrix` prints, so the two cannot disagree.
A commit after start changes no answer: restart the service to serve it.

A GET of any other path gives 404. Any method other than GET gives 405 on
every path, HEAD included (501 for a method that HTTP does not define). Each
error reply is JSON and holds no request content.

The service writes no file and changes no repository. It reads no Syncthing
config, holds no API key and opens no connection to a Syncthing daemon
(Starbase ADR 0048 decision 1). It makes no name lookup. It runs `git` only
to read the commit, and only at start.

The default bind address is 127.0.0.1 and the default port is 9175. The
service has no authentication of its own; a proxy in front of it supplies
that. It writes no access log.

`git` comes from PATH, or from the environment variable
SYNCTHING_PLANE_GIT when that is set. git gets no variable that points it at
another repository, and it reads local objects only.
"""
import argparse
import ipaddress
import json
import os
import re
import socketserver
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

# The service writes nothing, so no bytecode cache either.
if __name__ == '__main__':
    sys.dont_write_bytecode = True

import registry_model as model

PROG = 'syncthing-plane-api'
DEFAULT_ADDRESS = '127.0.0.1'
DEFAULT_PORT = 9175
CLIENT_TIMEOUT = 10  # seconds; a silent client loses its connection
GIT_TIMEOUT = 30
COMMIT = re.compile(r'[0-9a-f]{40}|[0-9a-f]{64}')
# Variables that point git at another repository. The checkout of the
# registry file decides the repository, so git gets none of these.
GIT_LOCATION_VARS = ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
                     'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_NAMESPACE')


class StartError(Exception):
    """The service cannot build its answers. The message names the reason."""


def _git(cwd, args, refusal):
    command = [os.environ.get('SYNCTHING_PLANE_GIT') or 'git', '-C', str(cwd), *args]
    env = {name: value for name, value in os.environ.items() if name not in GIT_LOCATION_VARS}
    # No fetch from a promisor remote and no prompt: git reads local objects only.
    env.update(GIT_NO_LAZY_FETCH='1', GIT_TERMINAL_PROMPT='0')
    try:
        result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=GIT_TIMEOUT,
                                check=False, env=env)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise StartError(f'cannot run git ({type(exc).__name__})') from None
    if result.returncode != 0:
        # git's own first line names the cause, for example a checkout that
        # another user owns ("detected dubious ownership").
        lines = os.fsdecode(result.stderr).strip().splitlines()
        cause = f' (git: {lines[0][:200]})' if lines else ''
        raise StartError(refusal + cause)
    return result.stdout


def committed(path):
    """Return (commit, bytes) of `path` at the HEAD of its git work tree."""
    path = Path(path).resolve()
    top = os.fsdecode(_git(path.parent, ['rev-parse', '--show-toplevel'],
                           'the registry file is not in a git work tree')).rstrip('\n')
    try:
        relative = path.relative_to(Path(top).resolve()).as_posix()
    except ValueError:
        raise StartError('the registry file is not in a git work tree') from None
    commit = os.fsdecode(_git(top, ['rev-parse', '--verify', '--quiet', 'HEAD^{commit}'],
                              'the git work tree has no HEAD commit')).strip()
    if not COMMIT.fullmatch(commit):
        raise StartError('git gave a HEAD that is not a commit ID')
    blob = _git(top, ['cat-file', 'blob', f'{commit}:{relative}'],
                f'the registry file is not committed at HEAD {commit[:12]}')
    return commit, blob


def load_registry(path):
    """Read the registry once and return the snapshot that every answer is built from."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise StartError(f'cannot read the registry file ({type(exc).__name__})') from None
    commit, blob = committed(path)
    if data != blob:
        raise StartError(f'the registry file differs from its commit {commit[:12]}; commit or discard the change')
    reg = model.loads(blob)
    return SimpleNamespace(serial=reg['serial'], commit=commit, registry=reg)


def answers(snapshot):
    """Path -> encoded JSON body. Built once, so a request runs no registry code."""
    reg = snapshot.registry
    head = {'serial': snapshot.serial, 'commit': snapshot.commit}
    intent = {**head, 'devices': reg['devices'], 'folders': reg['folders']}
    matrix = {**head, 'devices': sorted(reg['devices']),
              'folders': [{'id': fid, 'members': members} for fid, members in model.matrix_rows(reg)]}
    return {'/v1/intent': encode(intent), '/v1/matrix': encode(matrix)}


def encode(obj):
    # ASCII only: every non-ASCII or control character is a JSON escape.
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True) + '\n').encode('ascii')


NOT_FOUND = encode({'error': 'not found'})
NOT_ALLOWED = encode({'error': 'method not allowed'})


class Server(ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer.server_bind looks up the host name of the bind address.
        # The service makes no name lookup, so it binds without one.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


def make_server(snapshot, address=DEFAULT_ADDRESS, port=DEFAULT_PORT, client_timeout=CLIENT_TIMEOUT):
    """Return an HTTP server that is bound and not yet serving."""
    address = str(ipaddress.IPv4Address(address))  # a literal only: no name lookup
    routes = answers(snapshot)

    class Handler(BaseHTTPRequestHandler):
        timeout = client_timeout

        def version_string(self):  # the Server header names no Python version
            return PROG

        def do_GET(self):
            try:
                path = urllib.parse.urlsplit(self.path).path
            except ValueError:
                path = None
            body = routes.get(path)
            if body is None:
                self.reply(404, NOT_FOUND)
            else:
                self.reply(200, body)

        def refuse(self):
            self.reply(405, NOT_ALLOWED, {'Allow': 'GET'})

        do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = do_CONNECT = refuse

        def reply(self, status, body, headers=None):
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('X-Content-Type-Options', 'nosniff')
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                if getattr(self, 'command', None) != 'HEAD':
                    self.wfile.write(body)
            except OSError:  # the client closed the connection
                pass

        def send_error(self, code, message=None, explain=None):
            # The stdlib calls this for a request that it cannot parse (400,
            # 414, 431) or a method that HTTP does not define (501). Its own
            # reply echoes the request in the status line. This one has the
            # standard reason phrase and the headers and JSON body of every
            # other reply, with no request content.
            self.close_connection = True
            self.reply(int(code), encode({'status': int(code)}), {'Connection': 'close'})

        def log_message(self, fmt, *args):  # no access log
            return

    return Server((address, port), Handler)


def build_parser():
    parser = argparse.ArgumentParser(
        prog=PROG, description='Read-only JSON API over a registry checkout: /v1/intent and /v1/matrix.',
        epilog='The registry file must be committed at the HEAD of its git checkout.')
    parser.add_argument('--registry', required=True, metavar='FILE', help='the registry file in a git checkout')
    parser.add_argument('--listen-address', default=DEFAULT_ADDRESS, metavar='A',
                        help='IPv4 bind address (default: %(default)s)')
    parser.add_argument('--port', type=int, default=DEFAULT_PORT, metavar='N',
                        help='bind port; 0 selects a free port (default: %(default)s)')
    return parser


def refusal_line(message):
    if model.unprintable(message):
        message = json.dumps(message)
    return f'{PROG}: refused: {message}'


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        address = str(ipaddress.IPv4Address(args.listen_address))
    except ValueError:
        print(f'{PROG}: --listen-address must be an IPv4 address', file=sys.stderr)
        return 2
    try:
        snapshot = load_registry(args.registry)
    except (StartError, model.RegistryError) as exc:
        print(refusal_line(str(exc)), file=sys.stderr)
        return 2
    try:
        server = make_server(snapshot, address, args.port)
    except (OSError, OverflowError) as exc:
        print(f'{PROG}: cannot bind {address}:{args.port} ({exc.__class__.__name__})', file=sys.stderr)
        return 1
    print(f'{PROG}: listening on {server.server_address[0]}:{server.server_address[1]} '
          f'(registry serial {snapshot.serial}, commit {snapshot.commit[:12]})', file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
