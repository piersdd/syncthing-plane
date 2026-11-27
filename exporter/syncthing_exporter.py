#!/usr/bin/env python3
"""Read-only Prometheus exporter for the Syncthing REST API.

Usage:

    python3 -B exporter/syncthing_exporter.py --config FILE [--listen-address A] [--port N]

The exporter serves the metrics on `/metrics` and on `/`. Every other path
gives 404. The default bind address is 127.0.0.1 and the default port is 9174.

Config file (JSON):

    {
      "timeoutSeconds": 5,
      "targets": [
        {"name": "nas-a", "site": "site-a",
         "url": "http://nas-a.example.net:8384", "apiKeyEnv": "ST_KEY_NAS_A"}
      ]
    }

`timeoutSeconds` is the limit for one whole request to a target. The URL of a
target holds no query, no fragment and no credentials. `apiKeyEnv` names
the environment variable that holds the API key of that target. The key comes
from the environment only. The exporter does not print, log or export a key.

Each scrape sends GET requests only, to four paths of each target:
`/rest/system/status`, `/rest/system/connections`, `/rest/config/folders` and
`/rest/db/status?folder=ID`. The exporter does not follow a redirect and does
not use a proxy. It reads the targets of one scrape in parallel, and it runs
one scrape at a time.

Metrics. All are gauges. All carry the labels `target` and `site`.

    syncthing_plane_target_up             1 when the three target calls succeed
    syncthing_plane_target_error          + reason; 1 for a failure, 0 with reason "none"
    syncthing_plane_uptime_seconds        daemon uptime
    syncthing_plane_device_connected      + device (first 7 characters of the device ID)
    syncthing_plane_connected_devices     count of connected devices
    syncthing_plane_folder_up             + folder, folder_label; 1 when the status call succeeds
    syncthing_plane_folder_error          + folder, folder_label, reason; only for a failure
    syncthing_plane_folder_need_bytes     + folder, folder_label
    syncthing_plane_folder_global_bytes   + folder, folder_label
    syncthing_plane_folder_in_sync_bytes  + folder, folder_label
    syncthing_plane_folder_in_sync        + folder, folder_label; 1 when need bytes is 0
    syncthing_plane_folder_state          + folder, folder_label, state; always 1.
                                          A state outside the Syncthing form is "other".

The `reason` label holds one of the strings in REASONS. A failed target gives
`target_up 0` and the scrape still answers 200 for the other targets.
"""
import argparse
import concurrent.futures
import http.client
import json
import math
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROG = 'syncthing-plane-exporter'
PREFIX = 'syncthing_plane_'
DEFAULT_ADDRESS = '127.0.0.1'
DEFAULT_PORT = 9174
DEFAULT_TIMEOUT = 5

# The only REST paths that the exporter requests.
STATUS_PATH = '/rest/system/status'
CONNECTIONS_PATH = '/rest/system/connections'
FOLDERS_PATH = '/rest/config/folders'
DB_STATUS_PATH = '/rest/db/status'
API_PATHS = (STATUS_PATH, CONNECTIONS_PATH, FOLDERS_PATH, DB_STATUS_PATH)

# Every value that a `reason` label can hold.
REASONS = ('none', 'missing_api_key', 'connection_error', 'timeout', 'http_error',
           'invalid_json', 'invalid_shape', 'response_too_large', 'internal_error')

# Limits on what one target can make the exporter do.
MAX_RESPONSE_BYTES = 16 * 1024 * 1024  # one response body
MAX_ROWS = 2000                        # folders, and devices, of one target
MAX_PARALLEL = 8                       # targets that one scrape reads at the same time
CLIENT_TIMEOUT = 30                    # seconds that a scrape client may stay silent

# A folder state in the form that Syncthing uses, such as idle or sync-waiting.
# Any other value becomes the state "other", so a target cannot mint label values.
STATE = re.compile(r'[a-z][a-z-]{0,31}')

# Family name -> help text. Every family is a gauge. The exporter emits no
# other name: render() refuses a sample of an undeclared family.
METRIC_FAMILIES = {PREFIX + name: text for name, text in (
    ('target_up', '1 when the Syncthing API target answers the scrape, 0 when it does not.'),
    ('target_error', '1 with the reason for a target failure, 0 with reason "none".'),
    ('uptime_seconds', 'Uptime of the Syncthing daemon in seconds.'),
    ('device_connected', '1 when the target has a connection to the device, 0 when it does not.'),
    ('connected_devices', 'Count of devices that the target has a connection to.'),
    ('folder_up', '1 when the folder status call succeeds, 0 when it does not.'),
    ('folder_error', '1 with the reason for a folder status failure.'),
    ('folder_need_bytes', 'Bytes that the folder needs to become current.'),
    ('folder_global_bytes', 'Bytes in the global version of the folder.'),
    ('folder_in_sync_bytes', 'Bytes of the folder that are current on the target.'),
    ('folder_in_sync', '1 when the folder needs no bytes, 0 when it does.'),
    ('folder_state', '1 for the current state of the folder; the state label holds the state.'),
)}


class ConfigError(Exception):
    """The config file is not usable. The message never holds a config value."""


class ShapeError(Exception):
    """A target answered with JSON of the wrong shape."""


class ResponseTooLarge(Exception):
    """A target answered with a body above MAX_RESPONSE_BYTES."""


# --- config -----------------------------------------------------------------

ENV_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
TARGET_FIELDS = ('name', 'site', 'url', 'apiKeyEnv')


def validate_config(config):
    """Return the config in a checked form. Messages name the field, not the value."""
    if not isinstance(config, dict):
        raise ConfigError('the top level must be an object')
    timeout = config.get('timeoutSeconds', DEFAULT_TIMEOUT)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        raise ConfigError('timeoutSeconds must be a number above 0')
    targets = config.get('targets')
    if not isinstance(targets, list) or not targets:
        raise ConfigError('targets must be a list with one target or more')
    names, checked = set(), []
    for index, target in enumerate(targets):
        where = f'targets[{index}]'
        if not isinstance(target, dict):
            raise ConfigError(f'{where} must be an object')
        for field in TARGET_FIELDS:
            if not isinstance(target.get(field), str) or not target[field]:
                raise ConfigError(f'{where}.{field} must be a string that is not empty')
        try:
            parts = urllib.parse.urlsplit(target['url'])
            usable = parts.scheme in ('http', 'https') and bool(parts.hostname)
            parts.port  # a bad port raises ValueError
            # A query or a fragment would change the request path. Credentials
            # do not belong in a config file; the key comes from the environment.
            plain = not (parts.query or parts.fragment or '?' in target['url'] or '#' in target['url']
                         or parts.username is not None or parts.password is not None)
        except ValueError:
            usable = plain = False
        if not usable:
            raise ConfigError(f'{where}.url must be an http or https URL with a host')
        if not plain:
            raise ConfigError(f'{where}.url must not hold a query, a fragment or credentials')
        if not ENV_NAME.fullmatch(target['apiKeyEnv']):
            raise ConfigError(f'{where}.apiKeyEnv must be the name of an environment variable')
        if target['name'] in names:
            raise ConfigError(f'{where}.name repeats the name of an earlier target')
        names.add(target['name'])
        checked.append({field: target[field] for field in TARGET_FIELDS})
    return {'timeoutSeconds': timeout, 'targets': checked}


def load_config(path):
    try:
        with open(path, encoding='utf-8') as handle:
            config = json.load(handle)
    except OSError as exc:
        raise ConfigError(f'cannot read the file ({exc.strerror})') from None
    except ValueError:
        raise ConfigError('the file is not valid JSON') from None
    return validate_config(config)


# --- Syncthing API ----------------------------------------------------------

class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect. A redirect would send the API key to a second host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# No proxy, whatever the environment or the system settings say. A proxy would
# receive the API key header of every plain-http request.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def get_json(base_url, path, api_key, timeout, params=None):
    """GET one of API_PATHS from a target and decode the JSON body."""
    assert path in API_PATHS
    url = base_url.rstrip('/') + path
    if params:
        url = url + '?' + urllib.parse.urlencode(params)
    request = urllib.request.Request(url, headers={'X-API-Key': api_key}, method='GET')
    # `timeout` bounds each socket operation. The deadline bounds the whole
    # request, so a body that arrives a few bytes at a time cannot hold a scrape.
    deadline = time.monotonic() + timeout
    chunks, size = [], 0
    with OPENER.open(request, timeout=timeout) as response:
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError
            chunk = response.read1(65536)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise ResponseTooLarge
            chunks.append(chunk)
    return json.loads(b''.join(chunks).decode('utf-8'))


def reason_for(exc):
    """Map an exception to one of REASONS. Never use the exception text."""
    if isinstance(exc, ShapeError):
        return 'invalid_shape'
    if isinstance(exc, ResponseTooLarge):
        return 'response_too_large'
    if isinstance(exc, urllib.error.HTTPError):
        return 'http_error'
    if isinstance(exc, (json.JSONDecodeError, UnicodeDecodeError)):
        return 'invalid_json'
    if isinstance(exc, TimeoutError) or isinstance(getattr(exc, 'reason', None), TimeoutError):
        return 'timeout'
    if isinstance(exc, (OSError, http.client.HTTPException)):
        return 'connection_error'
    return 'internal_error'


def expect(value, kind):
    if not isinstance(value, kind):
        raise ShapeError
    return value


def count(value):
    """Return a whole number. An absent or null field counts as 0, as Syncthing omits empty fields."""
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ShapeError
    return int(value)


def text_or_none(value):
    if value is None:
        return None
    return expect(value, str)


# --- collection -------------------------------------------------------------

def collect_folder(target, api_key, timeout, labels, folder_id):
    """Return the samples of one folder. A failure gives folder_up 0 and one folder_error."""
    try:
        db = expect(get_json(target['url'], DB_STATUS_PATH, api_key, timeout, {'folder': folder_id}), dict)
        need_bytes = count(db.get('needBytes'))
        global_bytes = count(db.get('globalBytes'))
        in_sync_bytes = count(db.get('inSyncBytes'))
        state = expect(db.get('state', 'unknown'), str)
        if not STATE.fullmatch(state):
            state = 'other'
    except Exception as exc:
        return [('folder_up', labels, 0), ('folder_error', {**labels, 'reason': reason_for(exc)}, 1)]
    return [
        ('folder_up', labels, 1),
        ('folder_need_bytes', labels, need_bytes),
        ('folder_global_bytes', labels, global_bytes),
        ('folder_in_sync_bytes', labels, in_sync_bytes),
        ('folder_in_sync', labels, 1 if need_bytes == 0 else 0),
        ('folder_state', {**labels, 'state': state}, 1),
    ]


def collect_target(target, environ, timeout):
    """Return the samples of one target as (short name, labels, value)."""
    labels = {'target': target['name'], 'site': target['site']}

    def down(reason):
        return [('target_up', labels, 0), ('target_error', {**labels, 'reason': reason}, 1)]

    api_key = environ.get(target['apiKeyEnv'], '')
    if not api_key:
        return down('missing_api_key')

    # Read and check the three target calls before the first sample, so that a
    # bad answer gives the two "down" samples and nothing else.
    try:
        status = expect(get_json(target['url'], STATUS_PATH, api_key, timeout), dict)
        connections = expect(get_json(target['url'], CONNECTIONS_PATH, api_key, timeout), dict)
        folders = expect(get_json(target['url'], FOLDERS_PATH, api_key, timeout), list)
        uptime = count(status.get('uptime'))
        peers = connections.get('connections')
        peers = {} if peers is None else expect(peers, dict)
        if len(peers) > MAX_ROWS or len(folders) > MAX_ROWS:
            raise ShapeError
        devices = [(device_id[:7], 1 if expect(peer, dict).get('connected') else 0) for device_id, peer in peers.items()]
        rows = []
        for folder in folders:
            expect(folder, dict)
            # A folder needs an ID. The exporter asks a target only for IDs that the target declared.
            folder_id = expect(folder.get('id'), str)
            if not folder_id:
                raise ShapeError
            rows.append((folder_id, text_or_none(folder.get('label')) or folder_id))
    except Exception as exc:
        return down(reason_for(exc))

    samples = [('target_up', labels, 1), ('target_error', {**labels, 'reason': 'none'}, 0),
               ('uptime_seconds', labels, uptime)]
    samples += [('device_connected', {**labels, 'device': short_id}, connected) for short_id, connected in devices]
    samples.append(('connected_devices', labels, sum(connected for _, connected in devices)))
    seen = set()
    for folder_id, folder_label in rows:
        if folder_id in seen:  # one status call and one series set for each folder ID
            continue
        seen.add(folder_id)
        f_labels = {**labels, 'folder': folder_id, 'folder_label': folder_label}
        samples += collect_folder(target, api_key, timeout, f_labels, folder_id)
    return samples


def escape(value):
    """Escape a label value for the text exposition format.

    JSON can carry a lone surrogate, which UTF-8 cannot encode. It becomes "?".
    """
    return str(value).encode('utf-8', 'replace').decode('utf-8').replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def render(samples):
    """Return the text exposition: each family in one block with HELP, TYPE and its samples."""
    blocks = {name: [] for name in METRIC_FAMILIES}
    seen = set()
    for short_name, labels, value in samples:
        name = PREFIX + short_name
        label_text = ','.join(f'{key}="{escape(val)}"' for key, val in labels.items())
        if (name, label_text) in seen:  # a series may appear once in a scrape
            continue
        seen.add((name, label_text))
        blocks[name].append(f'{name}{{{label_text}}} {value}')
    lines = []
    for name, help_text in METRIC_FAMILIES.items():
        lines += [f'# HELP {name} {help_text}', f'# TYPE {name} gauge', *blocks[name]]
    return '\n'.join(lines) + '\n'


def collect(config, environ):
    """Scrape every target and return the exposition text. A target cannot break the scrape."""
    def one(target):
        try:
            return collect_target(target, environ, config['timeoutSeconds'])
        except Exception:
            labels = {'target': target['name'], 'site': target['site']}
            return [('target_up', labels, 0), ('target_error', {**labels, 'reason': 'internal_error'}, 1)]

    # Targets in parallel: the scrape time follows the slowest target, not the
    # sum. The samples keep the order of the config.
    targets = config['targets']
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_PARALLEL, len(targets))) as pool:
        return render([sample for samples in pool.map(one, targets) for sample in samples])


# --- HTTP server ------------------------------------------------------------

def make_server(config, environ, address=DEFAULT_ADDRESS, port=DEFAULT_PORT, client_timeout=CLIENT_TIMEOUT):
    """Return an HTTP server that is bound and not yet serving. `environ` supplies the API keys."""
    config = validate_config(config)
    # One scrape at a time. Many clients then cannot multiply the load on a target.
    one_scrape = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        timeout = client_timeout  # a silent client loses its connection

        def do_GET(self):
            try:
                path = urllib.parse.urlsplit(self.path).path
            except ValueError:
                path = None
            if path not in ('/metrics', '/'):
                self.reply(404, b'not found\n')
                return
            try:
                with one_scrape:
                    body = collect(config, environ).encode('utf-8')
            except Exception:  # no traceback: it could hold response content
                self.reply(500, b'scrape failed\n')
                return
            self.reply(200, body)

        def reply(self, status, body):
            try:
                self.send_response(status)
                self.send_header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:  # the client closed the connection
                pass

        def log_message(self, fmt, *args):  # no access log
            return

    return ThreadingHTTPServer((address, port), Handler)


def build_parser():
    parser = argparse.ArgumentParser(
        prog=PROG, description='Read-only Prometheus exporter for the Syncthing REST API.',
        epilog='API keys come from the environment variables that the config names in apiKeyEnv.')
    parser.add_argument('--config', required=True, metavar='FILE',
                        help='JSON config: {"timeoutSeconds": 5, "targets": [{"name", "site", "url", "apiKeyEnv"}]}')
    parser.add_argument('--listen-address', default=DEFAULT_ADDRESS, metavar='A',
                        help='IPv4 bind address (default: %(default)s)')
    parser.add_argument('--port', type=int, default=DEFAULT_PORT, metavar='N',
                        help='bind port; 0 selects a free port (default: %(default)s)')
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        print(f'{PROG}: config: {exc}', file=sys.stderr)
        return 2
    try:
        server = make_server(config, os.environ, args.listen_address, args.port)
    except (OSError, OverflowError) as exc:
        print(f'{PROG}: cannot bind {args.listen_address}:{args.port} ({exc.__class__.__name__})', file=sys.stderr)
        return 1
    print(f'{PROG}: listening on {server.server_address[0]}:{server.server_address[1]}', file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
