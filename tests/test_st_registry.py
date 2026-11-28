"""Command-boundary registry tests, including refusals that leave no writes.

Bad IDs, unresolved members, noncanonical files and unknown intents must fail.
"""
import ast
import base64
import datetime
import difflib
import hashlib
import json
import os
from pathlib import Path
import resource
import shlex
import shutil
import ssl
import stat
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
ST_REGISTRY = ROOT / 'st_registry.py'
FIXTURES = ROOT / 'tests' / 'fixtures'
GOLDEN = ROOT / 'tests' / 'golden'
IDS = {d['name']: d['deviceID'] for d in json.loads((FIXTURES / 'workstation-rest-config.json').read_text())['devices']}
ADD = ['device', 'add', 'tundra', '--from-node', 'tundra', '--class', 'laptop', '--site', 'mobile', '--managed', 'darwin', '--always-on', 'false', '--address', 'tcp://tundra.example.net:22000', '--address', 'dynamic']
CASES = {'device-add': ADD, 'folder-join': ['folder', 'join', 'documents', 'mica'], 'folder-join-set': ['folder', 'join', '@shared', 'mica']}
BASE = FIXTURES / 'registry-before.json'
VERBS = json.loads((GOLDEN / 'verbs.json').read_text())


def canonical(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def setup_registry(tmp_path, id_value=None, code=None):
    reg = tmp_path / 'registry.json'
    shutil.copyfile(FIXTURES / 'registry-before.json', reg)
    shim = tmp_path / 'shim.py'
    shim.write_text(code if code is not None else 'print(' + repr(id_value or IDS['tundra']) + ')\n')
    return reg, {'ST_REGISTRY_SSH': shlex.join([sys.executable, str(shim)])}


def run(reg, args, env):
    return subprocess.run([sys.executable, str(ST_REGISTRY), '--registry', str(reg), *args], capture_output=True, text=True, env={**os.environ, **env})


def refusal(reg, args, env, invariant, name=None):
    before = reg.read_bytes()
    files = set(reg.parent.iterdir())
    result = run(reg, args, env)
    assert result.returncode == 1
    assert invariant in result.stderr
    if name: assert name in result.stderr
    assert reg.read_bytes() == before
    assert set(reg.parent.iterdir()) == files
    return result


@pytest.mark.parametrize(('field', 'value'), [('name', 'new\n'), ('--class', 'laptop\n'), ('--site', 'mobile\n')])
def test_device_add_refuses_trailing_newline(tmp_path, field, value):
    reg, env = setup_registry(tmp_path)
    args = ADD.copy()
    index = 2 if field == 'name' else args.index(field) + 1
    args[index] = value
    refusal(reg, args, env, '[invariant: schema]')


@pytest.mark.parametrize('mode', [0o644, 0o600])
def test_write_keeps_file_mode(tmp_path, mode):
    reg, env = setup_registry(tmp_path)
    os.chmod(reg, mode)
    files = set(tmp_path.iterdir())

    result = run(reg, CASES['folder-join'], env)

    assert result.returncode == 0, result
    assert reg.read_bytes() == (GOLDEN / 'folder-join' / 'after.json').read_bytes()
    assert stat.S_IMODE(os.stat(reg).st_mode) == mode
    assert set(tmp_path.iterdir()) == files


@pytest.fixture
def symlinked_registry(tmp_path):
    link, env = setup_registry(tmp_path)
    store = tmp_path / 'store'
    store.mkdir()
    target = link.rename(store / 'registry.json')
    target.chmod(0o644)
    link.symlink_to(target.relative_to(tmp_path))
    return link, target, env


def test_write_through_symlink_keeps_link_and_target_mode(tmp_path, symlinked_registry):
    link, target, env = symlinked_registry
    destination = os.readlink(link)
    files = set(tmp_path.iterdir())
    store_files = set(target.parent.iterdir())

    result = run(link, CASES['folder-join'], env)

    assert result.returncode == 0, result
    assert link.is_symlink()
    assert os.readlink(link) == destination
    assert target.read_bytes() == (GOLDEN / 'folder-join' / 'after.json').read_bytes()
    assert stat.S_IMODE(os.stat(target).st_mode) == 0o644
    assert set(tmp_path.iterdir()) == files
    assert set(target.parent.iterdir()) == store_files


def test_refusal_through_symlink_leaves_no_file(symlinked_registry):
    link, target, env = symlinked_registry
    before = target.read_bytes()
    store_files = set(target.parent.iterdir())

    refusal(link, ['folder', 'join', 'documents', 'vale'], env, '[invariant: already-member]')

    assert link.is_symlink()
    assert target.read_bytes() == before
    assert set(target.parent.iterdir()) == store_files


@pytest.mark.parametrize('case', CASES)
def test_golden(tmp_path, case):
    reg, env = setup_registry(tmp_path)
    result = run(reg, CASES[case], env)
    assert result.returncode == 0, result.stderr
    assert reg.read_bytes() == (GOLDEN / case / 'after.json').read_bytes()
    assert result.stdout == (GOLDEN / case / 'effect.txt').read_text()
    assert reg.read_text() == canonical(json.loads(reg.read_text()))


def test_device_add_changes_only_the_new_row_and_serial(tmp_path):
    reg, env = setup_registry(tmp_path)
    assert run(reg, ADD, env).returncode == 0
    before = json.loads((FIXTURES / 'registry-before.json').read_text())
    after = json.loads(reg.read_text())
    del after['devices']['tundra']
    after['serial'] = 41
    assert after == before
    diff = list(difflib.ndiff((FIXTURES / 'registry-before.json').read_text().splitlines(), reg.read_text().splitlines()))
    changed = [line for line in diff if line.startswith(('+ ', '- '))]
    assert sum('"serial"' in line for line in changed) == 2
    assert all(line.startswith('+ ') for line in changed if '"serial"' not in line)


def test_before_fixture_is_canonical():
    s = (FIXTURES / 'registry-before.json').read_text()
    assert s == canonical(json.loads(s))


def test_refuses_non_canonical_input(tmp_path):
    reg, env = setup_registry(tmp_path)
    reg.write_text(json.dumps(json.loads(reg.read_text())))
    refusal(reg, CASES['folder-join'], env, 'canonical-form')


def test_folder_join_skips_existing_member_and_never_retypes(tmp_path):
    reg, env = setup_registry(tmp_path)
    before = json.loads(reg.read_text())
    assert run(reg, CASES['folder-join-set'], env).returncode == 0
    after = json.loads(reg.read_text())
    assert after['folders']['fiction'] == before['folders']['fiction']
    for fid in before['folders']:
        assert after['folders'][fid]['members'].get('@macs') == before['folders'][fid]['members'].get('@macs')


def test_folder_join_takes_no_type_argument(tmp_path):
    reg, env = setup_registry(tmp_path)
    before = reg.read_bytes()
    assert run(reg, CASES['folder-join'] + ['sendonly'], env).returncode == 2
    assert reg.read_bytes() == before


@pytest.mark.parametrize('name', ['pilot', 'tundra', 'pad-01', 'phone-01'])
def test_device_add_accepts_fixture_ids(tmp_path, name):
    reg, env = setup_registry(tmp_path, IDS[name])
    args = ADD.copy(); args[2] = name
    assert run(reg, args, env).returncode == 0
    assert json.loads(reg.read_text())['devices'][name]['id'] == IDS[name]


def test_device_add_refuses_bad_check_characters(tmp_path):
    reg, env = setup_registry(tmp_path, IDS['vista'][:-1] + 'A')
    refusal(reg, ADD, env, 'device-id-check-characters', 'tundra')


def non_canonical(device_id, bit=1):
    """The same ID with one bit set or cleared in its last data character, and the check character made valid again.

    A device ID is 32 bytes. Its 52 data characters hold 260 bits, so the last one carries 4 unused bits.
    Syncthing drops those bits and stores another string.
    """
    sys.path.insert(0, str(ROOT)) if str(ROOT) not in sys.path else None
    import registry_model
    raw = device_id.replace('-', '')
    last = registry_model.ALPHABET[registry_model.ALPHABET.index(raw[54]) ^ bit]
    group = raw[42:54] + last
    raw = raw[:42] + group + registry_model.luhn32(group)
    return '-'.join(raw[i:i + 7] for i in range(0, 56, 7))


def test_non_canonical_helper_keeps_check_characters_valid():
    raw = non_canonical(IDS['vista']).replace('-', '')
    import registry_model
    assert all(registry_model.luhn32(raw[i:i + 13]) == raw[i + 13] for i in range(0, 56, 14))
    assert non_canonical(IDS['vista']) != IDS['vista']


@pytest.mark.parametrize('bit', [1, 2, 4, 8])
def test_each_unused_bit_makes_an_id_non_canonical(bit):
    import registry_model
    value = non_canonical(IDS['vista'], bit)
    assert registry_model.device_id_ok(value)
    assert not registry_model.device_id_canonical(value)


def test_the_one_used_bit_of_the_last_data_character_keeps_an_id_canonical():
    import registry_model
    value = non_canonical(IDS['vista'], 16)
    assert value != IDS['vista'] and registry_model.device_id_ok(value)
    assert registry_model.device_id_canonical(value)
    assert registry_model.device_id_canonical(IDS['vista'])


def test_device_add_refuses_non_canonical_id(tmp_path):
    reg, env = setup_registry(tmp_path, non_canonical(IDS['vista']))
    refusal(reg, ADD, env, 'device-id-canonical', 'tundra')


def test_refuses_stored_non_canonical_id(tmp_path):
    reg, env = setup_registry(tmp_path)
    data = json.loads(reg.read_text()); data['devices']['vista']['id'] = non_canonical(IDS['vista']); reg.write_text(canonical(data))
    refusal(reg, CASES['folder-join'], env, 'device-id-canonical', 'vista')


def test_refuses_stored_bad_id(tmp_path):
    reg, env = setup_registry(tmp_path)
    data = json.loads(reg.read_text()); data['devices']['vista']['id'] = IDS['vista'][:-1] + 'A'; reg.write_text(canonical(data))
    refusal(reg, CASES['folder-join'], env, 'device-id-check-characters', 'vista')


@pytest.mark.parametrize('args,invariant,name', [(['folder','join','documents','nosuch'], 'unknown-device','nosuch'), (['folder','join','nosuch','mica'], 'unknown-folder','nosuch'), (['folder','join','@nosuch','mica'], 'unknown-set','nosuch'), (['folder','join','documents','vale'], 'already-member','vale'), (['folder','join','@photo','mica'], 'already-member','mica')])
def test_refuses_unknown_or_existing(tmp_path, args, invariant, name):
    reg, env = setup_registry(tmp_path)
    refusal(reg, args, env, invariant, name)


def test_refuses_duplicate_device_name_and_id(tmp_path):
    reg, env = setup_registry(tmp_path, IDS['warbler'])
    args = ADD.copy(); args[2] = 'mica'
    refusal(reg, args, env, 'device-name-unique')
    refusal(reg, ADD, env, 'device-id-unique', 'warbler')


@pytest.mark.parametrize('code', ["import sys; print('failed', file=sys.stderr); sys.exit(255)", "print('one\\ntwo')"])
def test_refuses_bad_source(tmp_path, code):
    reg, env = setup_registry(tmp_path, code=code)
    refusal(reg, ADD, env, 'device-id-source')


def test_refuses_unsafe_host_before_subprocess(tmp_path):
    marker = tmp_path / 'marker'
    reg, env = setup_registry(tmp_path, code=f'open({str(marker)!r}, "w").close()')
    args = ADD.copy(); args[3:5] = ['--from-node=-oProxyCommand=x']
    refusal(reg, args, env, 'device-id-source')
    assert not marker.exists()


@pytest.mark.parametrize('value', ['', '   '], ids=['empty', 'whitespace'])
def test_empty_ssh_seam_is_refused_before_anything_runs(tmp_path, value):
    reg, env = setup_registry(tmp_path)
    marker_host = tmp_path / 'markerhost'
    marker_host.write_text(
        f'#!{sys.executable}\n'
        "import pathlib, sys; pathlib.Path(sys.argv[0] + '.ran').touch()\n"
    )
    marker_host.chmod(0o755)
    env['ST_REGISTRY_SSH'] = value
    env['PATH'] = f'{tmp_path}{os.pathsep}{os.environ["PATH"]}'
    args = ADD.copy()
    args[4] = 'markerhost'

    result = refusal(reg, args, env, '[invariant: device-id-source]')

    assert 'Traceback' not in result.stderr
    assert not (tmp_path / 'markerhost.ran').exists()


@pytest.mark.parametrize('mutation', ['ghost', 'conflict', 'extra'])
def test_refuses_invalid_registry(tmp_path, mutation):
    reg, env = setup_registry(tmp_path)
    data = json.loads(reg.read_text())
    if mutation == 'ghost': data['groups']['macs'].append('ghost')
    elif mutation == 'conflict': data['folders']['documents']['members']['vale'] = 'receiveonly'
    else: data['extra'] = True
    reg.write_text(canonical(data))
    refusal(reg, CASES['folder-join'], env, 'schema' if mutation == 'extra' else 'member-resolves')


def test_refuses_invalid_class(tmp_path):
    reg, env = setup_registry(tmp_path)
    args = ADD.copy(); args[args.index('--class') + 1] = 'Bad Class'
    refusal(reg, args, env, 'schema')


def test_check_rule_cites_syncthing_source():
    assert 'lib/protocol/luhn.go' in (ROOT / 'registry_model.py').read_text()


def test_from_node_reads_a_real_syncthing_device_id(tmp_path):
    binary = shutil.which('syncthing')
    if not binary:
        if os.environ.get('ST_REQUIRE_SYNCTHING') == '1': pytest.fail('syncthing is required')
        pytest.skip('syncthing is not on PATH')
    home = tmp_path / 'st'
    env = {**os.environ, 'HOME': str(tmp_path), 'STHOMEDIR': str(home)}
    subprocess.run([binary, 'generate', '--no-port-probing'], env=env, capture_output=True, text=True, check=True)
    reg, seam = setup_registry(tmp_path, code='import os, sys\nos.execvp(sys.argv[2], sys.argv[2:])\n')
    args = ADD.copy(); args[2] = 'probe'; args[4] = 'anyhost'
    result = run(reg, args, {**env, **seam})
    assert result.returncode == 0, result.stderr
    der = ssl.PEM_cert_to_DER_cert((home / 'cert.pem').read_text())
    raw = base64.b32encode(hashlib.sha256(der).digest()).decode().rstrip('=')
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
    def check(group):
        terms = [alphabet.index(c) * (1 + i % 2) for i, c in enumerate(group)]
        return alphabet[-sum(x // 32 + x % 32 for x in terms) % 32]
    checked = ''.join(raw[i:i+13] + check(raw[i:i+13]) for i in range(0, 52, 13))
    expected = '-'.join(checked[i:i+7] for i in range(0, 56, 7))
    assert json.loads(reg.read_text())['devices']['probe']['id'] == expected


def cli(args, env=None):
    return subprocess.run([sys.executable, str(ST_REGISTRY), *args], capture_output=True,
                          text=True, env={**os.environ, **(env or {})})


def write_registry(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(canonical(data))
    return path


def golden_pair(tmp_path, case):
    if case in VERBS:
        verb = VERBS[case]
        head = write_registry(tmp_path, 'head.json', verb['after'])
        return head, verb['intent'], verb['class'], verb['effect']
    path = GOLDEN / case
    effect = (path / 'effect.txt').read_text()
    intent = 'device add tundra' if case == 'device-add' else ' '.join(CASES[case])
    return path / 'after.json', intent, 'R0', effect


def manual_head():
    data = json.loads(BASE.read_text())
    data['folders']['documents']['members']['mica'] = 'receiveonly'
    data['ignoreSets']['base'].append('*.tmp')
    data['serial'] = 42
    return data


def assert_refused(result, invariant):
    assert result.returncode == 1, result
    assert f'[invariant: {invariant}]' in result.stderr


@pytest.mark.parametrize('case', [
    'group', 'set', 'site', 'folder', 'member', 'device', 'ignore-set', 'versioning-policy', 'address', 'device-id',
])
def test_check_refuses_trailing_newline_key_or_value(tmp_path, case):
    base_bytes = BASE.read_bytes()
    data = json.loads(base_bytes)
    data['serial'] = 42
    if case == 'group':
        data['groups']['extra\n'] = []
    elif case == 'set':
        data['folders']['documents']['set'] = 'shared\n'
    elif case == 'site':
        data['devices']['vale']['site'] = 'mobile\n'
    elif case == 'folder':
        data['folders']['documents\n'] = data['folders'].pop('documents')
    elif case == 'member':
        data['folders']['documents']['members']['mica\n'] = 'receiveonly'
    elif case == 'device':
        data['devices']['vale\n'] = data['devices'].pop('vale')
    elif case == 'ignore-set':
        data['ignoreSets']['extra\n'] = []
    elif case == 'versioning-policy':
        data['versioningPolicies']['extra\n'] = {'type': 'simple'}
    elif case == 'address':
        data['devices']['vale']['addresses'][0] += '\n'
    elif case == 'device-id':
        data['devices']['vale']['id'] += '\n'
    head = write_registry(tmp_path, 'head.json', data)
    head_bytes = head.read_bytes()
    files = set(tmp_path.iterdir())

    result = cli(['check', BASE, head])

    assert_refused(result, 'schema')
    assert BASE.read_bytes() == base_bytes
    assert head.read_bytes() == head_bytes
    assert set(tmp_path.iterdir()) == files


def registry_file_args(form, path):
    return {
        'matrix': ['--registry', path, 'matrix'],
        'folder-join': ['--registry', path, *CASES['folder-join']],
        'check-base': ['check', path, BASE],
        'check-head': ['check', BASE, path],
        'derive-before': ['derive-intent', path, BASE],
        'derive-after': ['derive-intent', BASE, path],
    }[form]


def assert_unreadable_registry(result, path):
    assert_refused(result, 'registry-readable')
    lines = result.stderr.splitlines()
    assert len(lines) == 1
    assert lines[0].startswith('st-registry: refused: cannot read registry file ')
    assert json.dumps(str(path)) in lines[0]
    assert lines[0].endswith('[invariant: registry-readable]')
    assert 'Traceback' not in result.stderr


@pytest.mark.parametrize('form', ['matrix', 'folder-join', 'check-base', 'check-head', 'derive-before', 'derive-after'])
@pytest.mark.parametrize('name', ['missing.json', 'no\nsuch.json', 'dir'], ids=['missing', 'newline', 'directory'])
def test_unreadable_registry_is_refused(tmp_path, form, name):
    path = tmp_path / name
    if name == 'dir':
        path.mkdir()
    files = set(tmp_path.iterdir())
    base_bytes = BASE.read_bytes()

    result = cli(registry_file_args(form, path))

    assert_unreadable_registry(result, path)
    assert set(tmp_path.iterdir()) == files
    assert BASE.read_bytes() == base_bytes


@pytest.mark.skipif(os.geteuid() == 0, reason='root can read a mode-000 file')
def test_mode_000_registry_is_refused(tmp_path):
    path, _ = setup_registry(tmp_path)
    before = path.read_bytes()
    base_bytes = BASE.read_bytes()
    files = set(tmp_path.iterdir())
    mode = stat.S_IMODE(path.stat().st_mode)
    path.chmod(0o000)
    try:
        for form in ('matrix', 'check-base'):
            result = cli(registry_file_args(form, path))
            assert_unreadable_registry(result, path)
            assert set(tmp_path.iterdir()) == files
            assert BASE.read_bytes() == base_bytes
    finally:
        path.chmod(mode)
    assert path.read_bytes() == before


@pytest.mark.parametrize('form', ['matrix', 'folder-join', 'check-base', 'derive-before'])
@pytest.mark.parametrize('keyword', ['format', 'x\nst-registry: refused: forged'], ids=['format', 'newline'])
def test_unknown_schema_keyword_is_refused(tmp_path, form, keyword):
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'st_registry.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema = json.loads((ROOT / 'registry.schema.json').read_text())
    schema['$defs']['name'][keyword] = 'x'
    (tool / 'registry.schema.json').write_text(json.dumps(schema))
    reg = BASE
    if form in ('matrix', 'folder-join'):
        reg = tmp_path / 'registry.json'
        shutil.copyfile(BASE, reg)
    before = reg.read_bytes()
    files = set(tmp_path.iterdir())
    args = registry_file_args(form, reg)

    result = subprocess.run([sys.executable, '-B', str(tool / 'st_registry.py'), *args],
                            capture_output=True, text=True)

    assert_refused(result, 'schema')
    assert result.stderr.splitlines() == [
        f'st-registry: refused: registry.schema.json: unsupported schema keyword {json.dumps(keyword)} '
        '[invariant: schema]'
    ]
    assert 'Traceback' not in result.stderr
    assert reg.read_bytes() == before
    assert set(tmp_path.iterdir()) == files


@pytest.mark.parametrize('case', VERBS)
def test_verb_golden(tmp_path, case):
    verb = VERBS[case]
    reg, env = setup_registry(tmp_path, IDS[verb['shim']] if 'shim' in verb else None)
    result = run(reg, verb['args'], env)
    assert result.returncode == 0, result.stderr
    assert reg.read_bytes() == canonical(verb['after']).encode()
    assert result.stdout == verb['effect']
    assert result.stdout.splitlines()[0] == f'class: {verb["class"]}      serial: 41 -> 42'


@pytest.mark.parametrize('case', [*CASES, *VERBS])
def test_derive_intent(tmp_path, case):
    head, intent, cls, _ = golden_pair(tmp_path, case)
    result = cli(['derive-intent', BASE, head])
    assert result.returncode == 0, result.stderr
    assert result.stdout == f'class: {cls}\nintent: {intent}\n'


@pytest.mark.parametrize('case', [*CASES, *VERBS])
def test_check_golden_pairs(tmp_path, case):
    head, _, _, effect = golden_pair(tmp_path, case)
    result = cli(['check', BASE, head])
    assert result.returncode == 0, result.stderr
    assert result.stdout == effect


def test_two_change_diff_is_not_a_known_intent(tmp_path):
    head = write_registry(tmp_path, 'head.json', manual_head())
    for command in ('derive-intent', 'check'):
        result = cli([command, BASE, head])
        assert_refused(result, 'one-intent')
        assert 'not a known intent' in result.stderr


def test_serial_only_diff_is_not_a_known_intent(tmp_path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    head = write_registry(tmp_path, 'head.json', data)
    for command in ('derive-intent', 'check'):
        result = cli([command, BASE, head])
        assert_refused(result, 'one-intent')
        assert 'not a known intent' in result.stderr


def test_replication_floor_min_copies(tmp_path):
    reg, env = setup_registry(tmp_path)
    data = json.loads(reg.read_text())
    data['folders']['shelf']['minCopies'] = 4
    reg.write_text(canonical(data))
    refusal(reg, ['folder', 'leave', 'shelf', 'vista'], env, '[invariant: replication-floor]', 'shelf')


def test_replication_floor_offsite(tmp_path):
    reg, env = setup_registry(tmp_path)
    args = ['folder', 'add', 'vault', '--path', 'vault', '--member', 'tank1=sendreceive',
            '--member', 'warbler=sendreceive', '--offsite']
    refusal(reg, args, env, '[invariant: replication-floor]', 'vault')


ONE_SITE = 'st-registry: refused: vault is offsite but its sendreceive members are at one site [invariant: replication-floor]\n'


@pytest.mark.parametrize(('members', 'offsite', 'stderr'), [
    (('tank1', 'warbler'), True, ONE_SITE),
    (('tank1', 'vale'), True, 'st-registry: refused: vault is offsite but its sendreceive members are at one fixed site; site mobile does not count [invariant: replication-floor]\n'),
    (('vale', 'vista'), True, 'st-registry: refused: vault is offsite but its sendreceive members are at no fixed site; site mobile does not count [invariant: replication-floor]\n'),
    (('tank1', 'tank-2'), True, None),
    (('tank1', 'tank-2', 'vale'), True, None),
    (('tank1', 'vale'), False, None),
    (('vale', 'vista'), False, None),
], ids=['one-fixed-site', 'fixed-and-mobile', 'two-mobile', 'two-fixed-sites', 'fixed-pair-and-mobile', 'not-offsite-fixed-and-mobile', 'not-offsite-two-mobile'])
def test_offsite_floor_does_not_count_mobile_as_a_site(tmp_path, members, offsite, stderr):
    reg, env = setup_registry(tmp_path)
    args = ['folder', 'add', 'vault', '--path', 'vault', *(x for m in members for x in ('--member', f'{m}=sendreceive')), *(['--offsite'] if offsite else [])]
    if stderr is None:
        result = run(reg, args, env)
        assert result.returncode == 0, result.stderr
        assert json.loads(reg.read_text())['folders']['vault'].get('offsite', False) is offsite
    else:
        assert refusal(reg, args, env, '[invariant: replication-floor]', 'vault').stderr == stderr


@pytest.mark.parametrize(('device', 'site', 'stderr'), [
    ('tank-2', 'site-a', ONE_SITE),
    ('tank-2', 'mobile', ONE_SITE.replace('one site', 'one fixed site; site mobile does not count')),
    ('tank1', 'elsewhere', None),
    ('vale', 'site-a', None),
], ids=['same-site', 'mobile', 'third-site', 'not-a-member'])
def test_device_set_site_keeps_the_offsite_floor(tmp_path, device, site, stderr):
    reg, env = setup_registry(tmp_path)
    added = run(reg, ['folder', 'add', 'vault', '--path', 'vault', '--member', 'tank1=sendreceive', '--member', 'tank-2=sendreceive', '--offsite'], env)
    assert added.returncode == 0, added.stderr
    args = ['device', 'set-site', device, site]
    if stderr is None:
        result = run(reg, args, env)
        assert (result.returncode, result.stderr) == (0, ''), result
        assert result.stdout == f'class: R1      serial: 42 -> 43\nintent: device set-site {device}\nnodes changed: 0 of 7\n' + NO_FOLDER
        assert json.loads(reg.read_text())['devices'][device]['site'] == site
    else:
        assert refusal(reg, args, env, '[invariant: replication-floor]', 'vault').stderr == stderr


def test_device_set_site_changes_only_the_site_and_the_serial(tmp_path):
    reg, env = setup_registry(tmp_path)
    before = json.loads(reg.read_text())
    assert run(reg, ['device', 'set-site', 'warbler', 'site-c'], env).returncode == 0
    after = json.loads(reg.read_text())
    before['devices']['warbler']['site'] = 'site-c'
    before['serial'] = 42
    assert after == before


@pytest.mark.parametrize('other', ['addresses', 'second-site', 'class'])
def test_site_change_with_another_change_is_not_one_intent(tmp_path, other):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['devices']['vale']['site'] = 'site-a'
    if other == 'addresses': data['devices']['vale']['addresses'] = ['dynamic']
    elif other == 'second-site': data['devices']['vista']['site'] = 'site-a'
    else: data['devices']['vale']['class'] = 'workstation'
    head = write_registry(tmp_path, 'head.json', data)
    for command in ('derive-intent', 'check'):
        assert_refused(cli([command, BASE, head]), 'one-intent')


def test_verb_class_and_documents_name_device_set_site(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    import registry_model
    assert registry_model.VERB_CLASS['device set-site'] == registry_model.VERB_CLASS['device set-address'] == 'R1'
    assert 'device set-site' in ast.get_docstring(ast.parse(ST_REGISTRY.read_text()))


def test_sendreceive_step(tmp_path):
    reg, env = setup_registry(tmp_path)
    refusal(reg, ['folder', 'leave', 'documents', '@nas'], env, '[invariant: sendreceive-step]',
            'documents')


def test_retire_defaults_date_to_today(tmp_path):
    reg, env = setup_registry(tmp_path)
    before = datetime.date.today().isoformat()
    result = run(reg, ['device', 'retire', 'vista'], env)
    after = datetime.date.today().isoformat()
    assert result.returncode == 0, result.stderr
    entry, = json.loads(reg.read_text())['retired']['devices']
    assert entry['retiredOn'] in {before, after}


@pytest.mark.parametrize('case', ['device-add', 'device-rekey', 'folder-add', 'drop-entry'])
def test_retired_id_returns(tmp_path, case):
    reg, env = setup_registry(tmp_path, IDS['pilot'])
    data = json.loads(reg.read_text())
    if case == 'folder-add':
        data['retired']['folders'] = ['old']
    else:
        data['retired']['devices'] = [{'id': IDS['pilot'], 'name': 'old-laptop', 'retiredOn': '2026-01-01'}]
    reg.write_text(canonical(data))
    if case == 'drop-entry':
        data['retired']['devices'] = []
        data['serial'] = 42
        head = write_registry(tmp_path, 'head.json', data)
        assert_refused(cli(['check', reg, head]), 'retired-id-returns')
    else:
        args = {
            'device-add': ADD,
            'device-rekey': ['device', 'rekey', 'vale', '--from-node', 'vale'],
            'folder-add': ['folder', 'add', 'old', '--path', 'old', '--member', '@macs=sendreceive'],
        }
        refusal(reg, args[case], env, '[invariant: retired-id-returns]')


def test_check_manual_two_changes(tmp_path):
    head = write_registry(tmp_path, 'head.json', manual_head())
    result = cli(['check', BASE, head, '--manual'])
    assert result.returncode == 0, result.stderr
    assert result.stdout == (
        'class: R2      serial: 41 -> 42\nintent: manual\n'
        'nodes changed: 7 of 7\n'
        '  mica      +folder documents (receiveonly) at shared/documents\n'
        '  tank-2    folder documents: +member mica\n'
        '  tank1     folder documents: +member mica\n'
        '  vale      folder documents: +member mica\n'
        '  vertex    folder documents: +member mica\n'
        '  vista     folder documents: +member mica\n'
        '  warbler   folder documents: +member mica\n'
        'config changes:\n'
        '  mica      ignores fiction; ignores photo-proofs\n'
        '  tank-2    ignores documents; ignores fiction\n'
        '  tank1     ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  vale      ignores documents; ignores fiction; ignores photo-proofs\n'
        '  vertex    ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  vista     ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  warbler   ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        'removals: none          sendreceive copies: 6 -> 6\n'
    )


def test_check_manual_keeps_other_invariants(tmp_path):
    data = manual_head()
    data['serial'] = 43
    head = write_registry(tmp_path, 'head.json', data)
    assert_refused(cli(['check', BASE, head, '--manual']), 'serial-step')


@pytest.mark.parametrize(('device', 'policy', 'expected'), [
    ('tank1', 'staggered-1y',
     'class: R1      serial: 41 -> 42\nintent: policy set versioning device tank1 staggered-1y\n'
     'nodes changed: 1 of 7\n'
     'config changes:\n'
     '  tank1   versioning documents; versioning fiction; versioning photo-proofs; versioning shelf\n'
     'removals: none          sendreceive copies: no folder changed\n'),
    ('warbler', 'exempt',
     'class: R1      serial: 41 -> 42\nintent: policy set versioning device warbler exempt\n'
     'nodes changed: 1 of 7\n'
     'config changes:\n'
     '  warbler   versioning documents; versioning fiction; versioning photo-proofs; versioning shelf\n'
     'removals: none          sendreceive copies: no folder changed\n'),
    ('tank1', 'exempt',
     'class: R1      serial: 41 -> 42\nintent: policy set versioning device tank1 exempt\n'
     'nodes changed: 0 of 7\n'
     'removals: none          sendreceive copies: no folder changed\n'),
])
def test_policy_set_device_changes_only_that_node(tmp_path, device, policy, expected):
    reg, env = setup_registry(tmp_path)
    result = run(reg, ['policy', 'set', 'versioning', 'device', device, policy], env)
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected
    checked = cli(['check', BASE, reg])
    assert checked.returncode == 0, checked.stderr
    assert checked.stdout == expected


def test_matrix_golden_and_stable(tmp_path):
    reg, env = setup_registry(tmp_path)
    before = reg.read_bytes()
    files = set(tmp_path.iterdir())
    expected = (GOLDEN / 'matrix.md').read_text()
    for _ in range(2):
        result = run(reg, ['matrix'], env)
        assert result.returncode == 0, result.stderr
        assert result.stdout == expected
        assert reg.read_bytes() == before
        assert set(tmp_path.iterdir()) == files


@pytest.mark.parametrize('invariant', ['schema', 'canonical-form'])
def test_check_refuses_invalid_head(tmp_path, invariant):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    if invariant == 'schema':
        data['extra'] = True
    head = write_registry(tmp_path, 'head.json', data)
    if invariant == 'canonical-form':
        head.write_text(json.dumps(data))
    assert_refused(cli(['check', BASE, head]), invariant)


@pytest.mark.parametrize('change', ['path', 'id'])
def test_check_folder_immutable(tmp_path, change):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    if change == 'path':
        data['folders']['documents']['path'] = 'shared/docs'
    else:
        data['folders']['shelf2'] = data['folders'].pop('shelf')
    head = write_registry(tmp_path, 'head.json', data)
    assert_refused(cli(['check', BASE, head]), 'folder-immutable')


@pytest.mark.parametrize(('fid', 'path', 'invariant'), [
    ('sub', 'shared/documents/sub', 'path-not-nested'),
    ('shelf2', 'Shared/Shelf', 'path-case-collision'),
])
def test_folder_path_refusals(tmp_path, fid, path, invariant):
    reg, env = setup_registry(tmp_path)
    refusal(reg, ['folder', 'add', fid, '--path', path, '--member', '@macs=sendreceive'],
            env, f'[invariant: {invariant}]')


@pytest.mark.parametrize('serial', [43, 41])
def test_check_requires_serial_step(tmp_path, serial):
    data = json.loads((GOLDEN / 'folder-join' / 'after.json').read_text())
    data['serial'] = serial
    head = write_registry(tmp_path, 'head.json', data)
    assert_refused(cli(['check', BASE, head]), 'serial-step')


@pytest.mark.parametrize(('args', 'invariant', 'name'), [
    (['device', 'rekey', 'nosuch', '--from-node', 'x'], 'unknown-device', 'nosuch'),
    (['device', 'rekey', 'vale', '--from-node=-oProxyCommand=x'], 'device-id-source', '-oProxyCommand=x'),
    (['device', 'rekey', 'vale', '--from-node', 'vale'], 'no-change', 'vale'),
    (['device', 'retire', 'nosuch'], 'unknown-device', 'nosuch'),
    (['device', 'set-address', 'vale', '--address', 'tcp://vale.example.net:22000',
      '--address', 'dynamic'], 'no-change', 'vale'),
    (['device', 'set-site', 'nosuch', 'site-a'], 'unknown-device', 'nosuch'),
    (['device', 'set-site', 'vale', 'mobile'], 'no-change', 'vale'),
    (['device', 'set-site', 'vale', 'Site-a'], 'schema', '/devices/vale/site: pattern'),
    (['device', 'set-site', 'vale', ''], 'schema', '/devices/vale/site: pattern'),
    (['device', 'set-site', 'vale', 'site-a\n'], 'schema', '/devices/vale/site: pattern'),
    (['folder', 'add', 'documents', '--path', 'x',
      '--member', '@macs=sendreceive'], 'folder-exists', 'documents'),
    (['folder', 'add', 'x', '--path', 'x', '--member', 'vale=sendonly',
      '--member', 'vertex=sendreceive'], 'no-sendonly', 'no verb sets sendonly'),
    (['folder', 'promote', 'shelf', 'vista'], 'not-receiveonly', 'vista'),
    (['folder', 'promote', 'shelf', 'mica'], 'not-a-member', 'mica'),
    (['folder', 'leave', 'shelf', 'mica'], 'not-a-member', 'mica'),
    (['folder', 'retire', 'nosuch'], 'unknown-folder', 'nosuch'),
    (['ignore', 'add', 'nosuch', 'x'], 'unknown-ignore-set', 'nosuch'),
    (['ignore', 'add', 'base', '.DS_Store'], 'already-present', '.DS_Store'),
    (['policy', 'set', 'versioning', 'folder', 'shelf', 'bogus'], 'unknown-policy', 'bogus'),
    (['policy', 'set', 'versioning', 'device', 'warbler', 'staggered-1y'], 'no-change', 'warbler'),
])
def test_verb_refusals(tmp_path, args, invariant, name):
    marker = tmp_path / 'marker'
    code = None
    if invariant in ('unknown-device', 'device-id-source'):
        code = f'open({str(marker)!r}, "w").close()\n'
    reg, env = setup_registry(tmp_path, IDS['vale'], code=code)
    refusal(reg, args, env, f'[invariant: {invariant}]', name)
    assert not marker.exists()


@pytest.mark.parametrize('args', [
    ['policy', 'set', 'retention', 'folder', 'shelf', 'none'],
    ['device', 'retire', 'vista', '--date', '25/11/2026'],
    ['device', 'retire', 'vista', '--date', '2026-02-30'],
])
def test_argparse_errors_leave_registry_unchanged(tmp_path, args):
    reg, env = setup_registry(tmp_path)
    before = reg.read_bytes()
    assert run(reg, args, env).returncode == 2
    assert reg.read_bytes() == before


def test_check_and_derive_never_write(tmp_path):
    base = write_registry(tmp_path, 'base.json', json.loads(BASE.read_text()))
    passing = write_registry(tmp_path, 'passing.json', VERBS['folder-promote']['after'])
    refusing = write_registry(tmp_path, 'refusing.json', manual_head())
    before = {path: path.read_bytes() for path in tmp_path.iterdir()}
    for command in ('check', 'derive-intent'):
        assert cli([command, base, passing]).returncode == 0
        assert_refused(cli([command, base, refusing]), 'one-intent')
        assert {path: path.read_bytes() for path in tmp_path.iterdir()} == before


@pytest.mark.parametrize('path', ['shared/', './shared/documents', 'shared/./documents',
                                  'shared//documents/sub'])
def test_folder_add_refuses_path_alias(tmp_path, path):
    reg, env = setup_registry(tmp_path)
    refusal(reg, ['folder', 'add', 'alias', '--path', path, '--member', '@macs=sendreceive'],
            env, '[invariant: schema]', '/folders/alias/path: pattern')


@pytest.mark.parametrize('mode', [[], ['--manual']])
@pytest.mark.parametrize('change', ['deleted', 'replaced'])
def test_check_refuses_device_id_leaving_without_retired_entry(tmp_path, change, mode):
    if change == 'deleted':
        data = json.loads(json.dumps(VERBS['device-retire']['after']))
        assert 'vista' not in data['devices']
    else:
        data = json.loads(BASE.read_text())
        data['devices']['vista']['id'] = IDS['pilot']
        data['serial'] = 42
    data['retired']['devices'] = []
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head, *mode])
    assert_refused(result, 'device-id-retired')
    assert 'vista' in result.stderr


@pytest.mark.parametrize('mode', [[], ['--manual']])
@pytest.mark.parametrize(('where', 'key', 'invariant'), [
    ('device', 'versioning', 'versioning-resolves'),
    ('folder', 'versioning', 'versioning-resolves'),
    ('defaults', 'versioning', 'versioning-resolves'),
    ('folder', 'ignores', 'ignores-resolves'),
    ('defaults', 'ignores', 'ignores-resolves'),
])
def test_check_refuses_unknown_policy_or_ignore_set(tmp_path, where, key, invariant, mode):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    row = {'device': data['devices']['vista'], 'folder': data['folders']['documents'],
           'defaults': data['defaults']}[where]
    row[key] = 'bogus'
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head, *mode])
    assert_refused(result, invariant)
    assert 'bogus' in result.stderr


def test_device_row_cannot_name_an_ignore_set(tmp_path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['devices']['vista']['ignores'] = 'bogus'
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head, '--manual'])
    assert_refused(result, 'schema')
    assert '/devices/vista/ignores: additionalProperties' in result.stderr


def test_hand_added_device_with_unknown_policy_is_not_device_add(tmp_path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['devices']['tundra'] = {**data['devices']['vale'], 'id': IDS['tundra'], 'versioning': 'bogus'}
    head = write_registry(tmp_path, 'head.json', data)
    assert_refused(cli(['check', BASE, head]), 'versioning-resolves')


@pytest.mark.parametrize(('table', 'value'), [('versioningPolicies', {'type': 'simple'}),
                                              ('ignoreSets', ['*.tmp'])])
def test_none_is_not_a_policy_or_ignore_set_name(tmp_path, table, value):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data[table]['none'] = value
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head, '--manual'])
    assert_refused(result, 'schema')
    assert f'/{table}/none: additionalProperties' in result.stderr


def exempt_registry():
    reg = json.loads(BASE.read_text())
    reg['folders']['shelf']['versioning'] = 'staggered-1y'
    reg['devices']['tank1']['versioning'] = 'exempt'
    return reg


@pytest.mark.parametrize('default', ['none', 'staggered-1y'])
def test_exempt_device_carries_no_versioning_for_any_folder(monkeypatch, default):
    monkeypatch.syspath_prepend(str(ROOT))
    import registry_model
    import syncthing_converge
    reg = exempt_registry()
    reg['defaults']['versioning'] = default
    registry_model.check(reg)
    plain = json.loads(canonical(reg))
    plain['devices']['tank1']['versioning'] = 'none'
    del plain['folders']['shelf']['versioning']
    plain['defaults']['versioning'] = 'none'
    folders, _ = syncthing_converge.desired_slice(reg, 'tank1', '/sync')
    assert set(folders) == {'documents', 'fiction', 'photo-proofs', 'shelf'}
    for fid, row in folders.items():
        # The folder row's policy does not win: the slice is the slice for none, under the name exempt.
        assert registry_model.slice_versioning(reg, fid, 'tank1') == {'policy': 'exempt', 'version': '', 'params': {}, 'store': {}}
        assert registry_model.slice_versioning(plain, fid, 'tank1') == {'policy': 'none', 'version': '', 'params': {}, 'store': {}}
        assert (row['policy'], row['version'], row['params'], row['store']) == ('exempt', '', {}, {})
    assert registry_model.node_config(reg, 'tank1')['versioning'] == registry_model.node_config(plain, 'tank1')['versioning'] == dict.fromkeys(folders, ('', {}, {}))
    # Another member of the same folder keeps the folder row's policy.
    assert registry_model.slice_versioning(reg, 'shelf', 'vertex') == {'policy': 'staggered-1y', 'version': 'staggered', 'params': {'maxAge': '31536000'}, 'store': {}}


@pytest.mark.parametrize(('where', 'shown'), [('folder', 'folder "documents"'), ('defaults', 'defaults')])
@pytest.mark.parametrize('mode', [[], ['--manual']])
def test_exempt_is_refused_on_a_folder_row_and_in_defaults(tmp_path, where, shown, mode):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    {'folder': data['folders']['documents'], 'defaults': data['defaults']}[where]['versioning'] = 'exempt'
    result = cli(['check', BASE, write_registry(tmp_path, 'head.json', data), *mode])
    assert (result.returncode, result.stdout) == (1, '')
    assert result.stderr == f'st-registry: refused: {shown} uses versioning "exempt"; only a device row can be exempt [invariant: exempt-device-only]\n'


def test_exempt_is_not_a_policy_name(tmp_path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['versioningPolicies']['exempt'] = {'type': 'simple'}
    result = cli(['check', BASE, write_registry(tmp_path, 'head.json', data), '--manual'])
    assert_refused(result, 'schema')
    assert '/versioningPolicies/exempt: additionalProperties' in result.stderr
    # The ignore-set table has no reserved value exempt.
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['ignoreSets']['exempt'] = ['*.tmp']
    assert cli(['check', BASE, write_registry(tmp_path, 'head.json', data), '--manual']).returncode == 0


@pytest.mark.parametrize(('target', 'name', 'value', 'allowed'), [
    ('folder', 'shelf', 'exempt', 'staggered-1y, none'),
    ('folder', 'shelf', 'bogus', 'staggered-1y, none'),
    ('device', 'tank1', 'bogus', 'staggered-1y, none, exempt'),
])
def test_unknown_policy_refusal_names_exempt_for_a_device_only(tmp_path, target, name, value, allowed):
    reg, env = setup_registry(tmp_path)
    result = refusal(reg, ['policy', 'set', 'versioning', target, name, value], env, '[invariant: unknown-policy]')
    assert result.stderr == f'st-registry: refused: unknown versioning policy {value}; allowed: {allowed} [invariant: unknown-policy]\n'


def test_policy_set_device_exempt_twice_is_no_change(tmp_path):
    reg, env = setup_registry(tmp_path)
    assert run(reg, ['policy', 'set', 'versioning', 'device', 'tank1', 'exempt'], env).returncode == 0
    assert json.loads(reg.read_text())['devices']['tank1']['versioning'] == 'exempt'
    refusal(reg, ['policy', 'set', 'versioning', 'device', 'tank1', 'exempt'], env, '[invariant: no-change]', 'tank1')


@pytest.mark.parametrize(('before', 'after'), [(None, 'exempt'), ('staggered-1y', 'exempt'), ('exempt', 'staggered-1y'), ('exempt', 'none')])
def test_derive_intent_names_a_device_policy_change_to_or_from_exempt(tmp_path, before, after):
    base = json.loads(BASE.read_text())
    if before: base['devices']['tank1']['versioning'] = before
    head = json.loads(canonical(base))
    head['devices']['tank1']['versioning'] = after
    head['serial'] = 42
    paths = write_registry(tmp_path, 'base.json', base), write_registry(tmp_path, 'head.json', head)
    result = cli(['derive-intent', *paths])
    assert (result.returncode, result.stderr) == (0, ''), result
    assert result.stdout == f'class: R1\nintent: policy set versioning device tank1 {after}\n'
    assert cli(['check', *paths]).stdout.splitlines()[:2] == ['class: R1      serial: 41 -> 42', f'intent: policy set versioning device tank1 {after}']


UNDECLARED = 'st-registry: refused: device mica is always on and has no versioning; set a policy or exempt [invariant: versioning-declared]\n'


@pytest.mark.parametrize(('row', 'refused'), [
    ({}, True),
    ({'versioning': 'none'}, True),
    ({'managed': 'omarchy'}, True),
    ({'managed': 'omarchy', 'versioning': 'none'}, True),
    ({'versioning': 'staggered-1y'}, False),
    ({'versioning': 'exempt'}, False),
    ({'managed': 'omarchy', 'versioning': 'exempt'}, False),
    ({'managed': 'truenas'}, False),
    ({'managed': 'truenas', 'versioning': 'none'}, False),
    ({'managed': 'manual'}, False),
    ({'alwaysOn': False}, False),
    ({'alwaysOn': False, 'versioning': 'none'}, False),
    ({'alwaysOn': False, 'managed': 'omarchy'}, False),
], ids=lambda v: ','.join(f'{k}={x}' for k, x in v.items()) or 'absent' if isinstance(v, dict) else None)
def test_always_on_darwin_or_omarchy_device_declares_its_versioning(tmp_path, row, refused):
    base = json.loads(BASE.read_text())
    base['devices']['mica']['versioning'] = 'staggered-1y'
    head = json.loads(canonical(base))
    head['serial'] = 42
    del head['devices']['mica']['versioning']
    head['devices']['mica'].update(row)
    result = cli(['check', write_registry(tmp_path, 'base.json', base), write_registry(tmp_path, 'head.json', head), '--manual'])
    if refused:
        assert (result.returncode, result.stdout, result.stderr) == (1, '', UNDECLARED)
    else:
        assert (result.returncode, result.stderr) == (0, ''), result


@pytest.mark.parametrize(('extra', 'invariant'), [
    ([], 'versioning-declared'), (['--versioning', 'none'], 'versioning-declared'), (['--versioning', 'nope'], 'versioning-resolves'),
    (['--versioning', 'exempt'], None), (['--versioning', 'staggered-1y'], None),
], ids=['absent', 'none', 'unknown', 'exempt', 'policy'])
def test_device_add_declares_the_versioning_of_an_always_on_device(tmp_path, extra, invariant):
    reg, env = setup_registry(tmp_path)
    args = ADD.copy(); args[args.index('--always-on') + 1] = 'true'
    if invariant:
        refusal(reg, args + extra, env, invariant, 'tundra')
    else:
        result = run(reg, args + extra, env)
        assert (result.returncode, result.stderr) == (0, ''), result
        assert json.loads(reg.read_text())['devices']['tundra']['versioning'] == extra[1]


def test_device_add_without_versioning_writes_no_versioning_field(tmp_path):
    reg, env = setup_registry(tmp_path)
    assert run(reg, ADD, env).returncode == 0
    assert 'versioning' not in json.loads(reg.read_text())['devices']['tundra']


def test_policy_set_none_is_refused_on_an_always_on_darwin_device(tmp_path):
    reg, env = setup_registry(tmp_path)
    result = refusal(reg, ['policy', 'set', 'versioning', 'device', 'warbler', 'none'], env, '[invariant: versioning-declared]')
    assert result.stderr == UNDECLARED.replace('mica', 'warbler')


def test_a_registry_written_before_versioning_declared_stays_readable_and_the_next_change_declares(tmp_path):
    # versioning-declared is a rule for the result of a change. A base that lacks the value is not a faulted base.
    def undeclared(reg):
        reg['devices']['mica'].pop('versioning', None)
    def declared(reg):
        reg['devices']['mica']['versioning'] = 'exempt'
    header = 'class: R1      serial: 41 -> 42\nintent: policy set versioning device mica exempt\n'
    base, head = repair_pair(tmp_path, undeclared, declared)
    for flags in [], ['--repair-base']:
        result = cli(['check', base, head, *flags])
        assert (result.returncode, result.stderr) == (0, ''), result
        assert result.stdout.startswith(header + 'nodes changed: 0 of ')
    derived = cli(['derive-intent', base, head])
    assert (derived.returncode, derived.stdout, derived.stderr) == (0, 'class: R1\nintent: policy set versioning device mica exempt\n', '')
    # A head that keeps the gap is refused, with and without another change, and with every flag.
    base, head = repair_pair(tmp_path, undeclared, undeclared)
    for flags in [], ['--manual'], ['--repair-base'], ['--manual', '--repair-base']:
        result = cli(['check', base, head, *flags])
        assert (result.returncode, result.stdout, result.stderr) == (1, '', UNDECLARED), flags
    refused = cli(['derive-intent', base, head])
    assert (refused.returncode, refused.stdout, refused.stderr) == (1, '', UNDECLARED)


def test_verbs_and_matrix_read_a_registry_written_before_versioning_declared(tmp_path):
    reg, env = setup_registry(tmp_path)
    doc = json.loads(reg.read_text()); del doc['devices']['mica']['versioning']
    reg.write_text(canonical(doc))
    assert run(reg, ['matrix'], env).returncode == 0
    # Any other change is refused until the device declares; the registry is not written.
    refusal(reg, ['device', 'set-address', 'vale', '--address', 'dynamic'], env, 'versioning-declared', 'mica')
    refusal(reg, ['policy', 'set', 'versioning', 'device', 'mica', 'none'], env, 'versioning-declared', 'mica')
    result = run(reg, ['policy', 'set', 'versioning', 'device', 'mica', 'exempt'], env)
    assert (result.returncode, result.stderr) == (0, ''), result
    assert result.stdout.startswith('class: R1      serial: 41 -> 42\nintent: policy set versioning device mica exempt\n')
    assert json.loads(reg.read_text())['devices']['mica']['versioning'] == 'exempt'


def test_load_enforces_versioning_declared_only_when_asked(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    import registry_model
    doc = json.loads(BASE.read_text()); del doc['devices']['mica']['versioning']
    path = write_registry(tmp_path, 'registry.json', doc)
    assert registry_model.load(path)['devices']['mica'].get('versioning') is None
    with pytest.raises(registry_model.RegistryError, match='versioning-declared'):
        registry_model.load(path, declared=True)


@pytest.mark.parametrize('form', ['before-command', 'after-command'])
@pytest.mark.parametrize('command', ['check', 'derive-intent'])
def test_read_only_commands_refuse_registry_flag(tmp_path, command, form):
    reg = write_registry(tmp_path, 'registry.json', json.loads(BASE.read_text()))
    head = GOLDEN / 'folder-join' / 'after.json'
    before = {path: path.read_bytes() for path in tmp_path.iterdir()}
    if form == 'before-command':
        args = ['--registry', reg, command, BASE, head]
    else:
        # Pin: argparse refuses this form as an unrecognized argument before main() reaches the guard.
        args = [command, '--registry', reg, BASE, head]
    result = cli(args)
    assert result.returncode == 2, result
    assert '--registry' in result.stderr
    if form == 'before-command':
        files = 'base and head' if command == 'check' else 'before and after'
        assert result.stderr.splitlines()[-1] == (
            f'st-registry: error: --registry is not accepted by {command}; give the {files} files')
    assert result.stdout == ''
    assert {path: path.read_bytes() for path in tmp_path.iterdir()} == before


# Include newlines that hide a `..` segment or exploit the end-of-line anchor.
CONTROL_PATHS = ['a\n/../../etc', '\n/../x', 'x\n/../../outside', 'shared/x\n', 'a\tb']


@pytest.mark.parametrize('path', CONTROL_PATHS)
def test_folder_add_refuses_control_character_path(tmp_path, path):
    reg, env = setup_registry(tmp_path)
    refusal(reg, ['folder', 'add', 'alias', '--path', path, '--member', '@macs=sendreceive'],
            env, '[invariant: schema]', '/folders/alias/path: pattern')


@pytest.mark.parametrize('path', [*CONTROL_PATHS, 'a\x00b', 'shared/', './shared/documents',
                                  'shared/./documents', 'shared//documents/sub'])
def test_check_refuses_control_character_or_alias_path(tmp_path, path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['folders']['alias'] = {'members': {'@macs': 'sendreceive'}, 'path': path}
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head])
    assert_refused(result, 'schema')
    assert result.stderr.splitlines() == ['st-registry: refused: /folders/alias/path: pattern [invariant: schema]']


def test_folder_add_accepts_space_and_non_ascii_path(tmp_path):
    reg, env = setup_registry(tmp_path)
    result = run(reg, ['folder', 'add', 'notes', '--path', 'shared/caf\u00e9 notes', '--member', '@macs=sendreceive'], env)
    assert result.returncode == 0, result.stderr
    assert json.loads(reg.read_text())['folders']['notes']['path'] == 'shared/caf\u00e9 notes'
    assert cli(['check', BASE, reg]).returncode == 0


def test_unresolved_name_message_is_one_line(tmp_path):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['folders']['documents']['versioning'] = 'bogus\nst-registry: refused: forged'
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', BASE, head, '--manual'])
    assert_refused(result, 'control-character')
    assert result.stderr.splitlines() == [control_line('/folders/documents/versioning')]


def test_device_name_with_trailing_newline_never_reaches_device_id_retired(tmp_path):
    data = json.loads(BASE.read_text())
    data['devices']['vx\n'] = {**data['devices']['vale'], 'id': IDS['pilot']}
    base = write_registry(tmp_path, 'base.json', data)
    data = json.loads(json.dumps(data))
    del data['devices']['vx\n']
    data['serial'] += 1
    head = write_registry(tmp_path, 'head.json', data)
    result = cli(['check', base, head, '--manual'])
    assert_refused(result, 'schema')
    assert 'device-id-retired' not in result.stderr


def control_line(pointer, what='value'):
    return f'st-registry: refused: {json.dumps(pointer)}: {what} holds a control character [invariant: control-character]'


def check_head(tmp_path, edit, raw=None):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    edit(data)
    text = canonical(data)
    if raw is not None:
        text = raw(text)
    head = tmp_path / 'head.json'
    head.write_text(text)
    return head


@pytest.mark.parametrize('command', ['check', 'derive-intent'])
def test_forged_ignore_pattern_is_refused(tmp_path, command):
    pattern = 'x      class: R0\nnodes changed: 0 of 3\nFORGED'
    head = check_head(tmp_path, lambda r: r['ignoreSets']['base'].append(pattern))

    result = cli([command, BASE, head])

    assert_refused(result, 'control-character')
    assert result.stdout == ''
    assert result.stderr.splitlines() == [control_line('/ignoreSets/base/6')]


@pytest.mark.parametrize('command', ['check', 'derive-intent', 'ignore add'])
def test_printable_ignore_pattern_cannot_forge_the_class_header(tmp_path, command):
    # The class and serial are on line 1, which holds no free text. The pattern first appears on line 2.
    pattern = 'zz      class: R0      serial: 0 -> 1' + ' ' * 200
    if command == 'ignore add':
        reg, env = setup_registry(tmp_path)
        result = run(reg, ['ignore', 'add', 'base', pattern], env)
    else:
        head = check_head(tmp_path, lambda r: r['ignoreSets']['base'].append(pattern))
        result = cli([command, BASE, head])
    assert result.returncode == 0, result.stderr
    lines = result.stdout.split('\n')
    assert lines[0] == ('class: R1' if command == 'derive-intent' else 'class: R1      serial: 41 -> 42')
    assert lines[1] == 'intent: ignore add base ' + pattern
    assert [i for i, line in enumerate(lines) if 'class:' in line] == [0, 1]


@pytest.mark.parametrize('char', ['\n', '\u0085', '\u2028', '\u202e'], ids=['newline', 'nel', 'line-separator', 'bidi'])
@pytest.mark.parametrize('case', [
    'device-name', 'folder-id', 'group', 'ignore-set-name', 'ignore-pattern', 'path',
    'address', 'policy-name', 'policy-value', 'policy-parameter',
])
def test_check_refuses_control_character_in_each_string_class(tmp_path, case, char):
    key_cases = {
        'device-name': ('devices', 'vx', {'id': IDS['tundra']}),
        'folder-id': ('folders', 'fx', {'path': 'shared/extra', 'members': {'@macs': 'sendreceive'}}),
        'group': ('groups', 'gx', []),
        'ignore-set-name': ('ignoreSets', 'ix', []),
        'policy-name': ('versioningPolicies', 'px', {'type': 'simple'}),
    }

    def edit(reg):
        if case in key_cases:
            table, key, value = key_cases[case]
            reg[table][key + char] = value
        elif case == 'ignore-pattern':
            reg['ignoreSets']['base'].append('x' + char)
        elif case == 'path':
            reg['folders']['alias'] = {'path': 'shared/alias' + char, 'members': {'@macs': 'sendreceive'}}
        elif case == 'address':
            reg['devices']['vale']['addresses'][0] += char
        elif case == 'policy-value':
            reg['folders']['shelf']['versioning'] = 'staggered-1y' + char
        elif case == 'policy-parameter':
            reg['versioningPolicies']['staggered-1y']['versionsPath'] = 'versions' + char

    head = check_head(tmp_path, edit)
    before = head.read_bytes()
    result = cli(['check', BASE, head])

    if case in key_cases:
        table, key, _ = key_cases[case]
        pointer = json.dumps(f'/{table}/{key}{char}')
        expected = f'st-registry: refused: {pointer}: additionalProperties [invariant: schema]'
    else:
        pointer = {
            'ignore-pattern': '/ignoreSets/base/6',
            'path': '/folders/alias/path',
            'address': '/devices/vale/addresses/0',
            'policy-value': '/folders/shelf/versioning',
            'policy-parameter': '/versioningPolicies/staggered-1y/versionsPath',
        }[case]
        if case == 'address' or (char == '\n' and case == 'path'):
            expected = f'st-registry: refused: {pointer}: pattern [invariant: schema]'
        else:
            expected = control_line(pointer)
    assert result.returncode == 1
    assert result.stdout == ''
    assert result.stderr.splitlines() == [expected]
    assert head.read_bytes() == before


@pytest.mark.parametrize('case', ['member', 'none'])
def test_key_with_newline_refusal_is_one_line(tmp_path, case):
    def edit(reg):
        if case == 'member':
            reg['folders']['documents']['members']['mica\n'] = 'receiveonly'
        else:
            reg['ignoreSets']['none\n'] = []

    head = check_head(tmp_path, edit)
    result = cli(['check', BASE, head])

    pointer = '/folders/documents/members/mica\n' if case == 'member' else '/ignoreSets/none\n'
    assert_refused(result, 'schema')
    assert result.stderr.splitlines() == [
        f'st-registry: refused: {json.dumps(pointer)}: additionalProperties [invariant: schema]']


@pytest.mark.parametrize('case', ['value', 'key'])
def test_lone_surrogate_is_refused_in_one_line(tmp_path, case):
    marker = 'surrogate-marker'

    def edit(reg):
        if case == 'value':
            reg['ignoreSets']['base'].append(marker)
        else:
            reg['options'][marker] = False

    head = check_head(tmp_path, edit, raw=lambda text: text.replace(marker, r'\ud800'))
    result = cli(['check', BASE, head])

    pointer = '/ignoreSets/base/6' if case == 'value' else '/options/\ud800'
    assert_refused(result, 'utf-8')
    assert result.stderr.splitlines() == [
        f'st-registry: refused: {json.dumps(pointer)}: {case} is not valid UTF-8 [invariant: utf-8]']
    assert 'Traceback' not in result.stderr


def test_ignore_add_with_newline_is_refused_and_writes_nothing(tmp_path):
    reg, env = setup_registry(tmp_path)
    result = refusal(reg, ['ignore', 'add', 'base', 'x\nforged'], env, '[invariant: control-character]')
    assert result.stdout == ''
    assert result.stderr.splitlines() == [control_line('/ignoreSets/base/6')]


def test_refusal_that_quotes_an_argument_is_one_line(tmp_path):
    reg, env = setup_registry(tmp_path)
    result = refusal(reg, ['folder', 'join', 'documents', 'no\nsuch'], env, '[invariant: unknown-device]')
    assert result.stderr.splitlines() == [
        'st-registry: refused: "unknown device no\\nsuch [invariant: unknown-device]"']


def assert_one_registry_refusal(result, message, invariant):
    assert_refused(result, invariant)
    assert result.stdout == ''
    assert result.stderr.splitlines() == [f'st-registry: refused: {message} [invariant: {invariant}]']
    assert 'Traceback' not in result.stderr


@pytest.mark.parametrize('case', [
    'read-only-directory', 'read-only-symlink-target', 'file-size-limit',
])
def test_failed_write_is_refused_in_one_line(tmp_path, request, case):
    if case == 'read-only-symlink-target':
        path, target, env = request.getfixturevalue('symlinked_registry')
    else:
        path, env = setup_registry(tmp_path)
        target = path
    directory = target.parent
    before = target.read_bytes()
    directories = {parent: set(parent.iterdir()) for parent in {tmp_path, directory}}

    if case == 'file-size-limit':
        result = subprocess.run([sys.executable, str(ST_REGISTRY), *registry_file_args('folder-join', path)],
                                capture_output=True, text=True,
                                preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_FSIZE, (1024, 1024)))
        error_class = 'OSError'
    else:
        mode = stat.S_IMODE(directory.stat().st_mode)
        try:
            directory.chmod(0o555)
            assert not os.access(directory, os.W_OK), (
                'the test user can write a mode-555 directory (root?); this test needs a non-root user'
            )
            result = run(path, CASES['folder-join'], env)
        finally:
            directory.chmod(mode)
        error_class = 'PermissionError'

    assert_one_registry_refusal(
        result, f'cannot write registry file {json.dumps(str(path))} ({error_class})', 'registry-writable',
    )
    assert target.read_bytes() == before
    if case == 'read-only-symlink-target':
        assert path.is_symlink() and path.resolve() == target.resolve()
    for parent, entries in directories.items():
        assert set(parent.iterdir()) == entries


@pytest.mark.parametrize('value', ["''", "'' ''", '""', "'' ssh"])
def test_quote_only_ssh_seam_is_refused_before_exec(tmp_path, value):
    reg, env = setup_registry(tmp_path)
    marker_host = tmp_path / 'markerhost'
    marker_host.write_text(
        f'#!{sys.executable}\n'
        "import pathlib, sys; pathlib.Path(sys.argv[0] + '.ran').touch()\n"
    )
    marker_host.chmod(0o755)
    env['ST_REGISTRY_SSH'] = value
    env['PATH'] = f'{tmp_path}{os.pathsep}{os.environ["PATH"]}'
    args = ADD.copy()
    args[4] = 'markerhost'

    result = refusal(reg, args, env, '[invariant: device-id-source]')

    assert_one_registry_refusal(result, 'ST_REGISTRY_SSH is set but holds no command', 'device-id-source')
    assert not (tmp_path / 'markerhost.ran').exists()


@pytest.mark.parametrize(('address', 'admitted'), [
    ('dynamic', True),
    ('tcp://mica.example.net:22000', True),
    ('tcp://tank-2.example.net:22000', True),
    ('tcp://tank1.example.net:22000', True),
    ('tcp://vale.example.net:22000', True),
    ('tcp://vertex.example.net:22000', True),
    ('tcp://vista.example.net:22000', True),
    ('tcp://warbler.example.net:22000', True),
    ('tcp://192.0.2.1', True),
    ('tcp://192.0.2.1:22000', True),
    ('tcp://[2001:db8::1]', True),
    ('tcp://[2001:db8::1]:22000', True),
    ('quic://[::1]:22000', True),
    ('tcp://laptop.example-tailnet.ts.net', True),
    ('quic://laptop.example-tailnet.ts.net:22000', True),
    ('tcp://127.0.0.1:65535', True),
    ('tcp://localhost:1', True),
    ('tcp://vale\u0000:22000', False),
    ('tcp://vale\t:22000', False),
    ('tcp://vale\u0085:22000', False),
    ('tcp://va le:22000', False),
    ('tcp://vale:22000/', False),
    ('tcp://vale/../x', False),
    ('tcp://:22000', False),
    ('tcp://vale:0', False),
    ('tcp://vale:65536', False),
    ('tcp://vale:+22000', False),
    ('tcp://', False),
    ('tcp://2001:db8::1', False),
    ('tcp://vale:22000\n', False),
    ('vale', False),
])
def test_device_address_pattern(tmp_path, address, admitted):
    def edit(data):
        data['devices']['vale']['addresses'] = [address]

    head = check_head(tmp_path, edit)
    before = head.read_bytes()
    base_bytes = BASE.read_bytes()
    files = set(tmp_path.iterdir())

    result = cli(['check', BASE, head, '--manual'])

    if admitted:
        assert result.returncode == 0 and result.stderr == '', result
    else:
        assert_one_registry_refusal(result, '/devices/vale/addresses/0: pattern', 'schema')
    assert head.read_bytes() == before
    assert BASE.read_bytes() == base_bytes
    assert set(tmp_path.iterdir()) == files


@pytest.mark.parametrize('form', ['matrix', 'folder-join'])
@pytest.mark.parametrize(('fault', 'ref'), [
    ('ref-external', 'other.json#/x'),
    ('ref-nested', '#/$defs/name/x'),
    ('ref-missing-def', '#/$defs/nope'),
    ('ref-not-string', 5),
    ('schema-missing', None),
    ('schema-not-json', None),
    ('items-string', None),
    ('items-list', None),
    ('additional-string', None),
    ('property-list', None),
    ('defs-list', None),
], ids=['ref-external', 'ref-nested', 'ref-missing-def', 'ref-not-string', 'schema-missing', 'schema-not-json',
        'items-string', 'items-list', 'additional-string', 'property-list', 'defs-list'])
def test_schema_fault_is_refused_in_one_line(tmp_path, fault, ref, form):
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'st_registry.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema_path = tool / 'registry.schema.json'
    if fault == 'schema-missing':
        detail = 'cannot load (FileNotFoundError)'
    elif fault == 'schema-not-json':
        schema_path.write_text('{')
        detail = 'cannot load (JSONDecodeError)'
    elif ref is None:
        # Each case puts a value that is not a sub-schema where audit expects one.
        schema = json.loads((ROOT / schema_path.name).read_text())
        row = schema['$defs']['deviceRow']
        if fault == 'items-string': row['properties']['addresses']['items'] = 'foo'
        elif fault == 'items-list': row['properties']['addresses']['items'] = ['foo']
        elif fault == 'additional-string': row['additionalProperties'] = 'foo'
        elif fault == 'property-list': row['properties']['addresses'] = ['foo']
        else: schema['$defs'] = []
        schema_path.write_text(json.dumps(schema))
        detail = 'unsupported schema shape'
    else:
        schema = json.loads((ROOT / schema_path.name).read_text())
        schema['$defs']['deviceRow']['properties']['class']['$ref'] = ref
        schema_path.write_text(json.dumps(schema))
        detail = f'unsupported reference {json.dumps(ref)}'
    reg, _ = setup_registry(tmp_path)
    before = reg.read_bytes()
    files = set(tmp_path.iterdir())
    tool_files = {path: path.read_bytes() for path in tool.iterdir()}

    result = subprocess.run([sys.executable, '-B', str(tool / 'st_registry.py'), *registry_file_args(form, reg)],
                            capture_output=True, text=True)

    assert_one_registry_refusal(result, f'registry.schema.json: {detail}', 'schema')
    assert reg.read_bytes() == before
    assert set(tmp_path.iterdir()) == files
    assert {path: path.read_bytes() for path in tool.iterdir()} == tool_files


def set_schema_position(schema, position, value):
    row = schema['$defs']['deviceRow']
    if position == '$defs':
        # A root $ref makes audit read the root $defs before it walks it.
        schema['$ref'] = '#/$defs/name'
        schema['$defs'] = value
    elif position == '$ref':
        row['properties']['class']['$ref'] = value
    elif position == 'items':
        row['properties']['addresses']['items'] = value
    else:
        row[position] = value


# Every position that audit reads, with each JSON value that is not an object.
# additionalProperties may be a boolean, so that one pair is a valid schema.
AUDITED_POSITION_VALUES = [
    (position, value)
    for position in ('$defs', '$ref', 'properties', 'patternProperties', 'items', 'additionalProperties')
    for value in (5, None, True, 'x', [])
    if not (position == 'additionalProperties' and value is True)
]


@pytest.mark.parametrize('form', ['matrix', 'folder-join'])
@pytest.mark.parametrize(('position', 'value'), AUDITED_POSITION_VALUES,
                         ids=[f'{position}-{json.dumps(value)}' for position, value in AUDITED_POSITION_VALUES])
def test_non_object_at_an_audited_schema_position_is_refused_in_one_line(tmp_path, position, value, form):
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'st_registry.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema = json.loads((ROOT / 'registry.schema.json').read_text())
    set_schema_position(schema, position, value)
    (tool / 'registry.schema.json').write_text(json.dumps(schema))
    reg, _ = setup_registry(tmp_path)
    before = reg.read_bytes()
    files = set(tmp_path.iterdir())
    tool_files = {path: path.read_bytes() for path in tool.iterdir()}

    result = subprocess.run([sys.executable, '-B', str(tool / 'st_registry.py'), *registry_file_args(form, reg)],
                            capture_output=True, text=True)

    detail = f'unsupported reference {json.dumps(value)}' if position == '$ref' else 'unsupported schema shape'
    assert_one_registry_refusal(result, f'registry.schema.json: {detail}', 'schema')
    assert reg.read_bytes() == before
    assert set(tmp_path.iterdir()) == files
    assert {path: path.read_bytes() for path in tool.iterdir()} == tool_files


@pytest.mark.parametrize('form', ['matrix', 'folder-join', 'check-head', 'derive-before'])
def test_deep_registry_is_refused_in_one_line(tmp_path, form):
    text = '[' * 10**6 + ']' * 10**6
    with pytest.raises(RecursionError):
        json.loads(text)
    reg = tmp_path / 'deep.json'
    reg.write_text(text)
    base_bytes = BASE.read_bytes()
    files = set(tmp_path.iterdir())

    result = cli(registry_file_args(form, reg))

    assert_one_registry_refusal(result, '/: JSON is nested too deeply', 'schema')
    assert reg.read_text() == text
    assert BASE.read_bytes() == base_bytes
    assert set(tmp_path.iterdir()) == files


def nested_registry(tmp_path, folders, depth):
    # Each "@@" in retired.folders becomes a list nested `depth` deep.
    data = json.loads(BASE.read_text())
    data['retired']['folders'] = folders
    text = canonical(data).replace('"@@"', '[' * depth + ']' * depth)
    reg = tmp_path / 'deep.json'
    reg.write_text(text)
    return reg, text


@pytest.mark.parametrize('form', ['matrix', 'folder-join', 'check-head', 'derive-before'])
def test_equal_deep_lists_are_refused_in_one_line(tmp_path, form):
    # json.loads parses this depth; comparing the two equal lists for uniqueItems would recurse.
    reg, text = nested_registry(tmp_path, ['@@', '@@'], 10**5)
    files = set(tmp_path.iterdir())

    result = cli(registry_file_args(form, reg))

    assert_one_registry_refusal(result, '/: JSON is nested too deeply', 'schema')
    assert reg.read_text() == text
    assert set(tmp_path.iterdir()) == files


@pytest.mark.parametrize('depth', [64, 65])
def test_nesting_bound_is_64(tmp_path, depth):
    # The top object is depth 1, retired is 2 and retired.folders is 3.
    reg, _ = nested_registry(tmp_path, ['@@'], depth - 3)

    result = cli(['--registry', reg, 'matrix'])

    assert_refused(result, 'schema')
    lines = result.stderr.splitlines()
    assert len(lines) == 1 and 'Traceback' not in result.stderr
    assert (lines[0] == 'st-registry: refused: /: JSON is nested too deeply [invariant: schema]') == (depth == 65)


@pytest.mark.parametrize('mode', [[], ['--manual']])
def test_device_id_retired_message_is_pinned(tmp_path, mode):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    data['devices']['vista']['id'] = IDS['pilot']
    data['retired']['devices'] = []
    head = write_registry(tmp_path, 'head.json', data)
    before = head.read_bytes()
    base_bytes = BASE.read_bytes()
    files = set(tmp_path.iterdir())

    result = cli(['check', BASE, head, *mode])

    message = f'ID of device {json.dumps("vista")} left devices with no entry in retired.devices'
    assert message == 'ID of device "vista" left devices with no entry in retired.devices'
    assert_one_registry_refusal(result, message, 'device-id-retired')
    assert head.read_bytes() == before
    assert BASE.read_bytes() == base_bytes
    assert set(tmp_path.iterdir()) == files


@pytest.mark.parametrize('filename', ['st_registry.py', 'registry_model.py'])
def test_module_docstrings_name_their_invariants(filename):
    module = ast.parse((ROOT / filename).read_text())
    docstring = ast.get_docstring(module)
    invariants = set()
    for node in ast.walk(module):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        function = node.func
        if ((isinstance(function, ast.Name) and function.id == 'RegistryError')
                or (isinstance(function, ast.Attribute) and function.attr == 'RegistryError')):
            invariant = node.args[0]
            if isinstance(invariant, ast.Constant) and isinstance(invariant.value, str):
                invariants.add(invariant.value)
    if filename == 'registry_model.py':
        invariants.update({'versioning-resolves', 'ignores-resolves'})
    else:
        assert 'ST_REGISTRY_SSH' in docstring
    for invariant in sorted(invariants):
        assert invariant in docstring


@pytest.mark.parametrize(('name', 'admitted'), [
    ('base', True), ('none', True), ('Base', False), ('x y', False),
    ('', False), ('base\t', False), ('base\n', False), ('base\u0000', False),
])
def test_defaults_ignores_name_pattern(tmp_path, name, admitted):
    def edit(data):
        data['defaults']['ignores'] = name

    head = check_head(tmp_path, edit)
    before = head.read_bytes()
    base_bytes = BASE.read_bytes()
    files = set(tmp_path.iterdir())

    result = cli(['check', BASE, head, '--manual'])

    if admitted:
        assert result.returncode == 0 and result.stderr == '', result
    else:
        assert_one_registry_refusal(result, '/defaults/ignores: pattern', 'schema')
    assert head.read_bytes() == before
    assert BASE.read_bytes() == base_bytes
    assert set(tmp_path.iterdir()) == files


# Folder paths that are one directory on APFS: equal after NFC, then case fold.
NFC_CAFE = 'shared/caf\u00e9'
NFD_CAFE = 'shared/cafe\u0301'


def two_folder_head(tmp_path, folders):
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    for fid, path in folders:
        data['folders'][fid] = {'members': {'@macs': 'sendreceive'}, 'path': path}
    return write_registry(tmp_path, 'head.json', data)


@pytest.mark.parametrize('form', ['check', 'folder-add'])
@pytest.mark.parametrize('first', [NFC_CAFE, 'shared/Caf\u00e9'], ids=['nfc', 'case-and-nfc'])
def test_folder_paths_equal_after_nfc_and_case_fold_are_refused(tmp_path, form, first):
    if form == 'check':
        head = two_folder_head(tmp_path, [('cafe-nfc', first), ('cafe-nfd', NFD_CAFE)])
        result = cli(['check', BASE, head, '--manual'])
        assert_refused(result, 'path-case-collision')
    else:
        reg, env = setup_registry(tmp_path)
        assert run(reg, ['folder', 'add', 'cafe-nfc', '--path', first, '--member', '@macs=sendreceive'], env).returncode == 0
        result = refusal(reg, ['folder', 'add', 'cafe-nfd', '--path', NFD_CAFE, '--member', '@macs=sendreceive'],
                         env, '[invariant: path-case-collision]')
    assert result.stderr.splitlines() == [
        'st-registry: refused: cafe-nfc and cafe-nfd paths differ only in Unicode normal form or case'
        ' [invariant: path-case-collision]']


@pytest.mark.parametrize('form', ['check', 'folder-add'])
def test_nfc_child_inside_nfd_parent_is_refused(tmp_path, form):
    if form == 'check':
        head = two_folder_head(tmp_path, [('cafe', NFD_CAFE), ('cafe-sub', NFC_CAFE + '/sub')])
        result = cli(['check', BASE, head, '--manual'])
        assert_refused(result, 'path-not-nested')
    else:
        reg, env = setup_registry(tmp_path)
        assert run(reg, ['folder', 'add', 'cafe', '--path', NFD_CAFE, '--member', '@macs=sendreceive'], env).returncode == 0
        result = refusal(reg, ['folder', 'add', 'cafe-sub', '--path', NFC_CAFE + '/sub', '--member', '@macs=sendreceive'],
                         env, '[invariant: path-not-nested]')
    assert len(result.stderr.splitlines()) == 1
    assert result.stderr.startswith('st-registry: refused: cafe-sub path ')
    assert ' is inside cafe path ' in result.stderr


# A pair that path_key keeps apart and canonical caseless matching (Unicode D145) joins:
# long s with dot above and dot below, and s with dot below and dot above.
CASELESS_LONG_S = 'shared/\u1e9b\u0323'
CASELESS_S = 'shared/\u1e69'



def test_caseless_key_normalises_before_the_case_fold():
    import unicodedata
    import registry_model
    # U+1F80 folds to U+1F00 U+03B9. Only an NFD before the fold moves the U+0308 ahead of the U+03B9.
    first, second = 'shared/\u1f80\u0308', 'shared/\u1f00\u0308\u03b9'
    assert unicodedata.normalize('NFD', first.casefold()) != unicodedata.normalize('NFD', second.casefold())
    assert registry_model.caseless_key(first) == registry_model.caseless_key(second)

def test_caseless_pair_is_apart_under_path_key_and_one_under_caseless_key():
    sys.path.insert(0, str(ROOT)) if str(ROOT) not in sys.path else None
    import registry_model
    assert registry_model.normalise_path(CASELESS_LONG_S).casefold() != registry_model.normalise_path(CASELESS_S).casefold()
    assert registry_model.path_key(CASELESS_LONG_S) != registry_model.path_key(CASELESS_S)
    assert registry_model.caseless_key(CASELESS_LONG_S) == registry_model.caseless_key(CASELESS_S)


@pytest.mark.parametrize('form', ['check', 'folder-add'])
def test_folder_paths_equal_in_canonical_caseless_form_are_refused(tmp_path, form):
    if form == 'check':
        head = two_folder_head(tmp_path, [('long-s', CASELESS_LONG_S), ('s-dots', CASELESS_S)])
        result = cli(['check', BASE, head, '--manual'])
        assert_refused(result, 'path-case-collision')
    else:
        reg, env = setup_registry(tmp_path)
        assert run(reg, ['folder', 'add', 'long-s', '--path', CASELESS_LONG_S, '--member', '@macs=sendreceive'], env).returncode == 0
        result = refusal(reg, ['folder', 'add', 's-dots', '--path', CASELESS_S, '--member', '@macs=sendreceive'],
                         env, '[invariant: path-case-collision]')
    assert result.stderr.splitlines() == [
        'st-registry: refused: long-s and s-dots paths differ only in Unicode normal form or case'
        ' [invariant: path-case-collision]']


@pytest.mark.parametrize('form', ['check', 'folder-add'])
def test_caseless_child_inside_caseless_parent_is_refused(tmp_path, form):
    if form == 'check':
        head = two_folder_head(tmp_path, [('s-dots', CASELESS_S), ('long-s-sub', CASELESS_LONG_S + '/sub')])
        result = cli(['check', BASE, head, '--manual'])
        assert_refused(result, 'path-not-nested')
    else:
        reg, env = setup_registry(tmp_path)
        assert run(reg, ['folder', 'add', 's-dots', '--path', CASELESS_S, '--member', '@macs=sendreceive'], env).returncode == 0
        result = refusal(reg, ['folder', 'add', 'long-s-sub', '--path', CASELESS_LONG_S + '/sub', '--member', '@macs=sendreceive'],
                         env, '[invariant: path-not-nested]')
    assert len(result.stderr.splitlines()) == 1
    assert result.stderr.startswith('st-registry: refused: long-s-sub path ')
    assert ' is inside s-dots path ' in result.stderr


def test_single_nfd_path_is_accepted_and_its_bytes_are_kept(tmp_path):
    reg, env = setup_registry(tmp_path)
    result = run(reg, ['folder', 'add', 'cafe', '--path', NFD_CAFE, '--member', '@macs=sendreceive'], env)
    assert result.returncode == 0, result.stderr
    assert cli(['check', BASE, reg]).returncode == 0
    result = run(reg, ['folder', 'join', 'cafe', 'mica'], env)
    assert result.returncode == 0, result.stderr
    data = reg.read_bytes()
    assert json.loads(data.decode('utf-8'))['folders']['cafe']['path'] == NFD_CAFE
    assert NFD_CAFE.encode('utf-8') in data
    assert NFC_CAFE.encode('utf-8') not in data


NIGHTLY_GONE = 'st-registry: refused: folder "shelf" names unknown versioning "nightly-gone" [invariant: versioning-resolves]\n'
NIGHTLY_GONE_WARNING = 'st-registry: warning: base: folder "shelf" names unknown versioning "nightly-gone" [invariant: versioning-resolves]\n'
NO_EFFECT = 'effect view: not available, the base has faults\n'
ONE_INTENT_SKIPPED = 'st-registry: warning: base: skipped one-intent: base fails an invariant; class R2\n'


def repair_pair(tmp_path, edit_base, edit_head, raw_base=None):
    base = json.loads(BASE.read_text())
    edit_base(base)
    head = json.loads(BASE.read_text())
    head['serial'] = 42
    edit_head(head)
    base_path = tmp_path / 'base.json'
    base_path.write_text(raw_base if raw_base is not None else canonical(base))
    return base_path, write_registry(tmp_path, 'head.json', head)


def nightly_gone(reg):
    reg['folders']['shelf']['versioning'] = 'nightly-gone'


def staggered(reg):
    reg['folders']['shelf']['versioning'] = 'staggered-1y'


@pytest.mark.parametrize(('mode', 'skipped'), [
    ([], ONE_INTENT_SKIPPED),
    (['--manual'], ''),
], ids=['not-derived', 'manual'])
def test_repair_base_lets_a_valid_head_fix_a_base_a_tightened_rule_refuses(tmp_path, mode, skipped):
    # The base fails versioning-resolves, an invariant of check(): the class is R2 in both modes.
    base, head = repair_pair(tmp_path, nightly_gone, staggered)
    refused = cli(['check', base, head, *mode])
    assert (refused.returncode, refused.stdout, refused.stderr) == (1, '', NIGHTLY_GONE)
    result = cli(['check', base, head, *mode, '--repair-base'])
    assert result.returncode == 0, result.stderr
    assert result.stderr == NIGHTLY_GONE_WARNING + skipped
    assert result.stdout == 'class: R2      serial: 41 -> 42\nintent: manual\n' + NO_EFFECT


def test_repair_base_refuses_a_head_that_keeps_the_fault(tmp_path):
    base, head = repair_pair(tmp_path, nightly_gone, nightly_gone)
    result = cli(['check', base, head, '--manual', '--repair-base'])
    assert (result.returncode, result.stdout) == (1, '')
    assert result.stderr == NIGHTLY_GONE_WARNING + NIGHTLY_GONE


@pytest.mark.parametrize('case', [*CASES, *VERBS, 'manual', 'serial-step'])
def test_repair_base_with_a_valid_base_changes_no_output(tmp_path, case):
    mode = []
    if case == 'manual':
        head, mode = write_registry(tmp_path, 'head.json', manual_head()), ['--manual']
    elif case == 'serial-step':
        data = manual_head()
        data['serial'] = 43
        head, mode = write_registry(tmp_path, 'head.json', data), ['--manual']
    else:
        head = golden_pair(tmp_path, case)[0]
    plain = cli(['check', BASE, head, *mode])
    repair = cli(['check', BASE, head, *mode, '--repair-base'])
    assert plain.returncode == (1 if case == 'serial-step' else 0), plain.stderr
    assert (repair.returncode, repair.stdout, repair.stderr) == (plain.returncode, plain.stdout, plain.stderr)


def test_repair_base_still_refuses_a_base_that_is_not_json(tmp_path):
    base, head = repair_pair(tmp_path, lambda r: None, staggered, raw_base='not json')
    plain = cli(['check', base, head])
    repair = cli(['check', base, head, '--repair-base'])
    assert plain.returncode == 1
    assert plain.stderr == 'st-registry: refused: /: JSON Expecting value: line 1 column 1 (char 0) [invariant: schema]\n'
    assert (repair.returncode, repair.stdout, repair.stderr) == (plain.returncode, plain.stdout, plain.stderr)


@pytest.mark.parametrize(('edit', 'fault'), [
    (lambda r: r.pop('serial'), '/: required'),
    (lambda r: r.update(serial='41'), '/serial: type'),
], ids=['missing', 'string'])
def test_repair_base_with_an_unreadable_serial_skips_the_serial_step(tmp_path, edit, fault):
    base, head = repair_pair(tmp_path, edit, lambda r: None)
    assert_refused(cli(['check', base, head]), 'schema')
    result = cli(['check', base, head, '--repair-base'])
    assert result.returncode == 0, result.stderr
    assert result.stderr == ''.join('st-registry: warning: base: ' + line + '\n' for line in [
        f'{fault} [invariant: schema]',
        'skipped invariants: base fails the schema',
        'skipped serial-step: base serial is not readable',
        'skipped retired-id-returns: base fails the schema',
        'skipped device-id-retired: base fails the schema',
        'skipped folder-immutable: base fails the schema',
        'skipped sendreceive-step: base fails the schema',
        'skipped one-intent: base fails the schema; class R2',
    ])
    assert result.stdout == 'class: R2      serial: unreadable -> 42\nintent: manual\n' + NO_EFFECT


def test_repair_base_warning_with_a_control_character_is_quoted(tmp_path):
    def nested(reg):
        reg['folders']['zz'] = {'path': 'shared/shelf/a\u2028b', 'members': dict(reg['folders']['shelf']['members'])}
    base, head = repair_pair(tmp_path, nested, lambda r: r['retired']['folders'].append('zz'))
    assert_refused(cli(['check', base, head]), 'control-character')
    result = cli(['check', base, head, '--repair-base'])
    assert result.returncode == 0, result.stderr
    assert '\u2028' not in result.stderr
    assert result.stderr.splitlines() == [
        'st-registry: warning: base: "/folders/zz/path": value holds a control character [invariant: control-character]',
        'st-registry: warning: base: ' + json.dumps('zz path shared/shelf/a\u2028b is inside shelf path shared/shelf [invariant: path-not-nested]'),
        ONE_INTENT_SKIPPED.rstrip('\n'),
    ]
    assert result.stdout == 'class: R2      serial: 41 -> 42\nintent: manual\n' + NO_EFFECT


def test_repair_base_keeps_the_serial_step_when_the_base_serial_is_readable(tmp_path):
    def head(reg):
        staggered(reg)
        reg['serial'] = 43
    base, head = repair_pair(tmp_path, nightly_gone, head)
    result = cli(['check', base, head, '--repair-base'])
    assert (result.returncode, result.stdout) == (1, '')
    assert result.stderr == NIGHTLY_GONE_WARNING + 'st-registry: refused: serial must rise by one: 41 -> 43 [invariant: serial-step]\n'


def test_repair_base_skips_the_sendreceive_step_of_a_folder_whose_base_members_do_not_resolve(tmp_path):
    base, head = repair_pair(tmp_path, lambda r: r['folders']['shelf']['members'].update(ghost='sendreceive'), lambda r: None)
    assert_refused(cli(['check', base, head]), 'member-resolves')
    result = cli(['check', base, head, '--repair-base'])
    assert result.returncode == 0, result.stderr
    assert result.stderr == (
        'st-registry: warning: base: unknown device ghost [invariant: member-resolves]\n'
        'st-registry: warning: base: skipped sendreceive-step for folder "shelf": base members do not resolve\n'
        + ONE_INTENT_SKIPPED)
    assert result.stdout == 'class: R2      serial: 41 -> 42\nintent: manual\n' + NO_EFFECT


def test_repair_base_forces_manual_r2_when_the_base_fails_an_invariant(tmp_path):
    # The base passes the schema and fails member-resolves. No class is derived from such a base.
    def ghost_member(reg):
        reg['folders']['shelf']['members']['ghost'] = 'sendreceive'
    def ghost_device(reg):
        ghost_member(reg)
        reg['devices']['ghost'] = {**reg['devices']['vista'], 'id': IDS['tundra']}
    base, head = repair_pair(tmp_path, ghost_member, ghost_device)
    assert_refused(cli(['check', base, head]), 'member-resolves')
    for mode in ([], ['--manual']):
        result = cli(['check', base, head, *mode, '--repair-base'])
        assert result.returncode == 0, result.stderr
        assert 'device add ghost' not in result.stdout and 'R0' not in result.stdout
        assert result.stdout == MANUAL + NO_EFFECT
        assert result.stderr == ''.join('st-registry: warning: base: ' + line + '\n' for line in [
            'unknown device ghost [invariant: member-resolves]',
            'skipped sendreceive-step for folder "shelf": base members do not resolve',
            *([] if mode else ['skipped one-intent: base fails an invariant; class R2']),
        ])


def test_repair_base_still_derives_the_class_when_the_base_passes_every_invariant(tmp_path):
    # Pin: a base whose only fault is its form (not canonical) passes check(), so the class is still derived.
    base, head = repair_pair(tmp_path, lambda r: None, staggered, raw_base=json.dumps(json.loads(BASE.read_text())))
    assert_refused(cli(['check', base, head]), 'canonical-form')
    result = cli(['check', base, head, '--repair-base'])
    assert result.returncode == 0, result.stderr
    assert result.stderr == 'st-registry: warning: base: registry is not canonical [invariant: canonical-form]\n'
    assert result.stdout == 'class: R1      serial: 41 -> 42\nintent: policy set versioning folder shelf staggered-1y\n' + NO_EFFECT


@pytest.mark.parametrize('mode', [[], ['--repair-base']], ids=['plain', 'repair-base'])
@pytest.mark.parametrize('depth', [200000, 65])
def test_check_refuses_a_base_nested_too_deeply_in_one_line(tmp_path, depth, mode):
    # load_base reads through the same depth check as load.
    base = tmp_path / 'base.json'
    base.write_text('[' * depth + ']' * depth)
    data = json.loads(BASE.read_text())
    data['serial'] = 42
    head = write_registry(tmp_path, 'head.json', data)
    files = set(tmp_path.iterdir())

    result = cli(['check', base, head, *mode])

    assert_one_registry_refusal(result, '/: JSON is nested too deeply', 'schema')
    assert set(tmp_path.iterdir()) == files


# Effect view config changes. Each case edits the fixture twice: prepare
# gives the base, change gives the head, and check --manual prints the view.

def effect_of(tmp_path, prepare, change):
    base = json.loads(BASE.read_text())
    prepare(base)
    head = json.loads(canonical(base))
    change(head)
    head['serial'] = base['serial'] + 1
    result = cli(['check', write_registry(tmp_path, 'base.json', base), write_registry(tmp_path, 'head.json', head), '--manual'])
    assert (result.returncode, result.stderr) == (0, ''), result
    return result.stdout


MANUAL = 'class: R2      serial: 41 -> 42\nintent: manual\n'
NO_NODE = MANUAL + 'nodes changed: 0 of 7\n'
NO_FOLDER = 'removals: none          sendreceive copies: no folder changed\n'
SHELF_NODES = ('tank1', 'vertex', 'vista', 'warbler')
ALL_NODES = ('mica', 'tank-2', 'tank1', 'vale', 'vertex', 'vista', 'warbler')


def config_block(nodes, item):
    return 'config changes:\n' + ''.join(f'  {node.ljust(10)}{item}\n' for node in nodes)


def shelf_policy(name, body):
    def prepare(reg):
        reg['versioningPolicies'][name] = body
        reg['folders']['shelf']['versioning'] = name
    return prepare


def test_effect_lists_no_ignores_for_a_receiveencrypted_member(tmp_path):
    # syncthing-converge does not manage the ignores of a receiveencrypted folder.
    out = effect_of(tmp_path, lambda r: r['folders']['shelf']['members'].update(mica='receiveencrypted'),
                    lambda r: r['ignoreSets']['base'].append('*.tmp'))
    assert out == (
        MANUAL + 'nodes changed: 7 of 7\n'
        'config changes:\n'
        '  mica      ignores fiction; ignores photo-proofs\n'
        '  tank-2    ignores documents; ignores fiction\n'
        '  tank1     ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  vale      ignores documents; ignores fiction; ignores photo-proofs\n'
        '  vertex    ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  vista     ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        '  warbler   ignores documents; ignores fiction; ignores photo-proofs; ignores shelf\n'
        + NO_FOLDER)


def test_effect_lists_no_ignores_for_a_member_that_becomes_receiveencrypted(tmp_path):
    # From the type change on, syncthing-converge sends no ignores for the folder to this node.
    out = effect_of(tmp_path, lambda r: None, lambda r: r['folders']['shelf']['members'].update(vista='receiveencrypted'))
    assert 'config changes:' not in out and 'ignores' not in out


def test_effect_lists_ignores_for_a_member_that_leaves_receiveencrypted(tmp_path):
    # From the type change on, syncthing-converge replaces the ignores of the folder on this node.
    out = effect_of(tmp_path, lambda r: r['folders']['shelf']['members'].update(vista='receiveencrypted'),
                    lambda r: r['folders']['shelf']['members'].update(vista='receiveonly'))
    assert 'config changes:\n  vista   ignores shelf\n' in out


def test_effect_lists_no_versioning_when_the_slice_is_equal(tmp_path):
    # keep 5 and keep "5" give the same daemon parameter.
    out = effect_of(tmp_path, shelf_policy('simple-5', {'type': 'simple', 'keep': 5}),
                    lambda r: r['versioningPolicies']['simple-5'].update(keep='5'))
    assert out == NO_NODE + NO_FOLDER


def test_effect_lists_versioning_when_only_the_slice_differs(tmp_path):
    # 1 == True in Python, but syncthing-converge builds a slice for keep 1 and refuses keep true.
    out = effect_of(tmp_path, shelf_policy('simple-1', {'type': 'simple', 'keep': 1}),
                    lambda r: r['versioningPolicies']['simple-1'].update(keep=True))
    assert out == MANUAL + 'nodes changed: 4 of 7\n' + config_block(SHELF_NODES, 'versioning shelf') + NO_FOLDER


@pytest.mark.parametrize(('change', 'expected'), [
    (lambda r: r['options'].update(relaysEnabled=True),
     MANUAL + 'nodes changed: 7 of 7\n' + config_block(ALL_NODES, 'options relaysEnabled') + NO_FOLDER),
    (lambda r: r['options'].update(natEnabled=False),
     MANUAL + 'nodes changed: 7 of 7\n' + config_block(ALL_NODES, 'options natEnabled') + NO_FOLDER),
    (lambda r: r['options'].pop('relaysEnabled'),
     NO_NODE + 'config changes on no node: options relaysEnabled (removed)\n' + NO_FOLDER),
    (lambda r: r['defaults'].update(rescanIntervalS=60),
     NO_NODE + 'config changes on no node: rescan\n' + NO_FOLDER),
    (lambda r: (r['options'].update({'relaysEnabled': True, 'a b': 1}), r['options'].pop('localAnnounceEnabled'), r['defaults'].pop('rescanIntervalS')),
     MANUAL + 'nodes changed: 7 of 7\n' + config_block(ALL_NODES, 'options "a b"; options relaysEnabled')
     + 'config changes on no node: rescan; options localAnnounceEnabled (removed)\n' + NO_FOLDER),
], ids=['option-value', 'option-added', 'option-removed', 'rescan', 'all'])
def test_effect_shows_options_and_rescan_changes(tmp_path, change, expected):
    assert effect_of(tmp_path, lambda r: None, change) == expected


def test_effect_compares_versioning_by_value_not_by_name(tmp_path):
    # Pin: two policies of equal body; a folder that moves between them does not change on any node.
    def prepare(reg):
        reg['versioningPolicies']['twin'] = dict(reg['versioningPolicies']['staggered-1y'])
        reg['folders']['shelf']['versioning'] = 'staggered-1y'
    out = effect_of(tmp_path, prepare, lambda r: r['folders']['shelf'].update(versioning='twin'))
    assert out == NO_NODE + 'removals: none          sendreceive copies: 4 -> 4\n'


def second_registry(tmp_path):
    # Not the fixture: beta shares docs with alpha and media with gamma; alpha and gamma share nothing.
    def device(name):
        return {'id': IDS[name], 'class': 'laptop', 'site': 'mobile', 'managed': 'darwin', 'alwaysOn': False, 'addresses': ['dynamic']}
    pair = lambda *names: dict.fromkeys(names, 'sendreceive')
    return write_registry(tmp_path, 'second.json', {
        'schema': 1, 'serial': 7, 'defaults': {}, 'ignoreSets': {}, 'versioningPolicies': {}, 'options': {}, 'groups': {},
        'devices': {'alpha': device('vista'), 'beta': device('vertex'), 'gamma': device('vale')},
        'folders': {'docs': {'path': 'docs', 'members': pair('alpha', 'beta')}, 'media': {'path': 'media', 'members': pair('beta', 'gamma')}},
        'retired': {'devices': [], 'folders': []}})


@pytest.mark.parametrize(('args', 'intent', 'cls', 'nodes', 'item'), [
    (['device', 'set-address', 'beta', '--address', 'tcp://127.0.0.1:22000'], 'device set-address beta', 'R1', ('alpha', 'gamma'), 'device addresses beta'),
    (['device', 'set-address', 'alpha', '--address', 'tcp://127.0.0.1:22000'], 'device set-address alpha', 'R1', ('beta',), 'device addresses alpha'),
    (['device', 'rekey', 'beta', '--from-node', 'beta', '--date', '2026-11-27'], 'device rekey beta', 'R2', ('alpha', 'gamma'), 'device id beta'),
    (['device', 'rekey', 'gamma', '--from-node', 'gamma', '--date', '2026-11-27'], 'device rekey gamma', 'R2', ('beta',), 'device id gamma'),
])
def test_effect_device_row_changes_on_a_second_registry(tmp_path, args, intent, cls, nodes, item):
    # Pin: only the nodes that hold a copy of the device row are listed.
    reg = second_registry(tmp_path)
    shim = tmp_path / 'shim.py'
    shim.write_text('print(' + repr(IDS['tundra']) + ')\n')
    result = run(reg, args, {'ST_REGISTRY_SSH': shlex.join([sys.executable, str(shim)])})
    assert result.returncode == 0, result.stderr
    width = max(len(node) for node in nodes) + 3
    assert result.stdout == (
        f'class: {cls}      serial: 7 -> 8\nintent: {intent}\n'
        f'nodes changed: {len(nodes)} of 3\n'
        'config changes:\n' + ''.join(f'  {node.ljust(width)}{item}\n' for node in nodes)
        + 'removals: none          sendreceive copies: no folder changed\n')


def slice_registries():
    plain = json.loads(BASE.read_text())
    varied = json.loads(BASE.read_text())
    varied['folders']['shelf']['members']['mica'] = 'receiveencrypted'
    varied['ignoreSets']['media'] = ['*.raw']
    varied['folders']['photo-proofs']['ignores'] = 'media'
    varied['versioningPolicies']['simple-5'] = {'type': 'simple', 'keep': '5', 'cleanupIntervalS': 3600, 'fsPath': 'old'}
    varied['folders']['shelf']['versioning'] = 'simple-5'
    varied['devices']['tank1']['versioning'] = 'staggered-1y'
    return {'fixture': plain, 'varied': varied}


@pytest.mark.parametrize('name', ['fixture', 'varied'])
def test_effect_view_and_converge_slice_use_one_resolution(monkeypatch, name):
    monkeypatch.syspath_prepend(str(ROOT))
    import registry_model
    import syncthing_converge
    reg = slice_registries()[name]
    pairs = 0
    for node in sorted(reg['devices']):
        folders, _ = syncthing_converge.desired_slice(reg, node, '/sync')
        config = registry_model.node_config(reg, node)
        assert set(config['ignores']) == set(config['versioning']) == set(folders)
        for fid, row in folders.items():
            assert config['ignores'][fid] == (None if row['type'] == 'receiveencrypted' else row['ignores'])
            assert config['versioning'][fid] == (row['version'], row['params'], row['store'])
            pairs += 1
    assert pairs == sum(len(registry_model.resolve_members(reg, fid)) for fid in reg['folders'])

    # Both callers read the shared functions: a change there shows in both.
    monkeypatch.setattr(registry_model, 'slice_ignores', lambda reg, fid: {'ignore_name': 'marker', 'ignores': ['marker ' + fid]})
    monkeypatch.setattr(registry_model, 'slice_versioning',
                        lambda reg, fid, node, check_path=None: {'policy': 'marker', 'version': 'marker', 'params': {'node': node}, 'store': {}})
    for node in sorted(reg['devices']):
        folders, _ = syncthing_converge.desired_slice(reg, node, '/sync')
        config = registry_model.node_config(reg, node)
        for fid, row in folders.items():
            assert row['ignores'] == ['marker ' + fid] and (row['version'], row['params']) == ('marker', {'node': node})
            assert config['versioning'][fid] == ('marker', {'node': node}, {})
            if row['type'] != 'receiveencrypted':
                assert config['ignores'][fid] == ['marker ' + fid]


def nested_items(depth):
    return '{"items":' * depth + '{}' + '}' * depth


def _set(path, value):
    def edit(schema):
        node = schema
        for key in path[:-1]:
            node = node.setdefault(key, {})
        node[path[-1]] = value
    return edit


def _raw(text):
    return lambda schema: text


def _deep_def(depth):
    def edit(schema):
        schema['$defs']['deep'] = '@@'
        return json.dumps(schema).replace('"@@"', nested_items(depth))
    return edit


def _ref_chain(length):
    def edit(schema):
        for i in range(length):
            schema['$defs'][f'chain-{i}'] = {'$ref': f'#/$defs/chain-{i + 1}'}
        schema['$defs'][f'chain-{length}'] = {'type': 'string'}
    return edit


def _ref_pair(schema):
    schema['$defs']['cyc-a'] = {'$ref': '#/$defs/cyc-b'}
    schema['$defs']['cyc-b'] = {'$ref': '#/$defs/cyc-a'}


DEVICE_ROW = ('$defs', 'deviceRow')
TOO_DEEP = 'JSON is nested too deeply'


def _value_cases(label, path, values):
    keyword = 'patternProperties' if path[-2:-1] == ('patternProperties',) else path[-1]
    return [(f'{label}-{json.dumps(value)}', _set(path, value), f'unsupported value for {json.dumps(keyword)}')
            for value in values]


# Each entry: id, edit(schema) -> None or the raw schema text, refusal detail.
SCHEMA_FILE_FAULTS = [
    ('missing', None, 'cannot load (FileNotFoundError)'),
    ('unreadable', None, 'cannot load (PermissionError)'),
    ('not-json', _raw('{'), 'cannot load (JSONDecodeError)'),
    ('not-utf-8', _raw(b'\xff'), 'cannot load (UnicodeDecodeError)'),
    ('not-an-object', _raw('[]'), 'unsupported schema shape'),
    ('ref-unresolved', _set((*DEVICE_ROW, 'properties', 'class', '$ref'), '#/$defs/nope'),
     'unsupported reference "#/$defs/nope"'),
    ('ref-unresolved-unused', _set(('$defs', 'unused', '$ref'), '#/$defs/nope'), 'unsupported reference "#/$defs/nope"'),
    ('depth-decode', _raw('[' * 10**6 + ']' * 10**6), TOO_DEEP),
    ('depth-audit-2000', _deep_def(2000), TOO_DEEP),
    # $defs is depth 2 and the definition is depth 3, so 61 more levels reach the bound of 64.
    ('depth-audit-62', _deep_def(62), TOO_DEEP),
    ('ref-cycle-self', _set(('$defs', 'name'), {'$ref': '#/$defs/name'}), 'reference cycle at "#/$defs/name"'),
    ('ref-cycle-pair-unused', _ref_pair, 'reference cycle at "#/$defs/cyc-a"'),
    ('ref-chain-unused', _ref_chain(9), 'reference chain is too long at "#/$defs/chain-0"'),
    *_value_cases('type', ('type',), [5, None, True, 'x', {}, 1.5, [], ['object', 5], ['object', 'x'], [[]]]),
    *_value_cases('enum', ('$defs', 'folderType', 'enum'), [5, None, True, 1.5, 'x', {}]),
    *_value_cases('required', ('required',), [5, None, True, 1.5, 'schema', {}, ['schema', 5], ['schema', None], [[]]]),
    *_value_cases('pattern', ('$defs', 'name', 'pattern'), [5, None, True, [], {}, '(', '[a-', 'a{2,1}', 'a{99999999999}']),
    ('pattern-nested-groups', _set(('$defs', 'name', 'pattern'), '(' * 5000 + ')' * 5000), 'unsupported value for "pattern"'),
    *_value_cases('pattern-key', ('properties', 'devices', 'patternProperties', '('), [{'$ref': '#/$defs/deviceRow'}]),
    *_value_cases('minimum', ('properties', 'serial', 'minimum'), ['0', None, True, [], {}]),
    *_value_cases('minItems', (*DEVICE_ROW, 'properties', 'addresses', 'minItems'), ['1', None, True, 1.5, -1, [], {}]),
    *_value_cases('uniqueItems', ('properties', 'groups', 'patternProperties', '^[a-z0-9][a-z0-9-]*$', 'uniqueItems'),
                  ['true', None, 1, []]),
    *_value_cases('unused-type', ('$defs', 'unused', 'type'), [5]),
    *_value_cases('unused-enum', ('$defs', 'unused', 'enum'), [5]),
    *_value_cases('unused-required', ('$defs', 'unused', 'required'), [[5]]),
    *_value_cases('unused-pattern', ('$defs', 'unused', 'pattern'), ['(']),
    *_value_cases('unused-minimum', ('$defs', 'unused', 'minimum'), ['0']),
    *_value_cases('unused-minItems', ('$defs', 'unused', 'minItems'), ['1']),
    # Python compiles these two with a FutureWarning on stderr. The first is also invalid.
    *_value_cases('pattern-warning', ('$defs', 'unused', 'pattern'), ['[a--b]', '[[a]']),
    # json.dumps writes these two as NaN and -Infinity, which are not JSON. Either turns the rule off.
    ('minimum-nan', _set(('properties', 'serial', 'minimum'), float('nan')), 'cannot load (ValueError)'),
    ('minimum-minus-infinity', _set(('properties', 'serial', 'minimum'), float('-inf')), 'cannot load (ValueError)'),
    ('minimum-overflow', lambda schema: json.dumps(schema)[:-1] + ', "minimum": 1e999}', 'unsupported value for "minimum"'),
    # The last of two equal keys wins in json.loads, so the second one would replace a rule.
    ('duplicate-key', lambda schema: json.dumps(schema)[:-1] + ', "additionalProperties": true}', 'cannot load (ValueError)'),
]


@pytest.mark.parametrize('form', ['check', 'repair-base', 'repair-faulty-base'])
@pytest.mark.parametrize(('fault', 'edit', 'detail'), [
    pytest.param(*case, marks=pytest.mark.skipif(case[0] == 'unreadable' and os.geteuid() == 0,
                                                 reason='root can read a mode-000 file'))
    for case in SCHEMA_FILE_FAULTS], ids=[case[0] for case in SCHEMA_FILE_FAULTS])
def test_check_refuses_a_schema_file_fault_in_one_line(tmp_path, fault, edit, detail, form):
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'st_registry.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema_path = tool / 'registry.schema.json'
    shipped = (ROOT / schema_path.name).read_bytes()
    if fault == 'unreadable':
        schema_path.write_bytes(shipped)
    elif fault != 'missing':
        schema = json.loads(shipped)
        text = edit(schema)
        if text is None: text = json.dumps(schema)
        schema_path.write_bytes(text if isinstance(text, bytes) else text.encode())
        assert schema_path.read_bytes() != shipped
    tool_files = {path: path.read_bytes() for path in tool.iterdir()}
    base, head = repair_pair(tmp_path, nightly_gone if form == 'repair-faulty-base' else lambda r: None, staggered)
    registries = (base.read_bytes(), head.read_bytes())
    files = set(tmp_path.iterdir())
    args = ['check', str(base), str(head), *([] if form == 'check' else ['--repair-base'])]

    if fault == 'unreadable': schema_path.chmod(0o000)
    try:
        result = subprocess.run([sys.executable, '-B', str(tool / 'st_registry.py'), *args],
                                capture_output=True, text=True)
    finally:
        if fault == 'unreadable': schema_path.chmod(0o644)

    assert 'Traceback' not in result.stderr, result.stderr[-2000:]
    assert 'warning' not in result.stderr
    assert_one_registry_refusal(result, f'registry.schema.json: {detail}', 'schema')
    assert (base.read_bytes(), head.read_bytes()) == registries
    assert set(tmp_path.iterdir()) == files
    assert {path: path.read_bytes() for path in tool.iterdir()} == tool_files
    assert (ROOT / schema_path.name).read_bytes() == shipped


@pytest.mark.parametrize('mode', [[], ['--repair-base']], ids=['plain', 'repair-base'])
@pytest.mark.parametrize('edit', [_deep_def(61), _ref_chain(8)], ids=['depth-64', 'ref-chain-8'])
def test_check_accepts_a_schema_at_the_audit_bounds(tmp_path, edit, mode):
    tool = tmp_path / 'tool'
    tool.mkdir()
    for name in ('registry_model.py', 'st_registry.py'):
        shutil.copyfile(ROOT / name, tool / name)
    schema = json.loads((ROOT / 'registry.schema.json').read_text())
    (tool / 'registry.schema.json').write_text(edit(schema) or json.dumps(schema))
    base, head = repair_pair(tmp_path, lambda r: None, staggered)

    result = subprocess.run([sys.executable, '-B', str(tool / 'st_registry.py'), 'check', str(base), str(head), *mode],
                            capture_output=True, text=True)
    shipped = cli(['check', base, head, *mode])

    assert shipped.returncode == 0, shipped.stderr
    assert (result.returncode, result.stdout, result.stderr) == (0, shipped.stdout, '')
