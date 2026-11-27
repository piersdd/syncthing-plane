"""The scrub gate: each rule has a red side, and the repository passes.

Every refused value is built at run time. A literal one would make this file fail the gate.
"""
import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / 'ci' / 'scrub_gate.py'
ALLOW = ROOT / 'ci' / 'synthetic-device-ids.txt'

spec = importlib.util.spec_from_file_location('scrub_gate', GATE)
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

ALLOWED = [line for line in ALLOW.read_text().split() if not line.startswith('#') and '-' in line]
TAILNET = 'example-tailnet.ts.net'
AT = chr(64)


def unlisted_id():
    """A string of device-ID shape that is not in the allowlist: the first allowed ID with its groups reversed."""
    value = '-'.join(reversed(ALLOWED[0].split('-')))
    assert value not in ALLOWED
    return value


def dotted(*octets):
    return '.'.join(str(o) for o in octets)


def run(*args):
    return subprocess.run([sys.executable, '-B', str(GATE), *map(str, args)], capture_output=True, text=True)


RED = [
    ('device-id', unlisted_id),
    ('device-id', lambda: unlisted_id().replace('-', '')),
    ('ts-net', lambda: 'node.other-tailnet' + '.ts.net'),
    ('private-address', lambda: dotted(10, 1, 2, 3)),
    ('private-address', lambda: dotted(172, 20, 0, 9)),
    ('private-address', lambda: dotted(192, 168, 1, 1)),
    ('private-address', lambda: dotted(100, 100, 5, 5)),
    ('ipv6-private', lambda: 'fd' + '7a:115c:a1e0::1'),
    ('home-path', lambda: '/Users' + '/someone'),
    ('home-path', lambda: '/home' + '/someone'),
    ('email', lambda: 'someone' + AT + 'mail.test'),
]


@pytest.mark.parametrize(('rule', 'make'), RED, ids=[f'{rule}-{i}' for i, (rule, _) in enumerate(RED)])
def test_each_rule_has_a_red_side(tmp_path, rule, make):
    value = make()
    target = tmp_path / 'sample.txt'
    target.write_text(f'before\nx {value} y\n')
    result = run(target)
    assert result.returncode == 1
    assert result.stdout == f'{target}: 2: {rule}: {value}\n'
    assert result.stderr == 'scrub-gate: 1 hit(s)\n'


GREEN = [
    lambda: ALLOWED[0],
    lambda: ALLOWED[-1].replace('-', ''),
    lambda: 'laptop.' + TAILNET,
    lambda: dotted(192, 0, 2, 7),
    lambda: dotted(198, 51, 100, 1),
    lambda: dotted(127, 0, 0, 1),
    lambda: dotted(172, 32, 0, 1),
    lambda: dotted(100, 128, 0, 1),
    lambda: '2001:db8::1',
    lambda: '/Users' + '/operator/Sync',
    lambda: '/Users' + '/Shared',
    lambda: 'someone' + AT + 'example.net',
    lambda: 'someone' + AT + 'mail.example.org',
    lambda: 'version 1.30.0.1.2',
]


@pytest.mark.parametrize('make', GREEN, ids=[str(i) for i in range(len(GREEN))])
def test_synthetic_values_pass(tmp_path, make):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {make()} y\n')
    result = run(target)
    assert (result.returncode, result.stdout, result.stderr) == (0, '', '')


def test_file_name_is_scanned(tmp_path):
    target = tmp_path / ('node.other-tailnet' + '.ts.net.json')
    target.write_text('{}\n')
    result = run(tmp_path)
    assert result.returncode == 1
    assert ': file name: ts-net: ' in result.stdout


def test_directory_walk_skips_git_and_follows_no_link(tmp_path):
    bad = f'x {dotted(10, 0, 0, 1)}\n'
    (tmp_path / '.git').mkdir()
    (tmp_path / '.git' / 'config').write_text(bad)
    outside = tmp_path.parent / (tmp_path.name + '-outside')
    outside.mkdir()
    (outside / 'f').write_text(bad)
    (tmp_path / 'link').symlink_to(outside, target_is_directory=True)
    (tmp_path / 'file-link').symlink_to(outside / 'f')
    (tmp_path / 'ok.txt').write_text('ok\n')
    assert run(tmp_path).returncode == 0
    (tmp_path / 'sub').mkdir()
    (tmp_path / 'sub' / 'bad.txt').write_text(bad)
    assert run(tmp_path).returncode == 1


def test_missing_path_is_a_usage_error(tmp_path):
    result = run(tmp_path / 'absent')
    assert result.returncode == 2
    assert result.stdout == ''
    assert 'Traceback' not in result.stderr


def valid_unlisted_id():
    """A device ID with valid check characters that is not in the allowlist."""
    sys.path.insert(0, str(ROOT))
    import registry_model
    data = ALLOWED[0].replace('-', '')
    blocks = [data[i:i + 13][::-1] for i in range(0, 56, 14)]
    raw = ''.join(block + registry_model.luhn32(block) for block in blocks)
    value = '-'.join(raw[i:i + 7] for i in range(0, 56, 7))
    assert registry_model.device_id_ok(value) and value not in ALLOWED
    return value


def typo(value):
    """Write O, I and B as 0, 1 and 8. Syncthing reads them back."""
    return value.replace('O', '0').replace('I', '1').replace('B', '8')


SPELLINGS = [
    lambda v: v.lower(),
    lambda v: v.replace('-', ' '),
    lambda v: v.replace('-', '').lower(),
    lambda v: typo(v),
    lambda v: 'sharing ' + v.replace('-', ' ').lower(),
]


@pytest.mark.parametrize('spell', SPELLINGS, ids=['lower', 'spaces', 'bare-lower', 'typo', 'after-a-word'])
def test_a_device_id_is_found_in_each_spelling_that_syncthing_reads(tmp_path, spell):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {spell(valid_unlisted_id())} y\n')
    result = run(target)
    assert result.returncode == 1
    assert ': 1: device-id: ' in result.stdout


@pytest.mark.parametrize('spell', SPELLINGS[:4], ids=['lower', 'spaces', 'bare-lower', 'typo'])
def test_an_allowed_device_id_passes_in_each_spelling(tmp_path, spell):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {spell(ALLOWED[0])} y\n')
    assert run(target).returncode == 0


def test_eight_ordinary_words_are_not_a_device_id(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_text('testing version control systems without exactly reading devices\n'
                      + 'a' * 64 + ' ' + '0123456789abcdef' * 4 + '\n')
    assert run(target).returncode == 0


MORE_RED = [
    ('private-address', lambda: dotted('010', '001', '002', '003')),
    ('private-address', lambda: dotted(169, 254, 10, 20)),
    ('ipv6-private', lambda: 'fe' + '80::1c2d:3eff:fe4f:5a6b'),
    ('ipv6-private', lambda: 'fc' + '00:1::2'),
    ('home-path', lambda: '/users' + '/someone'),
    ('ts-net', lambda: 'node.other.beta' + '.tailscale.net'),
]


@pytest.mark.parametrize(('rule', 'make'), MORE_RED, ids=[f'{rule}-{i}' for i, (rule, _) in enumerate(MORE_RED)])
def test_more_red_sides(tmp_path, rule, make):
    value = make()
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {value} y\n', encoding='utf-8')
    result = run(target)
    assert result.returncode == 1
    assert result.stdout == f'{target}: 1: {rule}: {value}\n'


def test_a_private_ipv6_address_after_a_colon_or_before_one_is_found(tmp_path):
    address = 'fd' + '00:12::1'
    target = tmp_path / 'sample.txt'
    target.write_text(f'listen:{address}\nabc:{address}\nat {address}: up\n')
    result = run(target)
    assert result.returncode == 1
    assert [line.split(': ')[1:3] for line in result.stdout.splitlines()] == [[str(n), 'ipv6-private'] for n in (1, 2, 3)]


MORE_GREEN = [
    lambda: 'syncthing' + AT + 'operator.service',
    lambda: 'git' + AT + 'git.test:owner/repo.git',
    lambda: '12:30:45',
    lambda: 'aa:bb:cc:dd:ee:ff',
    lambda: '2001:db8:fd00::1',
    lambda: '/home' + '/$USER and /Users' + '/<name>',
    lambda: 'the hosts.net file and ts.network',
    lambda: dotted(999, 1, 2, 3),
]


@pytest.mark.parametrize('make', MORE_GREEN, ids=[str(i) for i in range(len(MORE_GREEN))])
def test_more_values_that_pass(tmp_path, make):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {make()} y\n')
    result = run(target)
    assert (result.returncode, result.stdout, result.stderr) == (0, '', '')


def test_a_link_target_is_scanned_as_text(tmp_path):
    (tmp_path / 'link').symlink_to('/Users' + '/someone/notes')
    (tmp_path / 'dir-link').symlink_to('node.other-tailnet' + '.ts.net', target_is_directory=True)
    result = run(tmp_path)
    assert result.returncode == 1
    assert sorted(line.split(': ')[1:3] for line in result.stdout.splitlines()) == [
        ['link target', 'home-path'], ['link target', 'ts-net']]


def test_a_directory_name_is_scanned(tmp_path):
    (tmp_path / 'a' / ('node.other-tailnet' + '.ts.net')).mkdir(parents=True)
    result = run(tmp_path)
    assert result.returncode == 1
    assert ': directory name: ts-net: ' in result.stdout


def test_a_file_named_like_a_cache_directory_is_scanned(tmp_path):
    (tmp_path / '__pycache__').write_text(f'x {dotted(10, 0, 0, 1)}\n')
    assert run(tmp_path).returncode == 1


def test_utf16_text_is_scanned(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_bytes(f'x {dotted(10, 0, 0, 1)} y\n'.encode('utf-16'))
    result = run(target)
    assert result.returncode == 1
    assert 'private-address' in result.stdout


def test_carriage_return_ends_a_line(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_bytes(f'a\rb\r\nx {dotted(10, 0, 0, 1)}\n'.encode())
    assert run(target).stdout == f'{target}: 3: private-address: {dotted(10, 0, 0, 1)}\n'


@pytest.mark.parametrize('how', ['absent', 'directory', 'not-text'])
def test_an_allowlist_that_cannot_be_read_is_exit_2(tmp_path, how):
    allow = tmp_path / 'allow.txt'
    if how == 'directory':
        allow.mkdir()
    elif how == 'not-text':
        allow.write_bytes(b'\xff\xfe\xff')
    target = tmp_path / 'sample.txt'
    target.write_text('ok\n')
    result = run('--allow-ids', allow, target)
    assert (result.returncode, result.stdout) == (2, '')
    assert result.stderr.startswith('scrub-gate: ') and 'Traceback' not in result.stderr


def test_a_file_that_cannot_be_read_is_exit_2(tmp_path):
    import os
    target = tmp_path / 'sample.txt'
    target.write_text('ok\n')
    target.chmod(0)
    if os.access(target, os.R_OK):
        pytest.skip('this user reads every file')
    result = run(tmp_path)
    assert result.returncode == 2
    assert result.stderr.startswith('scrub-gate: ') and 'Traceback' not in result.stderr


@pytest.mark.parametrize('line', ['a.' * 60000, 'a' * 120000, ('abcdefg ') * 15000, 'ab:' * 40000, '1.' * 60000],
                         ids=['labels', 'letters', 'words', 'colons', 'digits'])
def test_a_long_line_costs_linear_time(tmp_path, line):
    target = tmp_path / 'sample.txt'
    target.write_text(line + '\n')
    result = subprocess.run([sys.executable, '-B', str(GATE), str(target)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0


def test_allowlist_holds_valid_distinct_ids():
    sys.path.insert(0, str(ROOT))
    import registry_model
    assert ALLOWED and len(set(ALLOWED)) == len(ALLOWED)
    assert all(registry_model.device_id_ok(value) for value in ALLOWED)
    assert all(registry_model.device_id_canonical(value) for value in ALLOWED)


def test_the_repository_passes_its_own_gate():
    result = run()
    assert (result.returncode, result.stdout) == (0, ''), result.stdout


# Second review round.

def test_a_directory_that_cannot_be_listed_is_exit_2(tmp_path):
    import os
    locked = tmp_path / 'locked'
    locked.mkdir()
    (locked / 'f.txt').write_text(f'x {dotted(10, 0, 0, 1)}\n')
    locked.chmod(0)
    try:
        if os.access(locked, os.R_OK):
            pytest.skip('this user lists every directory')
        result = run(tmp_path)
    finally:
        locked.chmod(0o700)
    assert (result.returncode, result.stdout) == (2, '')
    assert result.stderr.startswith('scrub-gate: ') and 'Traceback' not in result.stderr


def test_a_path_argument_that_is_a_link_to_a_directory_is_scanned(tmp_path):
    real = tmp_path / 'real'
    real.mkdir()
    (real / 'f.txt').write_text(f'x {dotted(10, 0, 0, 1)}\n')
    (tmp_path / 'link').symlink_to(real, target_is_directory=True)
    result = run(tmp_path / 'link')
    assert result.returncode == 1
    assert 'private-address' in result.stdout


def test_a_file_that_is_not_regular_is_exit_2(tmp_path):
    import os
    os.mkfifo(tmp_path / 'pipe')
    result = subprocess.run([sys.executable, '-B', str(GATE), str(tmp_path)], capture_output=True, text=True, timeout=20)
    assert (result.returncode, result.stdout) == (2, '')
    assert result.stderr.startswith('scrub-gate: ')


ROUND_2_RED = [
    ('email', lambda: 'syncthing' + AT + 'someone.service'),
    ('home-path', lambda: 'C:\\Users' + '\\someone'),
    ('home-path', lambda: '\\/Users' + '\\/someone'),
    ('home-path', lambda: '/Users/' + '/someone'),
    ('ts-net', lambda: 'x.' + TAILNET + '.other-net' + '.ts.net'),
    ('ipv6-private', lambda: 'fe' + 'c0::12'),
]


@pytest.mark.parametrize(('rule', 'make'), ROUND_2_RED, ids=[f'{rule}-{i}' for i, (rule, _) in enumerate(ROUND_2_RED)])
def test_round_2_red_sides(tmp_path, rule, make):
    value = make()
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {value} y\n')
    result = run(target)
    assert result.returncode == 1
    assert [line.split(': ')[1:3] for line in result.stdout.splitlines()] == [['1', rule]]


def test_a_unit_of_the_synthetic_user_passes(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_text('x syncthing' + AT + 'operator.service and backup' + AT + 'daily.timer y\n')
    assert run(target).returncode == 1  # `daily` is not the synthetic user
    target.write_text('x syncthing' + AT + 'operator.service y\n')
    assert run(target).returncode == 0


def test_a_hit_prints_on_one_ascii_safe_line(tmp_path):
    import os
    target = tmp_path / 'a\nb.txt'
    target.write_text('x /Users' + '/zo' + chr(0xeb) + ' y\n', encoding='utf-8')
    result = subprocess.run([sys.executable, '-B', str(GATE), str(target)], capture_output=True, text=True,
                            env={**os.environ, 'PYTHONIOENCODING': 'ascii'})
    assert result.returncode == 1 and 'Traceback' not in result.stderr
    assert len(result.stdout.splitlines()) == 1 and 'home-path' in result.stdout


def test_utf16_text_keeps_its_line_number(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_bytes(f'a\nb\nx {dotted(10, 0, 0, 1)} y\n'.encode('utf-16'))
    assert ': 3: private-address: ' in run(target).stdout


ROUND_3_SPELLINGS = [
    lambda v: v.replace('-', '  '),
    lambda v: v.replace('-', ' - '),
    lambda v: 'device\\n' + v,
    lambda v: 'device\\t' + v.lower(),
]


@pytest.mark.parametrize('spell', ROUND_3_SPELLINGS, ids=['two-spaces', 'spaced-dash', 'after-escaped-n', 'after-escaped-t'])
def test_a_device_id_is_found_with_wide_separators_and_after_an_escape(tmp_path, spell):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {spell(valid_unlisted_id())} y\n')
    result = run(target)
    assert result.returncode == 1
    assert [line.split(': ')[1:3] for line in result.stdout.splitlines()] == [['1', 'device-id']]


ROUND_3_RED = [
    ('ipv6-private', lambda: 'notes.txt:42:fd' + '00:1:2:3:4:5:6:7'),
    ('ipv6-private', lambda: '12:30:05:fd' + '00:1:2:3:4:5:6:7'),
    ('ts-net', lambda: 'node.other-net' + '.ts.net-key.pem'),
    ('home-path', lambda: 'ssh://nas.example.com/home' + '/someone/repo'),
    ('home-path', lambda: 'file:///Users' + '/someone'),
]


@pytest.mark.parametrize(('rule', 'make'), ROUND_3_RED, ids=[f'{rule}-{i}' for i, (rule, _) in enumerate(ROUND_3_RED)])
def test_round_3_red_sides(tmp_path, rule, make):
    target = tmp_path / 'sample.txt'
    target.write_text(f'x {make()} y\n')
    result = run(target)
    assert result.returncode == 1
    assert [line.split(': ')[1:3] for line in result.stdout.splitlines()] == [['1', rule]]


def test_a_web_address_with_a_users_or_home_part_passes(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_text('See https://docs.syncthing.net/users' + '/config.html and http://example.com/home' + '/index.html\n')
    assert run(target).returncode == 0
    target.write_text('See https://docs.syncthing.net/x then /Users' + '/someone\n')
    assert run(target).returncode == 1


def test_a_documentation_ipv6_address_passes_whole(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_text('x 2001:db8:fd' + '00::1 and 2001:db8:1:2:3:4:fd' + '00:7 y\n')
    assert run(target).returncode == 0


def test_a_file_with_a_nul_byte_reports_a_hit_once(tmp_path):
    target = tmp_path / 'sample.txt'
    target.write_bytes(b'a\x00b ' + dotted(10, 0, 0, 1).encode() + b'\n')
    result = run(target)
    assert result.returncode == 1 and len(result.stdout.splitlines()) == 1


@pytest.mark.parametrize('line', ['/' * 80000, '\\/' * 40000, 'ab:' * 40000, 'https://a/' * 20000],
                         ids=['slashes', 'escaped-slashes', 'colons', 'web-addresses'])
def test_a_long_line_of_separators_costs_linear_time(tmp_path, line):
    target = tmp_path / 'sample.txt'
    target.write_text(line + '\n')
    result = subprocess.run([sys.executable, '-B', str(GATE), str(target)], capture_output=True, text=True, timeout=20)
    assert result.returncode == 0
