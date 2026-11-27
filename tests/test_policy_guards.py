"""Versioning and ignore regressions using only temporary local files."""
import hashlib
import os
import pwd
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def converge(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1]))
    import syncthing_converge
    return syncthing_converge


@pytest.fixture
def policy(tmp_path):
    folder = tmp_path / 'sync'
    folder.mkdir()
    args = SimpleNamespace(state_dir=str(tmp_path / 'state'), node='test-node')
    row = {'path': str(folder), 'type': 'sendreceive', 'version': '', 'params': {},
           'ignores': [], 'peers': []}
    return args, folder, row


def test_version_switch_preserves_custom_store_and_replaces_parameters(converge, policy):
    args, folder, row = policy
    row.update(version='simple', params={'keep': '8'})
    old = {'type': 'staggered', 'params': {'maxAge': '86400'}, 'fsType': 'basic',
           'fsPath': '../archive', 'cleanupIntervalS': 1800}
    live = {'id': 'docs', 'type': 'sendreceive', 'versioning': old, 'path': str(folder)}
    guard, _ = converge.policy_review(args, {'docs': row}, {'docs': live}, {'docs': []})
    writes, _, _ = converge.folder_actions('test-node', {'docs': row}, {'test-node': {'id': 'self'}},
                                           {'docs': live}, {'docs': []}, {}, {}, 1, {'self'})
    assert guard[0]['before'] == old
    assert writes[0][:2] == ('PUT', '/rest/config/folders/docs')
    assert writes[0][2]['versioning'] == guard[0]['after'] == {**old, 'type': 'simple', 'params': {'keep': '8'}}


def test_version_switch_keeps_legacy_store_location(converge, policy):
    _, _, row = policy
    row.update(version='simple', params={'keep': '5'})
    old = {'type': 'staggered', 'params': {'versionsPath': '/archive', 'maxAge': '86400'}}
    new = converge.wanted_version(row, {'versioning': old})
    assert new['fsPath'] == '/archive'
    assert new['params'] == {'keep': '5'}


@pytest.mark.parametrize(('before', 'after', 'guarded'), [
    ('86400', '43200', True), ('86400', '172800', False), ('0', '86400', True),
    ('invalid', '86400', True),
])
def test_age_retention_uses_numeric_policy(converge, policy, before, after, guarded):
    _, _, row = policy
    row.update(version='staggered', params={'maxAge': after})
    live = {'versioning': {'type': 'staggered', 'params': {'maxAge': before, 'extra': 'retain'}}}
    assert (converge.version_risk(row, live) is not None) is guarded
    assert converge.wanted_version(row, live)['params']['extra'] == 'retain'


def test_enabling_versioner_checks_store_contents(converge, policy):
    _, folder, row = policy
    row.update(version='simple', params={'keep': '5'}, store={'fsPath': 'archive'})
    archive = folder / 'archive'
    archive.mkdir()
    assert converge.version_risk(row, {}) is None
    (archive / 'old-document').write_text('previous')
    assert converge.version_risk(row, {})


def test_external_versioner_cannot_be_proven_safe_by_empty_store(converge, policy):
    _, _, row = policy
    row.update(version='external', params={'command': 'archive'})
    assert converge.version_risk(row, {})


@pytest.mark.parametrize(('key', 'value'), [
    ('keep', '1_8'), ('keep', '１８'), ('keep', ' 18'), ('keep', True),
    ('keep', 2**63), ('cleanoutDays', 106752), ('maxAgeDays', 2**63 // 86400 + 1),
    ('cleanupIntervalS', 365 * 86400 + 1),
])
def test_slice_refuses_ambiguous_or_overflowing_retention(converge, tmp_path, key, value):
    reg = {'folders': {'docs': {'path': 'docs', 'members': {'local': 'sendreceive'}}},
           'devices': {'local': {}}, 'defaults': {'versioning': 'archive'},
           'versioningPolicies': {'archive': {'type': 'simple', key: value}}}
    with pytest.raises(converge.ConvergeError, match=key):
        converge.desired_slice(reg, 'local', str(tmp_path))


@pytest.mark.parametrize(('kind', 'key', 'before', 'after', 'guarded'), [
    ('simple', 'keep', '12', '1_8', True),
    ('simple', 'keep', '１', '10', True),
    ('simple', 'keep', '12', '+0018', False),
    ('trashcan', 'cleanoutDays', '12', '106751', False),
    ('trashcan', 'cleanoutDays', '12', '106752', True),
    ('staggered', 'maxAge', '31536000', str(2**63), True),
])
def test_retention_comparison_respects_daemon_limits(converge, policy, kind, key, before, after, guarded):
    _, _, row = policy
    row.update(version=kind, params={key: after})
    live = {'versioning': {'type': kind, 'params': {key: before}}}
    assert (converge.version_risk(row, live) is not None) is guarded


@pytest.mark.parametrize(('desired', 'guarded'), [
    (['private', 'cache', '*.tmp'], False), (['private'], True),
    (['cache', 'private'], True), (['private', 'cache', '!share'], True),
    (['private', 'cache', '#include extras'], True),
])
def test_ignore_change_uses_ordered_disk_rules_and_backs_up_bytes(converge, policy, desired, guarded):
    args, folder, row = policy
    original = b'private\r\ncache'
    (folder / '.stignore').write_bytes(original)
    row['ignores'] = desired
    ignores = {}
    guard, backups = converge.policy_review(args, {'docs': row}, {}, ignores)
    assert ignores == {'docs': ['private', 'cache']}
    assert bool(guard) is guarded
    if guarded:
        assert guard[0]['before'] == guard[0]['diskBefore'] == ignores['docs']
        assert guard[0]['after'] == desired
    converge.prepare_ignore_backups(args, backups)
    digest = hashlib.sha256(original).hexdigest()
    backup = Path(args.state_dir) / 'ignore-backups' / f'test-node.docs.{digest}'
    assert backup.read_bytes() == original
    assert backup.stat().st_mode & 0o777 == 0o600
    assert backup.parent.stat().st_mode & 0o777 == 0o700
    (folder / '.stignore').write_bytes(b'edited')
    with pytest.raises(converge.GuardRefusal, match='changed since review'):
        converge.recheck_ignore_backup(backups, 'docs')


def test_disk_and_daemon_divergence_requires_review(converge, policy):
    args, folder, row = policy
    (folder / '.stignore').write_bytes(b'private\n')
    row['ignores'] = ['cache']
    live = {'path': str(folder)}
    guard, _ = converge.policy_review(args, {'docs': row}, {'docs': live}, {'docs': []})
    assert guard[0]['before'] == []
    assert guard[0]['diskBefore'] == ['private']


def test_missing_ignore_file_with_live_rules_refuses(converge, policy):
    args, folder, row = policy
    with pytest.raises(converge.GuardRefusal, match='cannot be backed up'):
        converge.policy_review(args, {'docs': row}, {'docs': {'path': str(folder)}}, {'docs': ['private']})


def test_ignore_backup_may_not_be_synchronized(converge, policy):
    args, folder, row = policy
    args.state_dir = str(folder / 'state')
    row['ignores'] = ['cache']
    with pytest.raises(converge.GuardRefusal, match='overlaps'):
        converge.policy_review(args, {'docs': row}, {}, {})


@pytest.mark.parametrize('key', ['fsPath', 'versionsPath'])
@pytest.mark.parametrize('path', ['~user/archive', '~+', '~~/archive'])
def test_registry_refuses_ambiguous_tilde_in_versions_path(converge, tmp_path, key, path):
    reg = {'folders': {'docs': {'path': 'docs', 'members': {'local': 'sendreceive'}}},
           'devices': {'local': {}}, 'defaults': {'versioning': 'archive'},
           'versioningPolicies': {'archive': {'type': 'simple', key: path}}}
    with pytest.raises(converge.GuardRefusal, match='unsupported tilde prefix'):
        converge.desired_slice(reg, 'local', str(tmp_path))


@pytest.mark.parametrize('version', [
    {'type': '', 'fsPath': '~user/archive'},
    {'type': 'simple', 'fsType': 'fake', 'fsPath': '~other'},
    {'type': '', 'fsPath': 'valid', 'params': {'versionsPath': '~user/archive'}},
])
def test_daemon_refuses_ambiguous_tilde_even_in_inactive_versions_path(converge, version):
    folder = {'id': 'docs', 'type': 'sendreceive', 'devices': [], 'versioning': version}
    with pytest.raises(converge.GuardRefusal, match='unsupported tilde prefix'):
        converge.check_answers([], [folder])


@pytest.mark.parametrize('path', ['~', '~/archive'])
def test_supported_home_tilde_store_is_inspected(converge, tmp_path, monkeypatch, path):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setenv('HOME', str(home))
    archive = home if path == '~' else home / 'archive'
    archive.mkdir(exist_ok=True)
    store = {'fsPath': path}
    assert not converge.version_store_in_use(str(tmp_path / 'sync'), store)
    (archive / 'retained-version').write_bytes(b'history')
    assert converge.version_store_in_use(str(tmp_path / 'sync'), store)


def test_tilde_folder_path_refused_in_backup_overlap_check(converge, policy):
    args, _, row = policy
    row['ignores'] = ['cache']
    with pytest.raises(converge.GuardRefusal, match='unsupported tilde prefix'):
        converge.policy_review(args, {'docs': row}, {'unmanaged': {'path': '~user/other'}}, {})


def test_tilde_folder_path_refused_in_live_path_comparison(converge, policy):
    _, _, row = policy
    account = pwd.getpwuid(os.geteuid())
    row['path'] = os.path.join(account.pw_dir, 'docs')
    live = {'docs': {'path': f'~{account.pw_name}/docs'}}
    with pytest.raises(converge.GuardRefusal, match='unsupported tilde prefix'):
        converge.guard_folder_paths({'docs': row}, live, account.pw_dir, False)


def test_tilde_folder_path_refused_before_ignore_post(converge, policy, monkeypatch):
    _, folder, _ = policy
    fid = 'docs'
    live = {'id': fid, 'path': '~user/docs', 'type': 'sendreceive', 'devices': []}
    monkeypatch.setattr(converge, 'daemon_json', lambda *args: live)
    with pytest.raises(converge.GuardRefusal, match='unsupported tilde prefix'):
        converge.write_ignores(None, None, None, '/rest/db/ignores?folder=docs', {'ignore': ['cache']},
                               {fid: (str(folder / '.stignore'), None)}, str(folder.parent), set())
