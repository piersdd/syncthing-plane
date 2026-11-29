"""The image check: each rule has a red side.

The images here are synthetic docker archives with one layer of empty
files. The `image` flake check runs the same script over the real image.
"""
import importlib.util
import io
import json
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / 'nix' / 'image_check.py'

spec = importlib.util.spec_from_file_location('image_check', CHECK)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

PYTHON = '/nix/store/aaaa-python3'
SCRIPT = '/nix/store/bbbb-syncthing_exporter.py'
CACERT = '/nix/store/cccc-nss-cacert'
BASH = '/nix/store/dddd-bash'
BUNDLE = f'{CACERT}/etc/ssl/certs/ca-bundle.crt'
DECLARED = {
    'Entrypoint': [f'{PYTHON}/bin/python3', '-I', '-B', SCRIPT],
    'Cmd': ['--config', '/etc/syncthing-plane/exporter.json'],
    'User': '65534:65534',
    'Env': [f'SSL_CERT_FILE={BUNDLE}'],
    'ExposedPorts': {'9174/tcp': {}},
}
CLOSURE = [PYTHON, SCRIPT, CACERT, BASH]
FILES = [f'{PYTHON}/bin/python3', SCRIPT, BUNDLE]


def write_image(path, config, files, links=(), dirs=()):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode='w') as inner:
        for name in dirs:
            info = tarfile.TarInfo('.' if name == '/' else '.' + name)  # dockerTools names the root "."
            info.type = tarfile.DIRTYPE
            inner.addfile(info)
        for name in files:
            inner.addfile(tarfile.TarInfo('.' + name))
        for name, target, kind in links:
            info = tarfile.TarInfo('.' + name)
            info.type, info.linkname = kind, target
            inner.addfile(info)
    parts = [('manifest.json', json.dumps([{'Config': 'config.json', 'Layers': ['layer/layer.tar']}]).encode()),
             ('config.json', json.dumps({'config': config}).encode()),
             ('layer/layer.tar', layer.getvalue())]
    with tarfile.open(path, 'w:gz') as archive:
        for name, data in parts:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


def run(tmp_path, capsys, config=None, files=FILES, links=(), declared=None, dirs=()):
    image, declared_file, closure_file = tmp_path / 'image.tar.gz', tmp_path / 'config.json', tmp_path / 'closure'
    write_image(image, DECLARED if config is None else config, files, links, dirs)
    declared_file.write_text(json.dumps(DECLARED if declared is None else declared))
    closure_file.write_text('\n'.join(CLOSURE) + '\n')
    code = check.main([str(image), '--config', str(declared_file), '--closure', str(closure_file), '--dropped', BASH])
    return code, capsys.readouterr().out


def test_an_image_with_the_declared_config_and_the_closure_less_bash_passes(tmp_path, capsys):
    assert run(tmp_path, capsys) == (0, 'image check: OK: 1 layers, 3 members, 3 store paths\n')


def test_the_directories_above_the_store_are_allowed(tmp_path, capsys):
    """dockerTools writes the members ./, ./nix and ./nix/store."""
    code, out = run(tmp_path, capsys, dirs=['/', '/nix', '/nix/store'])
    assert (code, out) == (0, 'image check: OK: 1 layers, 6 members, 3 store paths\n')


@pytest.mark.parametrize('change, message', [
    ({'Cmd': ['--config', '/other.json']}, 'the config field Cmd is not the declared value'),
    ({'User': '0:0'}, 'the config field User is not the declared value'),
    ({'Env': [f'SSL_CERT_FILE={BUNDLE}', 'PATH=/bin']}, 'the config field Env is not the declared value'),
    ({'Healthcheck': {'Test': ['CMD-SHELL', 'true']}}, 'the config field Healthcheck is not the declared value'),
    ({'WorkingDir': '/tmp'}, 'the config field WorkingDir is not the declared value'),
    ({'Volumes': None}, 'the config field Volumes is not the declared value'),
])
def test_a_config_that_is_not_the_declared_config_fails(tmp_path, capsys, change, message):
    code, out = run(tmp_path, capsys, config={**DECLARED, **change})
    assert (code, out) == (1, f'image check: FAIL: {message}\n')


def test_a_config_that_lacks_a_declared_key_fails(tmp_path, capsys):
    config = {key: value for key, value in DECLARED.items() if key != 'ExposedPorts'}
    code, out = run(tmp_path, capsys, config=config)
    assert (code, out) == (1, 'image check: FAIL: the config field ExposedPorts is not the declared value\n')


@pytest.mark.parametrize('change, message', [
    ({'User': '0:0'}, 'the user is root'),
    ({'User': 'root'}, 'the user is root'),
    ({'Entrypoint': [f'{PYTHON}/bin/python3', '-B', SCRIPT]}, 'the entrypoint does not run Python with -I'),
    ({'Env': [f'SSL_CERT_FILE={BUNDLE}', 'PATH=/bin']}, 'the environment sets PATH'),
    ({'Env': []}, 'the environment names no CA bundle'),
    ({'Env': [f'SSL_CERT_FILE={BUNDLE}', 'NOVALUE']}, 'an environment item has no ='),
])
def test_a_declared_config_that_breaks_a_rule_fails(tmp_path, capsys, change, message):
    """The rules hold even when the flake declares the wrong value."""
    config = {**DECLARED, **change}
    code, out = run(tmp_path, capsys, config=config, declared=config)
    assert (code, out) == (1, f'image check: FAIL: {message}\n')


@pytest.mark.parametrize('extra, message', [
    (['/bin/sh'], 'a layer holds a member outside the store'),
    (['/usr/libexec/bash'], 'a layer holds a member outside the store'),
    (['/usr/lib/libextra.so'], 'a layer holds a member outside the store'),
    (['/nix'], 'a layer holds a member outside the store'),  # a regular file, not a directory
    ([f'{PYTHON}/../../../etc/x'], 'a layer holds a member outside the store'),
    ([f'{PYTHON}/bin/bash'], 'a bin or sbin directory holds a shell'),
    ([f'{BASH}/share/doc'], 'a layer holds a part of a dropped store path'),
    (['/nix/store/eeee-extra/lib/libextra.so'], 'the layers hold 4 store paths, not the 3 of the closure less the dropped paths'),
])
def test_a_layer_that_holds_more_than_the_closure_less_bash_fails(tmp_path, capsys, extra, message):
    code, out = run(tmp_path, capsys, files=FILES + extra)
    assert (code, out) == (1, f'image check: FAIL: {message}\n')


def test_links_within_the_store_paths_of_the_image_pass(tmp_path, capsys):
    links = [(f'{PYTHON}/bin/python', 'python3', tarfile.SYMTYPE),
             (f'{PYTHON}/share/exporter.py', SCRIPT, tarfile.SYMTYPE),
             (f'{PYTHON}/bin/python3-copy', FILES[0][1:], tarfile.LNKTYPE)]
    assert run(tmp_path, capsys, links=links) == (0, 'image check: OK: 1 layers, 6 members, 3 store paths\n')


@pytest.mark.parametrize('target', [f'{BASH}/bin/sh', '../../dddd-bash/bin/bash'])
def test_a_link_into_a_dropped_path_fails(tmp_path, capsys, target):
    code, out = run(tmp_path, capsys, links=[(f'{PYTHON}/bin/sh-link', target, tarfile.SYMTYPE)])
    assert (code, out) == (1, 'image check: FAIL: a layer holds a link into a dropped store path\n')


@pytest.mark.parametrize('name, target, kind', [
    (f'{PYTHON}/lib', '/etc', tarfile.SYMTYPE),
    (f'{PYTHON}/lib', '../../../etc', tarfile.SYMTYPE),
    (f'{PYTHON}/lib/other', '/nix/store/ffff-other/lib', tarfile.SYMTYPE),
    (f'{PYTHON}/lib/passwd', 'etc/passwd', tarfile.LNKTYPE),
])
def test_a_link_out_of_the_store_paths_of_the_image_fails(tmp_path, capsys, name, target, kind):
    code, out = run(tmp_path, capsys, links=[(name, target, kind)])
    assert (code, out) == (1, 'image check: FAIL: a link points out of the store paths in the layers\n')


def test_a_layer_that_lacks_a_store_path_of_the_closure_fails(tmp_path, capsys):
    code, out = run(tmp_path, capsys, files=[name for name in FILES if name != SCRIPT])
    assert (code, out) == (1, 'image check: FAIL: the layers hold 2 store paths, not the 3 of the closure less the dropped paths\n')


@pytest.mark.parametrize('missing', [f'{PYTHON}/bin/python3', BUNDLE])
def test_a_file_that_the_config_names_must_be_in_a_layer(tmp_path, capsys, missing):
    files = [name for name in FILES if name != missing] + [missing.rsplit('/', 1)[0] + '/other']
    code, out = run(tmp_path, capsys, files=files)
    assert (code, out) == (1, 'image check: FAIL: a file that the config names is not in a layer\n')
