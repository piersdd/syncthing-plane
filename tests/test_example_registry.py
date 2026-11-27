"""The example registry stays valid, and the README quick start stays true.

Every path is inside the repository tree or under tmp_path.
"""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ST_REGISTRY = ROOT / 'st_registry.py'
EXAMPLE = ROOT / 'examples' / 'registry.json'
# The README shows this table. Change both together.
MATRIX = """\
| folder | alpha | beta | nas-a | nas-b | phone |
|---|---|---|---|---|---|
| documents | sendreceive | sendreceive | sendreceive | sendreceive | - |
| music | receiveonly | - | sendreceive | sendreceive | - |
| notes | sendreceive | sendreceive | - | receiveencrypted | - |
| photos | sendreceive | - | sendreceive | sendreceive | sendreceive |
"""


@pytest.fixture
def model(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    import registry_model
    return registry_model


def cli(*args):
    return subprocess.run([sys.executable, '-B', str(ST_REGISTRY), *map(str, args)], capture_output=True, text=True)


def test_example_registry_loads_declared_and_prints_its_matrix(model):
    reg = model.load(EXAMPLE, declared=True)
    result = cli('--registry', EXAMPLE, 'matrix')
    assert (result.returncode, result.stderr) == (0, '')
    assert result.stdout == model.matrix(reg) == MATRIX


def test_readme_quick_start_runs_on_the_example(tmp_path):
    base, head = tmp_path / 'base.json', tmp_path / 'registry.json'
    shutil.copyfile(EXAMPLE, base)
    shutil.copyfile(EXAMPLE, head)
    verb = cli('--registry', head, 'folder', 'join', 'music', 'beta')
    assert verb.returncode == 0, verb.stderr
    assert verb.stdout.splitlines()[:2] == ['class: R0      serial: 7 -> 8', 'intent: folder join music beta']
    check = cli('check', base, head)
    assert (check.returncode, check.stdout) == (0, verb.stdout)
    derive = cli('derive-intent', base, head)
    assert (derive.returncode, derive.stdout) == (0, 'class: R0\nintent: folder join music beta\n')
    refused = cli('--registry', head, 'folder', 'leave', 'documents', '@nas')
    assert refused.returncode == 1
    assert refused.stderr.endswith('[invariant: sendreceive-step]\n')
