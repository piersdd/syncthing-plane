"""The exporter examples: the compose file (placement 1) and the Kubernetes manifests (placement 2).

The tests read the files as data and run no container. docker-compose and
kubectl-validate check the files against their schemas, offline. The flake
check sets ST_REQUIRE_SYNCTHING=1, so a missing tool fails there; elsewhere
it skips.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / 'examples' / 'exporter'
COMPOSE = EXAMPLES / 'compose.yaml'
COMPOSE_CONFIG = EXAMPLES / 'exporter.json'
KUBERNETES = EXAMPLES / 'kubernetes'
KUBERNETES_VERSION = '1.33'
PORT = 9174
TARGET_PORT = 8384
USER = 10001  # not 65534, the user of the image
LABELS = {'app.kubernetes.io/name': 'syncthing-plane-exporter'}


def require(what, found):
    if not found:
        if os.environ.get('ST_REQUIRE_SYNCTHING') == '1':
            pytest.fail(f'{what} is required')
        pytest.skip(f'{what} is not available')
    return found


def yaml_module():
    try:
        import yaml as module
    except ImportError:
        module = None
    return require('PyYAML', module)


def load_exporter():
    spec = importlib.util.spec_from_file_location('syncthing_exporter', ROOT / 'exporter' / 'syncthing_exporter.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def image_config_path():
    """The configuration path that the image passes by default (flake.nix)."""
    found = re.findall(r'Cmd = \[ "--config" "([^"]+)" \];', (ROOT / 'flake.nix').read_text())
    assert len(found) == 1
    return found[0]


def arg_after(args, flag):
    assert args.count(flag) == 1, flag
    return args[args.index(flag) + 1]


# --- placement 1: compose ----------------------------------------------------

def compose_service():
    services = yaml_module().safe_load(COMPOSE.read_text())['services']
    assert list(services) == ['exporter']
    return services['exporter']


def test_compose_uses_the_host_network_and_no_privilege():
    service = compose_service()
    assert service['image'] == 'syncthing-plane-exporter:latest'
    assert service['pull_policy'] == 'never'
    assert service['network_mode'] == 'host'
    assert 'ports' not in service  # the host network publishes nothing
    assert service['read_only'] is True
    assert service['cap_drop'] == ['ALL']
    assert 'no-new-privileges:true' in service['security_opt']
    for key in ('privileged', 'cap_add', 'pid', 'ipc', 'devices'):
        assert key not in service
    assert service['user'] == f'{USER}:{USER}'


def test_compose_mounts_the_configuration_at_the_path_that_it_names():
    service = compose_service()
    path = arg_after(service['command'], '--config')
    assert path == image_config_path()
    assert service['volumes'] == [f'./exporter.json:{path}:ro']
    assert service['env_file'] == 'exporter.env'
    assert arg_after(service['command'], '--listen-address') == '127.0.0.1'
    assert arg_after(service['command'], '--port') == str(PORT)


def test_compose_configuration_reads_the_node_on_loopback():
    exporter = load_exporter()
    config = exporter.validate_config(json.loads(COMPOSE_CONFIG.read_text()))
    assert config['targets']
    for target in config['targets']:
        assert target['url'].startswith('http://127.0.0.1:')


def test_compose_file_passes_docker_compose_config(tmp_path):
    binary = require('docker-compose', shutil.which('docker-compose'))
    shutil.copy(COMPOSE, tmp_path / 'compose.yaml')
    shutil.copy(COMPOSE_CONFIG, tmp_path / 'exporter.json')
    (tmp_path / 'exporter.env').write_text('ST_KEY_NAS_A=not-a-key\n')
    env = {**os.environ, 'HOME': str(tmp_path), 'DOCKER_CONFIG': str(tmp_path / '.docker')}
    result = subprocess.run([binary, '-f', str(tmp_path / 'compose.yaml'), 'config', '--quiet'],
                            capture_output=True, text=True, env=env, timeout=60)
    assert (result.returncode, result.stderr) == (0, '')


# --- placement 2: Kubernetes -------------------------------------------------

def manifests():
    loader = yaml_module()
    documents = []
    for path in sorted(KUBERNETES.glob('*.yaml')):
        documents.extend(doc for doc in loader.safe_load_all(path.read_text()) if doc)
    return documents


def one(kind):
    found = [doc for doc in manifests() if doc['kind'] == kind]
    assert len(found) == 1, kind
    return found[0]


def test_kubernetes_holds_one_of_each_kind_and_no_secret():
    kinds = sorted(doc['kind'] for doc in manifests())
    assert kinds == ['ConfigMap', 'Deployment', 'Namespace', 'NetworkPolicy', 'Service']


def test_kubernetes_namespace_comes_first_so_one_apply_of_the_directory_works():
    first = sorted(KUBERNETES.glob('*.yaml'))[0]
    assert [doc['kind'] for doc in yaml_module().safe_load_all(first.read_text()) if doc] == ['Namespace']


def test_kubernetes_namespace_enforces_the_restricted_standard():
    namespace = one('Namespace')
    assert namespace['metadata']['labels']['pod-security.kubernetes.io/enforce'] == 'restricted'
    for doc in manifests():
        if doc['kind'] != 'Namespace':
            assert doc['metadata']['namespace'] == namespace['metadata']['name']


def test_kubernetes_configuration_is_valid_and_each_key_comes_from_the_secret():
    exporter = load_exporter()
    config = exporter.validate_config(json.loads(one('ConfigMap')['data']['exporter.json']))
    assert len(config['targets']) >= 2  # one exporter, many nodes
    container = one('Deployment')['spec']['template']['spec']['containers'][0]
    assert container['envFrom'] == [{'secretRef': {'name': 'syncthing-plane-exporter'}}]
    assert 'env' not in container


def test_kubernetes_pod_runs_without_privilege():
    pod = one('Deployment')['spec']['template']['spec']
    assert pod['automountServiceAccountToken'] is False
    assert pod['securityContext'] == {
        'runAsNonRoot': True, 'runAsUser': USER, 'runAsGroup': USER, 'seccompProfile': {'type': 'RuntimeDefault'},
    }
    for key in ('hostNetwork', 'hostPID', 'hostIPC'):
        assert key not in pod
    [container] = pod['containers']
    assert container['securityContext'] == {
        'allowPrivilegeEscalation': False, 'readOnlyRootFilesystem': True, 'capabilities': {'drop': ['ALL']},
    }
    assert container['imagePullPolicy'] == 'Never'


def test_kubernetes_pod_reads_the_configuration_at_the_path_that_it_names():
    deployment = one('Deployment')
    pod = deployment['spec']['template']['spec']
    [container] = pod['containers']
    path = arg_after(container['args'], '--config')
    assert path == image_config_path()
    [mount] = container['volumeMounts']
    assert (mount['mountPath'], mount['readOnly']) == (os.path.dirname(path), True)
    [volume] = pod['volumes']
    assert volume == {'name': mount['name'], 'configMap': {'name': one('ConfigMap')['metadata']['name']}}
    assert os.path.basename(path) in one('ConfigMap')['data']
    assert arg_after(container['args'], '--listen-address') == '0.0.0.0'
    assert arg_after(container['args'], '--port') == str(PORT)
    assert container['ports'] == [{'name': 'metrics', 'containerPort': PORT}]


def test_kubernetes_service_and_policy_select_the_pod():
    deployment = one('Deployment')
    labels = deployment['spec']['template']['metadata']['labels']
    assert deployment['spec']['selector']['matchLabels'] == LABELS == labels
    service = one('Service')
    assert service['spec']['selector'] == LABELS
    assert service['spec']['ports'] == [{'name': 'metrics', 'port': PORT, 'targetPort': 'metrics'}]
    assert one('NetworkPolicy')['spec']['podSelector'] == {'matchLabels': LABELS}


def test_kubernetes_policy_admits_the_scraper_and_reaches_dns_and_the_targets_only():
    spec = one('NetworkPolicy')['spec']
    assert spec['policyTypes'] == ['Ingress', 'Egress']
    [ingress] = spec['ingress']
    assert ingress['ports'] == [{'protocol': 'TCP', 'port': PORT}]
    [source] = ingress['from']
    assert set(source) == {'namespaceSelector', 'podSelector'}  # one peer: both selectors must match
    dns, targets = spec['egress']
    assert sorted((p['protocol'], p['port']) for p in dns['ports']) == [('TCP', 53), ('UDP', 53)]
    [dns_peer] = dns['to']
    assert set(dns_peer) == {'namespaceSelector', 'podSelector'}
    [block] = targets['to']
    assert list(block) == ['ipBlock'] and block['ipBlock']['cidr'] == '192.0.2.0/24'
    assert targets['ports'] == [{'protocol': 'TCP', 'port': TARGET_PORT}]
    for rule in spec['ingress'] + spec['egress']:
        assert rule.get('from', rule.get('to')) and rule.get('ports')  # no rule admits every peer or port


def test_kubernetes_manifests_pass_kubectl_validate(tmp_path):
    binary = require('kubectl-validate', shutil.which('kubectl-validate'))
    env = {**os.environ, 'HOME': str(tmp_path), 'KUBECONFIG': str(tmp_path / 'none')}
    result = subprocess.run([binary, str(KUBERNETES), '--version', KUBERNETES_VERSION],
                            capture_output=True, text=True, env=env, timeout=120)
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-2000:]
