"""Check the exporter container image that the flake builds.

usage: python3 -I -B image_check.py IMAGE --python P --script S --cacert C --removed R [--removed R ...]

IMAGE is the docker archive from `dockerTools.buildLayeredImage` (gzip). P, S and
C are the store paths that the image config names. Each R is a store path that
the layering pipeline drops from the image, such as the bash that Python names
for `subprocess`.

The check reads the image config and the member names of every layer. It
fails when:

- the config is not the one that the flake declares: the entrypoint, the
  arguments, a user that is not root, no PATH, the CA bundle, the port;
- a layer holds a shell, or any part of a dropped store path;
- a layer holds a symbolic link into a dropped store path;
- the interpreter, the script or the CA bundle is not in a layer.

It prints counts only.
"""
import argparse
import json
import posixpath
import sys
import tarfile

SHELLS = {'sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'mksh', 'csh', 'tcsh', 'fish', 'busybox', 'toybox'}
EXPECTED_CMD = ['--config', '/etc/syncthing-plane/exporter.json']
EXPECTED_USER = '65534:65534'
EXPECTED_PORT = '9174/tcp'


def fail(message):
    print(f'image check: FAIL: {message}')
    sys.exit(1)


def read_image(path):
    """The image config, and (name, link target or None) for each member of each layer."""
    members = []
    with tarfile.open(path, 'r:*') as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        if len(manifest) != 1:
            fail(f'the archive holds {len(manifest)} images, not 1')
        config = json.load(archive.extractfile(manifest[0]['Config']))
        layers = manifest[0]['Layers']
        for layer in layers:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r:*') as inner:
                for member in inner.getmembers():
                    link = member.linkname if (member.issym() or member.islnk()) else None
                    name = member.name[2:] if member.name.startswith('./') else member.name
                    members.append(('/' + name.lstrip('/'), link))
    return config, len(layers), members


def check_config(config, args):
    c = config.get('config') or {}
    if c.get('Entrypoint') != [args.python, '-I', '-B', args.script]:
        fail('the entrypoint is not the interpreter with -I -B and the exporter script')
    if c.get('Cmd') != EXPECTED_CMD:
        fail('the arguments are not the default configuration path')
    if c.get('User') != EXPECTED_USER:
        fail('the user is not 65534:65534')
    env = c.get('Env') or []
    if any(item.split('=', 1)[0] == 'PATH' for item in env):
        fail('the environment sets PATH')
    if f'SSL_CERT_FILE={args.cacert}' not in env:
        fail('the environment does not name the CA bundle')
    if list((c.get('ExposedPorts') or {})) != [EXPECTED_PORT]:
        fail('the exposed ports are not 9174/tcp only')


def under(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def check_layers(members, args):
    names = {name for name, _ in members}
    for name, link in members:
        if posixpath.basename(name) in SHELLS and posixpath.basename(posixpath.dirname(name)) in ('bin', 'sbin'):
            fail('a layer holds a shell')
        for removed in args.removed:
            if under(name, removed):
                fail('a layer holds a part of a dropped store path')
            if link is not None and removed in link:
                fail('a layer holds a link into a dropped store path')
    for needed in (args.python, args.script, args.cacert):
        if needed not in names:
            fail('a file that the config names is not in a layer')


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check the exporter container image.')
    parser.add_argument('image')
    parser.add_argument('--python', required=True)
    parser.add_argument('--script', required=True)
    parser.add_argument('--cacert', required=True)
    parser.add_argument('--removed', action='append', required=True)
    args = parser.parse_args(argv)
    config, layer_count, members = read_image(args.image)
    check_config(config, args)
    check_layers(members, args)
    store_paths = {'/'.join(name.split('/')[:4]) for name, _ in members if name.startswith('/nix/store/')}
    print(f'image check: OK: {layer_count} layers, {len(members)} members, {len(store_paths)} store paths')
    return 0


if __name__ == '__main__':
    sys.exit(main())
