"""Check the exporter container image that the flake builds.

usage: python3 -I -B image_check.py IMAGE --config CONFIG.json --closure PATHS --dropped R [--dropped R ...]

IMAGE is the docker archive from `dockerTools.buildLayeredImage`. CONFIG.json
is the image config that the flake declares. PATHS is the closure of the image
contents, one store path for each line. Each R is a store path that the flake
leaves out of the image, such as the bash that Python names for `subprocess`.

The check reads the image config and the member names of every layer. It
fails when:

- the config is not the declared config: a key differs, is missing, or is
  extra;
- the config breaks a rule:
  - the user is root;
  - the entrypoint does not run Python with -I;
  - the environment sets PATH;
  - the environment names no CA bundle in SSL_CERT_FILE;
- a layer holds a member outside the store, other than the directories /,
  /nix and /nix/store;
- a bin or sbin directory in a layer holds a shell;
- a layer holds a part of a dropped store path, or a link into one;
- a link points out of the store paths in the layers;
- the store paths in the layers are not the closure less the dropped paths;
- the interpreter, the script or the CA bundle that the config names is not
  in a layer.

It prints counts only.
"""
import argparse
import json
import posixpath
import sys
import tarfile

ROOTS = {'/', '/nix', '/nix/store'}
SHELLS = {'sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'mksh', 'csh', 'tcsh', 'fish', 'busybox', 'toybox'}
STORE = '/nix/store/'


class CheckError(Exception):
    pass


def read_image(path):
    """The image config, the layer count, and (name, link target or None, is a directory) for each member of each layer.

    Names and link targets are absolute and normalised. A relative symbolic
    link is resolved from the directory of its member.
    """
    members = []
    with tarfile.open(path, 'r:*') as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        if len(manifest) != 1:
            raise CheckError(f'the archive holds {len(manifest)} images, not 1')
        image_config = json.load(archive.extractfile(manifest[0]['Config']))
        layers = manifest[0]['Layers']
        for layer in layers:
            with tarfile.open(fileobj=archive.extractfile(layer), mode='r:*') as inner:
                for member in inner.getmembers():
                    name = posixpath.normpath('/' + member.name.lstrip('/'))
                    link = None
                    if member.issym():
                        link = posixpath.normpath(posixpath.join(posixpath.dirname(name), member.linkname))
                    elif member.islnk():
                        link = posixpath.normpath('/' + member.linkname.lstrip('/'))
                    members.append((name, link, member.isdir()))
    return image_config, len(layers), members


def check_config(actual, declared):
    """The container config of the image against the declared config. Returns the CA bundle path."""
    for key in sorted(set(declared) | set(actual)):
        if key not in actual or key not in declared or actual[key] != declared[key]:
            raise CheckError(f'the config field {key} is not the declared value')
    if str(actual.get('User', '')).split(':')[0] in ('', '0', 'root'):
        raise CheckError('the user is root')
    entrypoint = actual.get('Entrypoint') or []
    if len(entrypoint) < 3 or '-I' not in entrypoint[1:-1]:
        raise CheckError('the entrypoint does not run Python with -I')
    items = actual.get('Env') or []
    if any('=' not in item for item in items):
        raise CheckError('an environment item has no =')
    env = dict(item.split('=', 1) for item in items)
    if 'PATH' in env:
        raise CheckError('the environment sets PATH')
    if 'SSL_CERT_FILE' not in env:
        raise CheckError('the environment names no CA bundle')
    return env['SSL_CERT_FILE']


def under(path, root):
    return path == root or path.startswith(root.rstrip('/') + '/')


def store_path_of(name):
    return '/'.join(name.split('/')[:4]) if name.startswith(STORE) and name.count('/') >= 3 else None


def check_layers(members, closure, dropped, needed):
    present = {store_path_of(name) for name, _, _ in members} - {None}
    for name, link, is_dir in members:
        if not name.startswith(STORE) and not (name in ROOTS and is_dir):
            raise CheckError('a layer holds a member outside the store')
        if posixpath.basename(name) in SHELLS and posixpath.basename(posixpath.dirname(name)) in ('bin', 'sbin'):
            raise CheckError('a bin or sbin directory holds a shell')
        for path in dropped:
            if under(name, path):
                raise CheckError('a layer holds a part of a dropped store path')
            if link is not None and under(link, path):
                raise CheckError('a layer holds a link into a dropped store path')
        if link is not None and store_path_of(link) not in present:
            raise CheckError('a link points out of the store paths in the layers')
    if present != set(closure) - set(dropped):
        raise CheckError(f'the layers hold {len(present)} store paths, not the {len(set(closure) - set(dropped))} of the closure less the dropped paths')
    names = {name for name, _, _ in members}
    for path in needed:
        if path not in names:
            raise CheckError('a file that the config names is not in a layer')
    return present


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check the exporter container image.')
    parser.add_argument('image')
    parser.add_argument('--config', required=True, help='the declared image config (JSON)')
    parser.add_argument('--closure', required=True, help='the closure of the image contents, one store path for each line')
    parser.add_argument('--dropped', action='append', required=True, help='a store path that the image leaves out')
    args = parser.parse_args(argv)
    with open(args.config) as handle:
        declared = json.load(handle)
    with open(args.closure) as handle:
        closure = [line.strip() for line in handle if line.strip()]
    try:
        image_config, layer_count, members = read_image(args.image)
        actual = image_config.get('config') or {}
        ca_bundle = check_config(actual, declared)
        entrypoint = actual['Entrypoint']
        present = check_layers(members, closure, args.dropped, (entrypoint[0], entrypoint[-1], ca_bundle))
    except CheckError as exc:
        print(f'image check: FAIL: {exc}')
        return 1
    print(f'image check: OK: {layer_count} layers, {len(members)} members, {len(present)} store paths')
    return 0


if __name__ == '__main__':
    sys.exit(main())
