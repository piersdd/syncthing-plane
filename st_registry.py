#!/usr/bin/env python3
"""Maintain the canonical Syncthing registry.

Verbs: device add, device rekey, device retire, device set-address,
device set-site, folder add, folder join, folder promote, folder leave,
folder retire, ignore add and policy set. Each successful verb advances serial once.
Read-only commands: derive-intent, check and matrix.

ST_REGISTRY_SSH sets the command that reads a device ID, split with shlex.
The default is ssh -o BatchMode=yes. The CLI appends
<host> syncthing device-id, refuses a missing or empty first word before
exec, and expects one ID line (device-id-source). The ID must have valid
check characters (device-id-check-characters) and the spelling that
Syncthing stores (device-id-canonical).

Device add requires a new name (device-name-unique), and rekey requires an
existing device (unknown-device). Folder add refuses sendonly and duplicate
members (no-sendonly, member-resolves). Output lines are guarded against
control characters (control-character).

Registry refusals exit 1 and print one line to stderr in the form
`st-registry: refused: <message> [invariant: <name>]`.
"""
import argparse
import copy
import datetime
import json
import os
import re
import shlex
import subprocess
import sys

# Keep the read-only commands from creating a bytecode cache on first use.
if __name__ == '__main__':
    sys.dont_write_bytecode = True

import registry_model as model


def fetch_device_id(host, name):
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]*', host):
        raise model.RegistryError('device-id-source', f'invalid host {host}')
    try:
        command = shlex.split(os.environ.get('ST_REGISTRY_SSH', 'ssh -o BatchMode=yes'))
        if not command or not command[0]:
            raise model.RegistryError('device-id-source', 'ST_REGISTRY_SSH is set but holds no command')
        result = subprocess.run(command + [host, 'syncthing', 'device-id'], capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        raise model.RegistryError('device-id-source', f'ID source failed: {e}; stderr: {getattr(e, "stderr", "")!r}') from e
    lines = result.stdout.splitlines()
    if result.returncode or len(lines) != 1 or not lines[0]:
        raise model.RegistryError('device-id-source', f'ID source failed; stderr: {result.stderr!r}')
    try:
        return model.normalise_device_id(lines[0])
    except model.RegistryError as e:
        raise model.RegistryError(e.invariant, f'invalid ID for {name}') from e


def cmd_device_add(args, reg):
    if args.name in reg['devices']:
        raise model.RegistryError('device-name-unique', f'device {args.name} already exists')
    row = {
        'id': fetch_device_id(args.from_node, args.name),
        'class': args.device_class,
        'site': args.site,
        'managed': args.managed,
        'alwaysOn': args.always_on == 'true',
        'addresses': args.address,
    }
    if args.versioning is not None:
        row['versioning'] = args.versioning
    return model.device_add(reg, args.name, row)


def cmd_device_rekey(args, reg):
    if args.name not in reg['devices']:
        raise model.RegistryError('unknown-device', f'unknown device {args.name}')
    return model.device_rekey(reg, args.name, fetch_device_id(args.from_node, args.name), args.date)


def cmd_folder_add(args, reg):
    members = {}
    for spec in args.member:
        key, _, kind = spec.partition('=')
        if kind == 'sendonly':
            raise model.RegistryError('no-sendonly', 'no verb sets sendonly')
        if key in members:
            raise model.RegistryError('member-resolves', f'member {key} given twice')
        members[key] = kind
    row = {'path': args.path, 'members': members}
    if args.set is not None:
        row['set'] = args.set
    if args.min_copies is not None:
        row['minCopies'] = args.min_copies
    if args.offsite:
        row['offsite'] = True
    return model.folder_add(reg, args.fid, row)


def registry_date(value):
    try:
        if re.fullmatch(r'\d{4}-\d{2}-\d{2}', value):
            return datetime.date.fromisoformat(value).isoformat()
    except ValueError as e:
        raise argparse.ArgumentTypeError('expected a date in YYYY-MM-DD format') from e
    raise argparse.ArgumentTypeError('expected a date in YYYY-MM-DD format')


def guarded(text):
    if any(model.unprintable(line) for line in text.split('\n')):
        raise model.RegistryError('control-character', 'an output line holds a control character; refused')
    return text


def warn_base(message):
    if model.unprintable(message):
        message = json.dumps(message)
    print(f'st-registry: warning: base: {message}', file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(prog='st-registry', description=__doc__.splitlines()[0])
    parser.add_argument('--registry')
    sub = parser.add_subparsers(dest='command', required=True)
    devices = sub.add_parser('device').add_subparsers(required=True)
    device = devices.add_parser('add')
    device.add_argument('name')
    device.add_argument('--from-node', required=True)
    device.add_argument('--class', dest='device_class', required=True)
    device.add_argument('--site', required=True)
    device.add_argument('--managed', choices=['darwin', 'omarchy', 'truenas', 'manual'], required=True)
    device.add_argument('--always-on', choices=['true', 'false'], required=True)
    device.add_argument('--address', action='append', required=True)
    device.add_argument('--versioning', metavar='POLICY', help='a versioning policy name, or exempt; an always-on darwin or omarchy device needs one')
    device.set_defaults(func=cmd_device_add)

    today = datetime.date.today().isoformat()
    device = devices.add_parser('rekey')
    device.add_argument('name')
    device.add_argument('--from-node', required=True)
    device.add_argument('--date', type=registry_date, default=today)
    device.set_defaults(func=cmd_device_rekey)

    device = devices.add_parser('retire')
    device.add_argument('name')
    device.add_argument('--date', type=registry_date, default=today)
    device.set_defaults(func=lambda args, reg: model.device_retire(reg, args.name, args.date))

    device = devices.add_parser('set-address')
    device.add_argument('name')
    device.add_argument('--address', action='append', required=True)
    device.set_defaults(func=lambda args, reg: model.device_set_address(reg, args.name, args.address))

    device = devices.add_parser('set-site')
    device.add_argument('name')
    device.add_argument('site')
    device.set_defaults(func=lambda args, reg: model.device_set_site(reg, args.name, args.site))

    folders = sub.add_parser('folder').add_subparsers(required=True)
    folder = folders.add_parser('add')
    folder.add_argument('fid')
    folder.add_argument('--path', required=True)
    folder.add_argument('--member', action='append', required=True)
    folder.add_argument('--set')
    folder.add_argument('--min-copies', type=int)
    folder.add_argument('--offsite', action='store_true')
    folder.set_defaults(func=cmd_folder_add)

    folder = folders.add_parser('join')
    folder.add_argument('folder')
    folder.add_argument('device')
    folder.set_defaults(func=lambda args, reg: model.folder_join(reg, args.folder, args.device))

    folder = folders.add_parser('promote')
    folder.add_argument('fid')
    folder.add_argument('member')
    folder.set_defaults(func=lambda args, reg: model.folder_promote(reg, args.fid, args.member))

    folder = folders.add_parser('leave')
    folder.add_argument('fid')
    folder.add_argument('member')
    folder.set_defaults(func=lambda args, reg: model.folder_leave(reg, args.fid, args.member))

    folder = folders.add_parser('retire')
    folder.add_argument('fid')
    folder.set_defaults(func=lambda args, reg: model.folder_retire(reg, args.fid))

    ignore = sub.add_parser('ignore').add_subparsers(required=True).add_parser('add')
    ignore.add_argument('set_name', metavar='SET')
    ignore.add_argument('pattern')
    ignore.set_defaults(func=lambda args, reg: model.ignore_add(reg, args.set_name, args.pattern))

    policy = sub.add_parser('policy').add_subparsers(required=True).add_parser('set')
    policy.add_argument('kind', choices=['versioning'])
    policy.add_argument('target', choices=['device', 'folder'])
    policy.add_argument('name')
    policy.add_argument('value')
    policy.set_defaults(func=lambda args, reg: model.policy_set(reg, args.kind, args.target, args.name, args.value))

    derive = sub.add_parser('derive-intent')
    derive.add_argument('before')
    derive.add_argument('after')
    check = sub.add_parser('check')
    check.add_argument('base')
    check.add_argument('head')
    check.add_argument('--manual', action='store_true')
    check.add_argument('--repair-base', action='store_true')
    sub.add_parser('matrix')

    args = parser.parse_args(argv)
    if args.command in ('derive-intent', 'check'):
        if args.registry is not None:
            files = 'base and head' if args.command == 'check' else 'before and after'
            parser.error(f'--registry is not accepted by {args.command}; give the {files} files')
    elif args.registry is None:
        parser.error('--registry is required')
    try:
        if args.command == 'derive-intent':
            intent, cls = model.derive_intent(model.load(args.before), model.load(args.after, declared=True))
            print(guarded(f'class: {cls}\nintent: {intent}'))
            return 0
        if args.command == 'check' and args.repair_base:
            base, faults, schema_ok, checked = model.load_base(args.base)
            for fault in faults:
                warn_base(str(fault))
            if not faults:
                head = model.load(args.head, declared=True)
                intent, cls = model.check_change(base, head, manual=args.manual)
                sys.stdout.write(guarded(model.effect(base, head, intent, cls)))
                return 0
            head = model.load(args.head, declared=True)
            intent, cls = model.check_change_repair(base, head, schema_ok, checked, args.manual, warn_base)
            serial = base['serial'] if model.serial_readable(base) else 'unreadable'
            sys.stdout.write(guarded(f'class: {cls}      serial: {serial} -> {head["serial"]}\nintent: {intent}\neffect view: not available, the base has faults\n'))
            return 0
        if args.command == 'check':
            base, head = model.load(args.base), model.load(args.head, declared=True)
            intent, cls = model.check_change(base, head, manual=args.manual)
            sys.stdout.write(guarded(model.effect(base, head, intent, cls)))
            return 0
        if args.command == 'matrix':
            sys.stdout.write(guarded(model.matrix(model.load(args.registry))))
            return 0

        before = model.load(args.registry)
        after = copy.deepcopy(before)
        intent = args.func(args, after)
        after['serial'] = before['serial'] + 1
        model.check_change(before, after)
        text = guarded(model.effect(before, after, intent))
        model.write(args.registry, after)
        sys.stdout.write(text)
    except model.RegistryError as e:
        message = str(e)
        if model.unprintable(message):
            message = json.dumps(message)
        print(f'st-registry: refused: {message}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
