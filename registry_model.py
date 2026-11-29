"""Shared Syncthing registry validation, views and canonical persistence.

Loading checks the schema, walks keys and strings, checks canonical JSON,
then checks registry invariants (schema, utf-8, control-character,
canonical-form). Registry file read failures report registry-readable
errors. Atomic replacement reports registry-writable errors.

Device IDs have valid check characters, are in the spelling that Syncthing
stores, and are unique (device-id-check-characters, device-id-canonical,
device-id-unique). Retired entries stay retired
(retired-id-returns), and departing device IDs need a retirement entry
(device-id-retired). Members and named policies resolve (member-resolves,
versioning-resolves, ignores-resolves). The versioning value exempt belongs
to a device row only (exempt-device-only). An always-on darwin or omarchy
device names a policy or exempt (versioning-declared). Folder paths avoid case collisions
and nesting (path-case-collision, path-not-nested). Sendreceive copies and
offsite placement must meet the replication floor (replication-floor).

A change advances serial once (serial-step), keeps folder paths and retires
vanished folder IDs (folder-immutable), and drops at most one sendreceive
copy per folder (sendreceive-step). Automatic intent must match a known
verb (one-intent).

Verbs refuse duplicate devices, folders, members and ignore entries
(device-name-unique, folder-exists, already-member, already-present).
They require existing devices, folders, sets, members, ignore sets and
policies where applicable (unknown-device, unknown-folder, unknown-set,
not-a-member, unknown-ignore-set, unknown-policy). Folder creation refuses
attempts to set sendonly (no-sendonly). Promotion requires receiveonly
(not-receiveonly). Rekeying, setting addresses, setting a site and setting
a policy refuse a repeated value (no-change).
"""
import copy
import json
import math
import os
import posixpath
import re
import stat
import tempfile
import unicodedata
import warnings
from itertools import combinations
from pathlib import Path


DEFAULT_MIN_COPIES = 2
# The site of a roaming device. The off-site floor does not count it as a site.
MOBILE_SITE = 'mobile'
# A device row's versioning value: the device carries no Syncthing versioning for any folder.
EXEMPT = 'exempt'
# The hosts this tool configures and that have no snapshot coverage by default.
VERSIONING_DECLARED_MANAGED = ('darwin', 'omarchy')
# Shared by registry validation and CLI output guards.
CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f\u200b-\u200d\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]')


class RegistryError(Exception):
    def __init__(self, invariant, message):
        super().__init__(f"{message} [invariant: {invariant}]")
        self.invariant = invariant


# Syncthing lib/protocol/luhn.go: luhn32 and luhnBase32. "Doesn't follow
# the actual Luhn algorithm": https://forum.syncthing.net/t/v0-9-0-new-node-id-format/478/6
# lib/protocol/deviceid.go: luhnify, unluhnify, chunkify, untypeoify,
# UnmarshalText; https://docs.syncthing.net/dev/device-ids.html
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def luhn32(s):
    total = sum((a // 32 + a % 32) for i, c in enumerate(s)
                for a in [(1 + i % 2) * ALPHABET.index(c)])
    return ALPHABET[(32 - total % 32) % 32]


def device_id_ok(dashed):
    raw = dashed.replace('-', '')
    return (len(raw) == 56 and all(c in ALPHABET for c in raw)
            and all(luhn32(raw[i:i+13]) == raw[i+13] for i in range(0, 56, 14)))


def device_id_canonical(dashed):
    """True when the unused bits of a device ID are zero.

    A device ID is 32 bytes: 256 bits. Its 52 data characters hold 260 bits, so
    the last data character carries 4 unused bits. Syncthing drops them when it
    reads an ID and writes the ID back in another spelling. A registry that
    holds the first spelling never matches the daemon.
    """
    return ALPHABET.index(dashed.replace('-', '')[54]) % 16 == 0


def normalise_device_id(raw):
    raw = raw.strip('=').upper().translate(str.maketrans({'0': 'O', '1': 'I', '8': 'B', '-': None, ' ': None}))
    if not device_id_ok(raw):
        raise RegistryError('device-id-check-characters', 'invalid device ID')
    if not device_id_canonical(raw):
        raise RegistryError('device-id-canonical', 'device ID is not in the spelling that Syncthing stores')
    return '-'.join(raw[i:i+7] for i in range(0, 56, 7))


def unprintable(text):
    """True when text holds a character of CONTROL or a lone surrogate."""
    if CONTROL.search(text):
        return True
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        return True
    return False


def shown_pointer(pointer):
    return json.dumps(pointer) if unprintable(pointer) else pointer


def check_strings(reg):
    """Refuse the first key or string in document order with a control or surrogate."""
    stack = [('', reg, 'value')]
    while stack:
        pointer, value, what = stack.pop()
        if isinstance(value, str):
            _check_string(pointer, value, what)
        elif isinstance(value, (dict, list)):
            items = value.items() if isinstance(value, dict) else enumerate(value)
            children = []
            for key, child in items:
                path = pointer + '/' + str(key).replace('~', '~0').replace('/', '~1')
                if isinstance(key, str):
                    children.append((path, key, 'key'))
                children.append((path, child, 'value'))
            stack.extend(reversed(children))


def _check_string(pointer, text, what):
    try:
        text.encode('utf-8')
    except UnicodeEncodeError:
        raise RegistryError('utf-8', f'{json.dumps(pointer)}: {what} is not valid UTF-8') from None
    if CONTROL.search(text):
        raise RegistryError('control-character', f'{json.dumps(pointer)}: {what} holds a control character')


SCHEMA_KEYWORDS = {'$schema', '$id', 'title', 'description', '$defs', '$ref', 'type', 'const', 'enum', 'required', 'properties', 'patternProperties', 'additionalProperties', 'items', 'minItems', 'uniqueItems', 'minimum', 'pattern'}
SCHEMA_TYPES = {'object': lambda v: isinstance(v, dict), 'array': lambda v: isinstance(v, list), 'string': lambda v: isinstance(v, str), 'integer': lambda v: isinstance(v, int) and not isinstance(v, bool), 'number': lambda v: isinstance(v, (int, float)) and not isinstance(v, bool), 'boolean': lambda v: isinstance(v, bool), 'null': lambda v: v is None}
# A $ref chain costs one validate() frame per link at each of MAX_DEPTH instance levels.
MAX_REF_CHAIN = 8


def validate_schema(instance, schema):
    """Validate instance against a schema that audit_schema() has passed."""
    types = SCHEMA_TYPES
    def validate(value, rule, pointer):
        def fail(keyword):
            raise RegistryError('schema', f'{shown_pointer(pointer or "/")}: {keyword}')
        if '$ref' in rule:
            validate(value, schema['$defs'][rule['$ref'][8:]], pointer)
        if 'type' in rule:
            names = rule['type'] if isinstance(rule['type'], list) else [rule['type']]
            if not any(types[n](value) for n in names): fail('type')
        if 'const' in rule and (value != rule['const'] or type(value) is not type(rule['const'])): fail('const')
        if 'enum' in rule and not any(value == x and type(value) is type(x) for x in rule['enum']): fail('enum')
        if isinstance(value, dict):
            if any(k not in value for k in rule.get('required', [])): fail('required')
            for k, v in value.items():
                child = pointer + '/' + k.replace('~', '~0').replace('/', '~1')
                matched = False
                if k in rule.get('properties', {}):
                    matched = True
                    validate(v, rule['properties'][k], child)
                for pattern, sub in rule.get('patternProperties', {}).items():
                    if re.fullmatch(pattern, k):
                        matched = True
                        validate(v, sub, child)
                if not matched:
                    extra = rule.get('additionalProperties', True)
                    if extra is False: raise RegistryError('schema', f'{shown_pointer(child)}: additionalProperties')
                    if isinstance(extra, dict): validate(v, extra, child)
        if isinstance(value, list):
            if len(value) < rule.get('minItems', 0): fail('minItems')
            if rule.get('uniqueItems') and any(v in value[:i] for i, v in enumerate(value)): fail('uniqueItems')
            if 'items' in rule:
                for i, v in enumerate(value): validate(v, rule['items'], pointer + '/' + str(i))
        if isinstance(value, (int, float)) and not isinstance(value, bool) and 'minimum' in rule and value < rule['minimum']: fail('minimum')
        if isinstance(value, str) and 'pattern' in rule and not re.fullmatch(rule['pattern'], value): fail('pattern')
    validate(instance, schema, '')


def audit_schema(schema):
    """Check all schema branches, including branches that no instance uses.
    After this, validate_schema() raises only for a fault of the instance."""
    def regex(v):
        # Group nesting is at most the count of "(", so re.compile stays inside the stack.
        if not isinstance(v, str) or v.count('(') > MAX_DEPTH: return False
        try:
            # A pattern that compiles with a warning is ambiguous, and the warning would reach stderr.
            with warnings.catch_warnings():
                warnings.simplefilter('error')
                re.compile(v)
        except (re.error, OverflowError, Warning):
            return False
        return True
    values = {
        'type': lambda v: v != [] and all(isinstance(n, str) and n in SCHEMA_TYPES for n in (v if isinstance(v, list) else [v])),
        'enum': lambda v: isinstance(v, list),
        'required': lambda v: isinstance(v, list) and all(isinstance(k, str) for k in v),
        'pattern': regex,
        'patternProperties': lambda v: all(regex(k) for k in v),
        'minimum': lambda v: SCHEMA_TYPES['number'](v) and math.isfinite(v),
        'minItems': lambda v: SCHEMA_TYPES['integer'](v) and v >= 0,
        'uniqueItems': SCHEMA_TYPES['boolean'],
    }
    def audit(rule):
        def unsupported_shape():
            raise RegistryError('schema', 'registry.schema.json: unsupported schema shape')
        if not isinstance(rule, dict): unsupported_shape()
        unknown = set(rule) - SCHEMA_KEYWORDS
        if unknown:
            raise RegistryError('schema', f'registry.schema.json: unsupported schema keyword {json.dumps(sorted(unknown)[0])}')
        # The $ref check below reads the root $defs, so the shapes are checked first.
        for key in ('$defs', 'properties', 'patternProperties'):
            if not isinstance(rule.get(key, {}), dict): unsupported_shape()
        if '$ref' in rule:
            ref = rule['$ref']
            if (not isinstance(ref, str) or not ref.startswith('#/$defs/')
                    or not ref[8:] or '/' in ref[8:] or ref[8:] not in schema.get('$defs', {})):
                raise RegistryError('schema', f'registry.schema.json: unsupported reference {json.dumps(ref)}')
        for key, ok in values.items():
            if key in rule and not ok(rule[key]):
                raise RegistryError('schema', f'registry.schema.json: unsupported value for {json.dumps(key)}')
        for key in ('$defs', 'properties', 'patternProperties'):
            for child in rule.get(key, {}).values(): audit(child)
        if 'items' in rule: audit(rule['items'])
        if not isinstance(rule.get('additionalProperties', True), bool): audit(rule['additionalProperties'])
    audit(schema)
    # validate() follows a $ref with the same value, so a chain of definitions must end.
    defs = schema.get('$defs', {})
    for start in defs:
        name, seen = start, set()
        while '$ref' in defs[name]:
            if name in seen:
                raise RegistryError('schema', f'registry.schema.json: reference cycle at {json.dumps("#/$defs/" + name)}')
            if len(seen) == MAX_REF_CHAIN:
                raise RegistryError('schema', f'registry.schema.json: reference chain is too long at {json.dumps("#/$defs/" + start)}')
            seen.add(name)
            name = defs[name]['$ref'][8:]


def canonical(reg):
    return json.dumps(reg, indent=2, sort_keys=True, ensure_ascii=False) + '\n'


def load_schema():
    """The bundled schema, decoded, depth-checked and audited. Each fault of
    the schema file raises here, before any instance is validated."""
    try:
        # Unique keys and no NaN or Infinity: either would replace or turn off a rule without a refusal.
        schema = _loads_unique(Path(__file__).with_name('registry.schema.json').read_text())
        _check_depth(schema)
    except (RecursionError, RegistryError):
        raise RegistryError('schema', 'registry.schema.json: JSON is nested too deeply') from None
    except (OSError, ValueError) as e:
        raise RegistryError('schema', f'registry.schema.json: cannot load ({type(e).__name__})') from None
    audit_schema(schema)
    return schema


def _schema_fault(reg):
    """The one place load() and both check paths load the schema. A fault of
    the schema file raises. A fault of reg against the schema is returned."""
    schema = load_schema()
    try:
        validate_schema(reg, schema)
    except RegistryError as e:
        return e
    return None


def _validated(reg, data=None, declared=True):
    fault = _schema_fault(reg)
    if fault: raise fault
    check_strings(reg)
    if data is not None and data != canonical(reg).encode('utf-8'):
        raise RegistryError('canonical-form', 'registry is not canonical')
    check(reg, declared)


MAX_DEPTH = 64


def _check_depth(value):
    """Refuse JSON nested deeper than MAX_DEPTH. The top-level value is depth 1."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, (dict, list)):
            if depth > MAX_DEPTH:
                raise RegistryError('schema', '/: JSON is nested too deeply')
            stack.extend((child, depth + 1) for child in (node.values() if isinstance(node, dict) else node))


def _loads_unique(data):
    """json.loads that refuses a duplicate key and the constants NaN, Infinity and -Infinity."""
    def unique_object(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f'duplicate JSON key {json.dumps(key)}')
            obj[key] = value
        return obj

    def invalid_constant(value):
        raise ValueError(f'invalid JSON constant {value}')

    return json.loads(data, object_pairs_hook=unique_object, parse_constant=invalid_constant)


def read_unique_json(path):
    """Decode a producer file with unique keys and bounded nesting."""
    data = Path(path).read_bytes()
    try:
        obj = _loads_unique(data)
        _check_depth(obj)
    except (RecursionError, RegistryError):
        raise ValueError('JSON is nested too deeply') from None
    return obj


def _read(path):
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        raise RegistryError('registry-readable', f'cannot read registry file {json.dumps(str(path))} ({type(e).__name__})') from None
    return data, _decode(data)


def _decode(data):
    try:
        reg = json.loads(data)
    except RecursionError:
        raise RegistryError('schema', '/: JSON is nested too deeply') from None
    except (ValueError, UnicodeDecodeError) as e:
        raise RegistryError('schema', f'/: JSON {e}') from e
    _check_depth(reg)
    return reg


def load(path, declared=False):
    """Read and validate a registry. declared=True also runs
    versioning-declared, the one rule that binds the result of a change and
    not its base: a registry written before the rule stays readable, and
    the next change must declare."""
    data, reg = _read(path)
    _validated(reg, data, declared)
    return reg


def loads(data, declared=False):
    """load() for the bytes of a registry that the caller has read, for
    example the blob of one commit. The same checks run."""
    reg = _decode(data)
    _validated(reg, data, declared)
    return reg


def load_base(path):
    """load() for check --repair-base. A read or JSON fault still raises.
    A schema, string, canonical-form or invariant fault is collected (the
    first fault of each stage). check() runs only on a schema-valid base.
    The last value is True only when check() ran and passed."""
    data, reg = _read(path)
    faults = []
    def collect(fn, *a):
        try:
            fn(*a)
        except RegistryError as e:
            faults.append(e)
            return False
        return True
    fault = _schema_fault(reg)
    schema_ok = fault is None
    if fault: faults.append(fault)
    collect(check_strings, reg)
    try:
        same = data == canonical(reg).encode('utf-8')
    except UnicodeEncodeError:
        same = False
    if not same:
        faults.append(RegistryError('canonical-form', 'registry is not canonical'))
    return reg, faults, schema_ok, schema_ok and collect(check, reg, False)


def serial_readable(reg):
    return isinstance(reg, dict) and isinstance(reg.get('serial'), int) and not isinstance(reg.get('serial'), bool)


def normalise_path(path):
    return posixpath.normpath(path).strip('/')


def path_key(path):
    """The comparison form of a folder path: NFC, then case fold. Never stored."""
    return unicodedata.normalize('NFC', normalise_path(path)).casefold()


def caseless_key(path):
    """Canonical caseless form of a folder path (Unicode D145): NFD(casefold(NFD(x))). Never stored.

    It also matches some pairs that path_key keeps apart, for example U+1E9B U+0323 and U+1E69.
    Both keys use the Unicode data of the Python that runs them, so a newer Python can match more pairs.
    """
    return unicodedata.normalize('NFD', unicodedata.normalize('NFD', normalise_path(path)).casefold())


def _check_names(reg):
    for kind, table, invariant in (('versioning', 'versioningPolicies', 'versioning-resolves'), ('ignores', 'ignoreSets', 'ignores-resolves')):
        rows = [('defaults', reg['defaults'])] + [(f'device {json.dumps(n)}', r) for n, r in sorted(reg['devices'].items())] + [(f'folder {json.dumps(f)}', r) for f, r in sorted(reg['folders'].items())]
        for where, row in rows:
            value = row.get(kind)
            if kind == 'versioning' and value == EXEMPT:
                if where.startswith('device '): continue
                raise RegistryError('exempt-device-only', f'{where} uses versioning {json.dumps(EXEMPT)}; only a device row can be exempt')
            if value is not None and value != 'none' and value not in reg[table]:
                raise RegistryError(invariant, f'{where} names unknown {kind} {json.dumps(value)}')


def resolve_members(reg, folder_id):
    result = {}
    for member, kind in reg['folders'][folder_id]['members'].items():
        if member.startswith('@'):
            if member[1:] not in reg['groups']:
                raise RegistryError('member-resolves', f'unknown group {member}')
            devices = reg['groups'][member[1:]]
        else:
            devices = [member]
        for device in devices:
            if device not in reg['devices']:
                raise RegistryError('member-resolves', f'unknown device {device}')
            if device in result and result[device] != kind:
                raise RegistryError('member-resolves', f'{device} has conflicting types in {folder_id}')
            result[device] = kind
    return result


def _folder_members(reg, fid):
    return resolve_members(reg, fid) if fid in reg['folders'] else {}


def _sendreceive_count(members):
    return list(members.values()).count('sendreceive')


def check(reg, declared=True):
    ids = {}
    for name, row in reg['devices'].items():
        if not device_id_ok(row['id']): raise RegistryError('device-id-check-characters', f'invalid ID for {name}')
        if not device_id_canonical(row['id']): raise RegistryError('device-id-canonical', f'ID for {name} is not in the spelling that Syncthing stores')
        if row['id'] in ids: raise RegistryError('device-id-unique', f'{name} and {ids[row["id"]]} share an ID')
        ids[row['id']] = name
    retired_ids = {entry['id'] for entry in reg['retired']['devices']}
    for device_id, name in ids.items():
        if device_id in retired_ids:
            raise RegistryError('retired-id-returns', f'{name} uses retired ID {device_id}')
    retired_folders = set(reg['retired']['folders'])
    for fid in sorted(reg['folders']):
        if fid in retired_folders:
            raise RegistryError('retired-id-returns', f'folder {fid} is retired')
    for group, members in reg['groups'].items():
        for member in members:
            if member not in reg['devices']: raise RegistryError('member-resolves', f'{group} names unknown device {member}')
    resolved = {fid: resolve_members(reg, fid) for fid in reg['folders']}
    _check_names(reg)
    for name, row in sorted(reg['devices'].items()) if declared else ():
        if row['alwaysOn'] and row['managed'] in VERSIONING_DECLARED_MANAGED and row.get('versioning', 'none') == 'none':
            raise RegistryError('versioning-declared', f'device {name} is always on and has no versioning; set a policy or {EXEMPT}')

    paths = {fid: reg['folders'][fid]['path'] for fid in sorted(reg['folders'])}
    folded = {fid: normalise_path(path).casefold() for fid, path in paths.items()}
    for f1, f2 in combinations(paths, 2):
        if normalise_path(paths[f1]) != normalise_path(paths[f2]) and folded[f1] == folded[f2]:
            raise RegistryError('path-case-collision', f'{f1} and {f2} paths differ only in case')
    for f1, p1 in paths.items():
        for f2, p2 in paths.items():
            if f1 != f2 and (folded[f2] == folded[f1] or folded[f2].startswith(folded[f1] + '/')):
                raise RegistryError('path-not-nested', f'{f2} path {p2} is inside {f1} path {p1}')
    # Second and third passes, after the case-only rules. The second finds
    # paths equal or nested once NFC is applied before the case fold (APFS
    # treats them as one directory). The third uses canonical caseless
    # matching and adds the pairs that the NFC form keeps apart.
    for key in (path_key, caseless_key):
        keys = {fid: key(path) for fid, path in paths.items()}
        for f1, f2 in combinations(paths, 2):
            if keys[f1] == keys[f2]:
                raise RegistryError('path-case-collision', f'{f1} and {f2} paths differ only in Unicode normal form or case')
        for f1, p1 in paths.items():
            for f2, p2 in paths.items():
                if f1 != f2 and keys[f2].startswith(keys[f1] + '/'):
                    raise RegistryError('path-not-nested', f'{f2} path {p2} is inside {f1} path {p1}')

    for fid in paths:
        row = reg['folders'][fid]
        copies = _sendreceive_count(resolved[fid])
        floor = row.get('minCopies', DEFAULT_MIN_COPIES)
        if copies < floor:
            raise RegistryError('replication-floor', f'{fid} has {copies} sendreceive members, below minCopies {floor}')
        if row.get('offsite'):
            placed = {reg['devices'][name]['site'] for name, kind in resolved[fid].items()
                      if kind == 'sendreceive'}
            sites = placed - {MOBILE_SITE}
            if len(sites) < 2:
                where = 'one site' if sites == placed else f'{"one" if sites else "no"} fixed site; site {MOBILE_SITE} does not count'
                raise RegistryError('replication-floor', f'{fid} is offsite but its sendreceive members are at {where}')


def check_change(before, after, manual=False):
    _validated(after)
    if after['serial'] != before['serial'] + 1:
        raise RegistryError('serial-step', f'serial must rise by one: {before["serial"]} -> {after["serial"]}')
    for kind in ('devices', 'folders'):
        if any(entry not in after['retired'][kind] for entry in before['retired'][kind]):
            raise RegistryError('retired-id-returns', 'a retired entry was removed')
    kept = {row['id'] for row in after['devices'].values()} | {entry['id'] for entry in after['retired']['devices']}
    for name, row in sorted(before['devices'].items()):
        if row['id'] not in kept:
            raise RegistryError('device-id-retired', f'ID of device {json.dumps(name)} left devices with no entry in retired.devices')
    for fid, row in before['folders'].items():
        if fid in after['folders']:
            if row['path'] != after['folders'][fid]['path']:
                raise RegistryError('folder-immutable', f'path of {fid} changed')
        elif fid not in after['retired']['folders']:
            raise RegistryError('folder-immutable', f'folder {fid} vanished without retire (folder IDs are immutable)')
    for fid in sorted(before['folders'].keys() & after['folders'].keys()):
        b = _sendreceive_count(resolve_members(before, fid))
        a = _sendreceive_count(resolve_members(after, fid))
        if b - a > 1:
            raise RegistryError('sendreceive-step', f'{fid} sendreceive count drops {b} -> {a}; at most one per change')
    if manual:
        return 'manual', 'R2'
    return derive_intent(before, after)


def check_change_repair(before, after, schema_ok, checked, manual, skip):
    """check_change() for check --repair-base on a base with faults. The head
    is checked in full. A change rule that reads the base runs only as far as
    the base allows; skip(message) is called for each rule that does not run.
    A base that fails check() (checked is False) gives no derived class: the
    result is manual, R2."""
    _validated(after)
    if not schema_ok:
        skip('skipped invariants: base fails the schema')
    if serial_readable(before):
        if after['serial'] != before['serial'] + 1:
            raise RegistryError('serial-step', f'serial must rise by one: {before["serial"]} -> {after["serial"]}')
    else:
        skip('skipped serial-step: base serial is not readable')
    if not schema_ok:
        for rule in ('retired-id-returns', 'device-id-retired', 'folder-immutable', 'sendreceive-step'):
            skip(f'skipped {rule}: base fails the schema')
        if manual:
            return 'manual', 'R2'
        skip('skipped one-intent: base fails the schema; class R2')
        return 'manual', 'R2'
    for kind in ('devices', 'folders'):
        if any(entry not in after['retired'][kind] for entry in before['retired'][kind]):
            raise RegistryError('retired-id-returns', 'a retired entry was removed')
    kept = {row['id'] for row in after['devices'].values()} | {entry['id'] for entry in after['retired']['devices']}
    for name, row in sorted(before['devices'].items()):
        if row['id'] not in kept:
            raise RegistryError('device-id-retired', f'ID of device {json.dumps(name)} left devices with no entry in retired.devices')
    for fid, row in before['folders'].items():
        if fid in after['folders']:
            if row['path'] != after['folders'][fid]['path']:
                raise RegistryError('folder-immutable', f'path of {fid} changed')
        elif fid not in after['retired']['folders']:
            raise RegistryError('folder-immutable', f'folder {fid} vanished without retire (folder IDs are immutable)')
    for fid in sorted(before['folders'].keys() & after['folders'].keys()):
        try:
            b = _sendreceive_count(resolve_members(before, fid))
        except RegistryError:
            skip(f'skipped sendreceive-step for folder {json.dumps(fid)}: base members do not resolve')
            continue
        a = _sendreceive_count(resolve_members(after, fid))
        if b - a > 1:
            raise RegistryError('sendreceive-step', f'{fid} sendreceive count drops {b} -> {a}; at most one per change')
    if manual:
        return 'manual', 'R2'
    if not checked:
        skip('skipped one-intent: base fails an invariant; class R2')
        return 'manual', 'R2'
    return derive_intent(before, after)


def device_add(reg, name, row):
    if name in reg['devices']:
        raise RegistryError('device-name-unique', f'device {name} already exists')
    reg['devices'][name] = row
    return f'device add {name}'


def device_rekey(reg, name, new_id, date):
    if name not in reg['devices']:
        raise RegistryError('unknown-device', f'unknown device {name}')
    row = reg['devices'][name]
    if new_id == row['id']:
        raise RegistryError('no-change', f'device {name} already uses ID {new_id}')
    reg['retired']['devices'].append({'id': row['id'], 'name': name, 'retiredOn': date})
    row['id'] = new_id
    return f'device rekey {name}'


def device_retire(reg, name, date):
    if name not in reg['devices']:
        raise RegistryError('unknown-device', f'unknown device {name}')
    row = reg['devices'].pop(name)
    for members in reg['groups'].values():
        if name in members:
            members.remove(name)
    for folder in reg['folders'].values():
        folder['members'].pop(name, None)
    reg['retired']['devices'].append({'id': row['id'], 'name': name, 'retiredOn': date})
    return f'device retire {name}'


def device_set_address(reg, name, addresses):
    if name not in reg['devices']:
        raise RegistryError('unknown-device', f'unknown device {name}')
    addresses = list(addresses)
    if reg['devices'][name]['addresses'] == addresses:
        raise RegistryError('no-change', f'device {name} already has those addresses')
    reg['devices'][name]['addresses'] = addresses
    return f'device set-address {name}'


def device_set_site(reg, name, site):
    if name not in reg['devices']:
        raise RegistryError('unknown-device', f'unknown device {name}')
    if reg['devices'][name]['site'] == site:
        raise RegistryError('no-change', f'device {name} already has site {site}')
    reg['devices'][name]['site'] = site
    return f'device set-site {name}'


def folder_add(reg, fid, row):
    if fid in reg['folders']:
        raise RegistryError('folder-exists', f'folder {fid} already exists')
    if 'sendonly' in row['members'].values():
        raise RegistryError('no-sendonly', 'no verb sets sendonly')
    reg['folders'][fid] = row
    return f'folder add {fid}'


def folder_join(reg, target, device):
    if device not in reg['devices']:
        raise RegistryError('unknown-device', f'unknown device {device}')
    if target.startswith('@'):
        folders = sorted(fid for fid, row in reg['folders'].items() if row.get('set') == target[1:])
        if not folders: raise RegistryError('unknown-set', f'unknown set {target}')
    else:
        if target not in reg['folders']: raise RegistryError('unknown-folder', f'unknown folder {target}')
        folders = [target]
    joined = False
    for fid in folders:
        if device not in resolve_members(reg, fid):
            reg['folders'][fid]['members'][device] = 'receiveonly'
            joined = True
    if not joined: raise RegistryError('already-member', f'{device} already belongs to {target}')
    return f'folder join {target} {device}'


def _folder_member_row(reg, fid, member):
    if fid not in reg['folders']:
        raise RegistryError('unknown-folder', f'unknown folder {fid}')
    members = reg['folders'][fid]['members']
    if member not in members:
        raise RegistryError('not-a-member', f'{member} is not a member of {fid}')
    return members


def folder_promote(reg, fid, member):
    members = _folder_member_row(reg, fid, member)
    if members[member] != 'receiveonly':
        raise RegistryError('not-receiveonly', f'{member} is not receiveonly in {fid}')
    members[member] = 'sendreceive'
    return f'folder promote {fid} {member}'


def folder_leave(reg, fid, member):
    members = _folder_member_row(reg, fid, member)
    del members[member]
    return f'folder leave {fid} {member}'


def folder_retire(reg, fid):
    if fid not in reg['folders']:
        raise RegistryError('unknown-folder', f'unknown folder {fid}')
    reg['folders'].pop(fid)
    reg['retired']['folders'].append(fid)
    return f'folder retire {fid}'


def ignore_add(reg, set_name, pattern):
    if set_name not in reg['ignoreSets']:
        raise RegistryError('unknown-ignore-set', f'unknown ignore set {set_name}')
    patterns = reg['ignoreSets'][set_name]
    if pattern in patterns:
        raise RegistryError('already-present', f'{pattern} is already in ignore set {set_name}')
    patterns.append(pattern)
    return f'ignore add {set_name} {pattern}'


def policy_set(reg, kind, target, name, value):
    rows = reg[target + 's']
    if name not in rows:
        raise RegistryError(f'unknown-{target}', f'unknown {target} {name}')
    allowed = sorted(reg['versioningPolicies']) + ['none'] + [EXEMPT] * (target == 'device')
    if value not in allowed:
        raise RegistryError('unknown-policy', f'unknown {kind} policy {value}; allowed: {", ".join(allowed)}')
    if rows[name].get('versioning') == value:
        raise RegistryError('no-change', f'{target} {name} already uses {kind} policy {value}')
    rows[name]['versioning'] = value
    return f'policy set {kind} {target} {name} {value}'


def _intent_candidates(before, after):
    before_devices, after_devices = before['devices'], after['devices']
    dates = {entry['id']: entry['retiredOn'] for entry in after['retired']['devices']}
    for name in sorted(after_devices.keys() - before_devices.keys()):
        yield device_add, (name, after_devices[name])
    for name in sorted(before_devices.keys() - after_devices.keys()):
        old_id = before_devices[name]['id']
        if old_id in dates:
            yield device_retire, (name, dates[old_id])
    for name in sorted(before_devices.keys() & after_devices.keys()):
        b, a = before_devices[name], after_devices[name]
        if b['id'] != a['id'] and b['id'] in dates:
            yield device_rekey, (name, a['id'], dates[b['id']])
        if b['addresses'] != a['addresses']:
            yield device_set_address, (name, a['addresses'])
        if b['site'] != a['site']:
            yield device_set_site, (name, a['site'])
        if 'versioning' in a and b.get('versioning') != a['versioning']:
            yield policy_set, ('versioning', 'device', name, a['versioning'])

    before_folders, after_folders = before['folders'], after['folders']
    for fid in sorted(after_folders.keys() - before_folders.keys()):
        yield folder_add, (fid, after_folders[fid])
    for fid in sorted(before_folders.keys() - after_folders.keys()):
        yield folder_retire, (fid,)
    for fid in sorted(before_folders.keys() & after_folders.keys()):
        b, a = before_folders[fid], after_folders[fid]
        bm, am = b['members'], a['members']
        for member in sorted(am.keys() - bm.keys()):
            yield folder_join, (fid, member)
            if 'set' in b:
                yield folder_join, ('@' + b['set'], member)
        for member in sorted(bm.keys() - am.keys()):
            yield folder_leave, (fid, member)
        for member in sorted(bm.keys() & am.keys()):
            if bm[member] != am[member]:
                yield folder_promote, (fid, member)
        if 'versioning' in a and b.get('versioning') != a['versioning']:
            yield policy_set, ('versioning', 'folder', fid, a['versioning'])

    for name in sorted(before['ignoreSets'].keys() & after['ignoreSets'].keys()):
        b, a = before['ignoreSets'][name], after['ignoreSets'][name]
        if len(a) == len(b) + 1 and a[:-1] == b:
            yield ignore_add, (name, a[-1])


def derive_intent(before, after):
    expected = copy.deepcopy(after)
    expected.pop('serial')
    for mutate, args in _intent_candidates(before, after):
        candidate = copy.deepcopy(before)
        candidate.pop('serial')
        try:
            intent = mutate(candidate, *args)
        except RegistryError:
            continue
        if candidate == expected:
            return intent, VERB_CLASS[' '.join(intent.split()[:2])]
    raise RegistryError('one-intent', 'not a known intent')


def matrix_rows(reg):
    """The membership matrix: one (folder ID, {device: type}) pair for each
    folder, in folder ID order. `st-registry matrix` and the read API both
    use it, so the two cannot disagree."""
    return [(fid, resolve_members(reg, fid)) for fid in sorted(reg['folders'])]


def matrix(reg):
    devs = sorted(reg['devices'])
    lines = ['| folder | ' + ' | '.join(devs) + ' |', '|---|' + '---|' * len(devs)]
    for fid, members in matrix_rows(reg):
        lines.append('| ' + ' | '.join([fid] + [members.get(dev, '-') for dev in devs]) + ' |')
    return '\n'.join(lines) + '\n'


def node_view(reg, node):
    view = {}
    for fid, row in reg['folders'].items():
        members = resolve_members(reg, fid)
        if node in members:
            view[fid] = {'type': members[node], 'path': row['path'], 'peers': sorted(set(members) - {node})}
    return view


GO_INT64_MAX = (1 << 63) - 1
SECONDS_PER_DAY = 86400
RETENTION_MAX = {
    'keep': GO_INT64_MAX,
    'maxAge': GO_INT64_MAX,
    # Simple and trashcan multiply days by 24 hours as a Go time.Duration.
    'cleanoutDays': GO_INT64_MAX // (SECONDS_PER_DAY * 1_000_000_000),
}


class SliceError(Exception):
    """The registry holds a value that syncthing-converge cannot write."""


def retention_number(key, value):
    """Return a nonnegative value representable by the daemon's versioner."""
    if type(value) is int:
        number = value
    elif isinstance(value, str) and re.fullmatch(r'[+]?[0-9]+', value):
        digits = value.lstrip('+0') or '0'
        if len(digits) > 19:
            return None
        number = int(digits)
    else:
        return None
    return number if 0 <= number <= RETENTION_MAX[key] else None


def slice_ignores(reg, fid):
    """The ignore set of a folder as syncthing-converge writes it."""
    ignore = reg['folders'][fid].get('ignores', reg['defaults'].get('ignores', 'none'))
    if ignore != 'none' and ignore not in reg['ignoreSets']:
        raise SliceError(f'ignore set {ignore} is not in ignoreSets')
    return {'ignore_name': ignore, 'ignores': [] if ignore == 'none' else reg['ignoreSets'][ignore]}


def slice_versioning(reg, fid, node, check_path=None):
    """The versioning of a folder on a node as syncthing-converge writes it.
    check_path(value) is called for each path that the policy names."""
    device = reg['devices'][node].get('versioning')
    # An exempt device wins over the folder row. Its slice is the slice for none, under the name exempt.
    policy = device if device == EXEMPT else reg['folders'][fid].get('versioning') or device or reg['defaults'].get('versioning', 'none')
    unversioned = policy == 'none' or device == EXEMPT
    if not unversioned and policy not in reg['versioningPolicies']:
        raise SliceError(f'versioning policy {policy} is not in versioningPolicies')
    version = {'type': ''} if unversioned else reg['versioningPolicies'][policy]
    params = {}
    store = {}
    for key, value in version.items():
        if key == 'type': continue
        if key in ('fsPath', 'fsType', 'cleanupIntervalS'):
            if key == 'cleanupIntervalS':
                # Syncthing clamps this timer to one year.
                valid = type(value) is int and 0 <= value <= 365 * SECONDS_PER_DAY
            else:
                valid = isinstance(value, str)
            if not valid:
                raise SliceError(f'versioning policy {policy}: invalid {key}')
            store[key] = value
        elif key == 'maxAgeDays':
            if isinstance(value, bool) or not isinstance(value, int):
                raise SliceError(f'versioning policy {policy}: maxAgeDays must be an integer, not {json.dumps(value)}')
            seconds = value * SECONDS_PER_DAY
            if retention_number('maxAge', seconds) is None:
                raise SliceError(f'versioning policy {policy}: invalid {key}')
            params['maxAge'] = str(seconds)
        elif key in ('keep', 'cleanoutDays'):
            if retention_number(key, value) is None:
                raise SliceError(f'versioning policy {policy}: invalid {key}')
            params[key] = str(value)
        elif key in ('versionsPath', 'command'):
            if not isinstance(value, str):
                raise SliceError(f'versioning policy {policy}: invalid {key}')
            params[key] = value
        else: raise SliceError(f'versioning policy {policy}: unsupported key {key}')
        if key in ('fsPath', 'versionsPath') and check_path:
            check_path(value)
    if 'versionsPath' in params and 'fsPath' in store and params['versionsPath'] != store['fsPath']:
        raise SliceError(f'versioning policy {policy}: fsPath and versionsPath disagree')
    return {'policy': policy, 'version': version['type'], 'params': params, 'store': store}


def folder_policy(reg, fid, node, check_path=None):
    """The ignores and versioning of a folder on a node. The effect view and
    syncthing_converge.desired_slice both resolve them here."""
    return {**slice_ignores(reg, fid), **slice_versioning(reg, fid, node, check_path)}


REFUSED = 'refused'  # stands for a slice that syncthing-converge refuses to build


def node_config(reg, node):
    """The node's config beyond membership, as syncthing-converge writes it:
    the options, its copy of each peer device row, and the ignores and
    versioning of each folder it holds. A receiveencrypted folder has no
    ignores; syncthing-converge does not manage them."""
    view = node_view(reg, node)
    peers = sorted({peer for row in view.values() for peer in row['peers']})
    config = {'options': {key: json.dumps(value, sort_keys=True) for key, value in reg['options'].items()},
              'devices': {p: {'id': reg['devices'][p]['id'], 'addresses': list(reg['devices'][p]['addresses'])} for p in peers},
              'ignores': {}, 'versioning': {}}
    for fid, row in view.items():
        config['ignores'][fid] = None if row['type'] == 'receiveencrypted' else list(slice_ignores(reg, fid)['ignores'])
        try:
            version = slice_versioning(reg, fid, node)
            config['versioning'][fid] = (version['version'], version['params'], version['store'])
        except SliceError:
            config['versioning'][fid] = REFUSED
    return config


CONFIG_KINDS = (('options', 'options', None), ('device id', 'devices', 'id'), ('device addresses', 'devices', 'addresses'),
                ('ignores', 'ignores', None), ('versioning', 'versioning', None))


def _option_name(key):
    return key if re.fullmatch(r'[A-Za-z0-9]+', key) else json.dumps(key)


def config_changes(before, after, node):
    b, a = node_config(before, node), node_config(after, node)
    items = []
    for kind, table, field in CONFIG_KINDS:
        if kind == 'options':
            # syncthing-converge writes each registry option to every node.
            items += [f'options {_option_name(key)}' for key in sorted(a[table])
                      if node in before['devices'] and node in after['devices'] and b[table].get(key) != a[table][key]]
            continue
        for name in sorted(b[table].keys() & a[table].keys()):
            old, new = b[table][name], a[table][name]
            if field is not None:
                old, new = old[field], new[field]
            if kind == 'ignores' and new is None:
                continue  # receiveencrypted after the change: syncthing-converge sends no ignores
            if old != new:
                items.append(f'{kind} {name}')
    return items


def unapplied_changes(before, after):
    """Registry config changes that syncthing-converge applies on no node."""
    items = []
    if before['defaults'].get('rescanIntervalS') != after['defaults'].get('rescanIntervalS'):
        items.append('rescan')
    return items + [f'options {_option_name(key)} (removed)' for key in sorted(before['options'].keys() - after['options'].keys())]


VERB_CLASS = {**dict.fromkeys(['device add', 'folder join'], 'R0'), **dict.fromkeys(['folder promote', 'ignore add', 'device set-address', 'device set-site', 'policy set'], 'R1'), **dict.fromkeys(['device rekey', 'device retire', 'folder add', 'folder leave', 'folder retire'], 'R2')}


def effect(before, after, intent, cls=None):
    changed = []
    config = []
    removals = 0
    nodes = set(before['devices']) | set(after['devices'])
    for node in sorted(nodes):
        items = config_changes(before, after, node)
        if items: config.append((node, items))
        b, a = node_view(before, node), node_view(after, node)
        if b == a: continue
        items = []
        for fid in sorted(set(b) | set(a)):
            if fid not in b: items.append(f'+folder {fid} ({a[fid]["type"]}) at {a[fid]["path"]}')
            elif fid not in a:
                items.append(f'-folder {fid}')
                removals += 1
            else:
                plus = sorted(set(a[fid]['peers']) - set(b[fid]['peers']))
                minus = sorted(set(b[fid]['peers']) - set(a[fid]['peers']))
                changes = [f'+member {x}' for x in plus] + [f'-member {x}' for x in minus]
                removals += len(minus)
                if b[fid]['type'] != a[fid]['type']: changes.append(f'type {b[fid]["type"]} -> {a[fid]["type"]}')
                if changes: items.append(f'folder {fid}: ' + ' '.join(changes))
        changed.append((node, items))
    cls = cls or VERB_CLASS[' '.join(intent.split()[:2])]
    count = len({n for n, _ in changed} | {n for n, _ in config})
    # Line 1 holds no registry text, so no intent can forge the class or the serial.
    lines = [f'class: {cls}      serial: {before["serial"]} -> {after["serial"]}', f'intent: {intent}',
             f'nodes changed: {count} of {len(nodes)}']
    width = max((len(n) for n, _ in changed), default=0) + 3
    lines += ['  ' + n.ljust(width) + '; '.join(items) for n, items in changed]
    if config:
        width = max(len(n) for n, _ in config) + 3
        lines.append('config changes:')
        lines += ['  ' + n.ljust(width) + '; '.join(items) for n, items in config]
    unapplied = unapplied_changes(before, after)
    if unapplied:
        lines.append('config changes on no node: ' + '; '.join(unapplied))
    changed_folders = []
    for fid in sorted(set(before['folders']) | set(after['folders'])):
        b, a = _folder_members(before, fid), _folder_members(after, fid)
        if b != a or before['folders'].get(fid) != after['folders'].get(fid):
            changed_folders.append((fid, _sendreceive_count(b), _sendreceive_count(a)))
    copies = ', '.join((f'{fid} ' if len(changed_folders) > 1 else '') + f'{b} -> {a}'
                       for fid, b, a in changed_folders) or 'no folder changed'
    lines.append(f'removals: {removals or "none"}          sendreceive copies: {copies}')
    return '\n'.join(lines) + '\n'


def write(path, reg):
    name = None
    try:
        real = os.path.realpath(path)
        mode = stat.S_IMODE(os.stat(real).st_mode)
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=os.path.dirname(real), delete=False) as f:
            name = f.name
            f.write(canonical(reg))
            # Writing can clear the set-user-ID and set-group-ID bits.
            f.flush()
            os.fchmod(f.fileno(), mode)
        os.replace(name, real)
    except BaseException as e:
        if name and os.path.exists(name): os.unlink(name)
        if isinstance(e, OSError):
            raise RegistryError('registry-writable', f'cannot write registry file {json.dumps(str(path))} ({type(e).__name__})') from None
        raise
