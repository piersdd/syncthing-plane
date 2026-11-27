#!/usr/bin/env python3
"""Personal-data gate for this repository. It holds patterns only, and no real name.

Every value in this repository is synthetic. The gate reports six shapes that a real value has:
  1. device-id: a Syncthing device ID that is not in the allowlist file, in groups
     of seven or with no separator (lower case, spaces, 0/1/8 for O/I/B);
  2. ts-net: a tailnet name outside the synthetic tailnet;
  3. private-address: an IPv4 address in RFC 1918, RFC 6598 (carrier-grade NAT) or link-local space;
  4. ipv6-private: an IPv6 unique local (RFC 4193) or link-local address;
  5. home-path: a path under /Users or /home for any name but the synthetic user
     (the path part of an http or https address is not read);
  6. email: an e-mail address outside the reserved example domains.

Usage:
  scrub_gate.py [--allow-ids FILE] [--tailnet NAME] [--user NAME] [PATH ...]

With no PATH the gate scans the repository that holds it. A PATH is a file or a
directory. The gate scans file content, file and directory names, and the target
text of each link. It follows no link inside a directory. It skips `.git` and each
`__pycache__` directory, so keep those out of version control.
Exit 0: no hit. Exit 1: one line per hit on stdout. Exit 2: the gate could not
run (a usage error, or a file that it cannot read).

A hit line is ASCII: another character is written as an escape.

A pattern cannot know a real host name, folder name or forge owner. It does not
see an encoded value, a value split over two lines, a public address, a hardware
address, an API key, a `user@host` name with no dot, a device ID in its short
or 52-character form, or a device ID cut into groups of another size. A person
must still read a change for those.
"""
import argparse
import ipaddress
import os
import re
import sys

ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
# Eight groups of seven characters, with up to three separators between groups.
# The lookahead finds a candidate at each start, so a word before an ID does not hide it.
# The letter of an escape (a backslash and n, r or t) before an ID does not hide it either.
DEVICE_ID = re.compile(r'(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))'
                       r'(?=((?:[A-Za-z0-9]{7}[- ]{0,3}){7}[A-Za-z0-9]{7})(?![A-Za-z0-9]))')
STRICT_ID = re.compile(r'(?:[A-Z2-7]{7}-){7}[A-Z2-7]{7}|[A-Z2-7]{56}')
# Syncthing reads 0, 1 and 8 as O, I and B.
TYPO = str.maketrans('018', 'OIB')
TS_NET = re.compile(r'(?i)(?<![a-z0-9.-])[a-z0-9.-]+\.(?:ts\.net|beta\.tailscale\.net)(?![a-z0-9])')
IPV4 = re.compile(r'(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9]|\.[0-9])')
# The lookahead finds a candidate at each group, so groups before an address do not cut its end.
IPV6 = re.compile(r'(?i)(?<![0-9a-z])(?=([0-9a-f]{1,4}(?::[0-9a-f]{0,4}){2,7}))')
# The lookbehind gives one start for a run of separators, so a long run costs linear time.
HOME = re.compile(r'(?i)(?<![\\/])[\\/]+(?:users|home)[\\/]+([\w.-]+)')
# A web address with a host. Its path is not a path on a computer.
WEB = re.compile(r'(?i)https?://[^\s/\\]+\S*')
EMAIL = re.compile(r'(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+)@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})(:?)')
# (first octet, second octet, prefix length). Written as numbers so that this file passes its own gate.
PRIVATE_NETS = [ipaddress.ip_network(((a << 24) | (b << 16), n))
                for a, b, n in ((10, 0, 8), (172, 16, 12), (192, 168, 16), (100, 64, 10), (169, 254, 16))]
# Unique local, link-local and the old site-local space. A link-local address can carry a hardware address.
PRIVATE_NETS6 = [ipaddress.ip_network((first << 112, n)) for first, n in ((0xfc00, 7), (0xfe80, 10), (0xfec0, 10))]
# RFC 3849: the documentation prefix. An address under it is synthetic.
DOC_NET6 = ipaddress.ip_network((0x20010db8 << 96, 32))
# RFC 2606 names. An address under one of them is synthetic.
EXAMPLE_DOMAINS = ('example.com', 'example.net', 'example.org')
# A systemd template unit has the form of an e-mail address. Its instance is often a login name,
# so only a unit of the synthetic user passes.
UNIT_SUFFIXES = ('.service', '.socket', '.timer', '.target', '.mount', '.path')
# Names under /Users or /home that are not a person: macOS system folders.
HOME_SYSTEM = {'shared'}
NEWLINE = re.compile(r'\r\n|\r|\n')
HERE = os.path.dirname(os.path.realpath(__file__))


class Unreadable(Exception):
    """The gate cannot read a file, so it cannot answer."""


def luhn32(text):
    total = 0
    for i, c in enumerate(text):
        addend = (1 + i % 2) * ALPHABET.index(c)
        total += addend // 32 + addend % 32
    return ALPHABET[(32 - total % 32) % 32]


def device_id(text):
    """Return the dashed upper-case form when text is a device ID, else None.

    The plain form (upper case, with dashes or with no separator) always counts.
    Another spelling counts only when its check characters are valid, so eight
    ordinary seven-letter words in a row are not a hit.
    """
    raw = re.sub(r'[- ]', '', text).upper().translate(TYPO)
    if len(raw) != 56 or any(c not in ALPHABET for c in raw):
        return None
    if not STRICT_ID.fullmatch(text) and any(luhn32(raw[i:i + 13]) != raw[i + 13] for i in range(0, 56, 14)):
        return None
    return '-'.join(raw[i:i + 7] for i in range(0, 56, 7))


def private_ipv6(text):
    """Return the private address in an IPv6-shaped run of text, '' for a documentation address, else None."""
    if text.endswith(':') and not text.endswith('::'):
        text = text[:-1]
    # `abc:` before an address is hexadecimal too, so try the text after each colon.
    for start in range(len(text)):
        if start and (text[start - 1] != ':' or text[start] == ':'):
            continue
        try:
            address = ipaddress.IPv6Address(text[start:])
        except ValueError:
            continue
        if start == 0 and address in DOC_NET6:
            return ''
        if any(address in net for net in PRIVATE_NETS6):
            return text[start:]
    return None


def pattern_hits(line, allowed_ids, tailnet, user):
    """Yield (rule, text) for each shape hit in one line."""
    for m in DEVICE_ID.finditer(line):
        dashed = device_id(m.group(1))
        if dashed is not None and dashed not in allowed_ids:
            yield 'device-id', m.group(1)
    for m in TS_NET.finditer(line):
        name = m.group().lower()
        if name != tailnet and not name.endswith('.' + tailnet):
            yield 'ts-net', m.group()
    for m in IPV4.finditer(line):
        try:  # `ipaddress` refuses a leading zero, and a reader does not
            address = ipaddress.ip_address('.'.join(str(int(octet)) for octet in m.group().split('.')))
        except ValueError:
            continue
        if any(address in net for net in PRIVATE_NETS):
            yield 'private-address', m.group()
    done = 0  # the end of the last address, so its own groups are not read again
    for m in IPV6.finditer(line):
        if m.start() < done:
            continue
        found = private_ipv6(m.group(1))
        if found is not None:
            done = m.start() + len(m.group(1))
        if found:
            yield 'ipv6-private', found
    web = [w.span() for w in WEB.finditer(line)]
    for m in HOME.finditer(line):
        while web and web[0][1] <= m.start():
            web.pop(0)
        if web and web[0][0] < m.start():
            continue
        if m.group(1) != user and m.group(1).lower() not in HOME_SYSTEM:
            yield 'home-path', m.group()
    for m in EMAIL.finditer(line):
        local, domain, colon = m.group(1), m.group(2).lower(), m.group(3)
        if any(domain == d or domain.endswith('.' + d) for d in EXAMPLE_DOMAINS):
            continue
        if domain.rpartition('.')[0] == user and domain.endswith(UNIT_SUFFIXES):  # a unit of the synthetic user
            continue
        if local == 'git' and colon and not domain.endswith(UNIT_SUFFIXES):  # an scp-style git URL
            continue
        yield 'email', local + '@' + m.group(2)


def expand(specs):
    """Yield (path, kind) for each file, link and directory under the PATH arguments.

    kind is 'file', 'link' or 'directory'. `.git` is skipped as a directory and
    as a file: in a linked worktree it is a file that holds a local path. A link
    inside a directory is not followed. A PATH argument that is a link is: the
    caller named it.
    """
    def refuse(exc):
        raise Unreadable(f'cannot list {exc.filename} ({exc.strerror})')

    for spec in specs:
        if os.path.islink(spec):
            yield spec, 'link'
            spec = os.path.realpath(spec)
        if os.path.isdir(spec):
            for root, dirs, names in os.walk(spec, onerror=refuse):
                entries = sorted(dirs)
                dirs[:] = []
                for name in entries:
                    path = os.path.join(root, name)
                    if os.path.islink(path):
                        yield path, 'link'
                    elif name not in ('.git', '__pycache__'):
                        dirs.append(name)
                        yield path, 'directory'
                for name in sorted(names):
                    path = os.path.join(root, name)
                    if os.path.islink(path):
                        yield path, 'link'
                    elif not os.path.isfile(path):
                        raise Unreadable(f'not a regular file: {path}')
                    elif name != '.git':
                        yield path, 'file'
        elif os.path.isfile(spec):
            yield spec, 'file'
        else:
            raise Unreadable(f'no such file or directory: {spec}')


def read_lines(path):
    """Yield (number, line) for a file. A file with NUL bytes (UTF-16) is also read without them."""
    try:
        with open(path, 'rb') as f:
            data = f.read()
    except OSError as exc:
        raise Unreadable(f'cannot read {path} ({exc.strerror})') from None
    yield from enumerate(NEWLINE.split(data.decode('utf-8', errors='replace')), 1)
    if b'\x00' in data:
        yield from enumerate(NEWLINE.split(data.replace(b'\x00', b'').decode('utf-8', errors='replace')), 1)


def read_allowlist(path):
    try:
        with open(path, encoding='utf-8') as f:
            return {line.strip() for line in f if line.strip() and not line.startswith('#')}
    except (OSError, UnicodeDecodeError):
        raise Unreadable(f'cannot read the allowlist {path}') from None


def scan(paths, allowed, tailnet, user):
    """Yield (path, where, rule, text) for each hit."""
    for path, kind in expand(paths):
        name = os.path.basename(os.path.normpath(path))
        where = 'file name' if kind != 'directory' else 'directory name'
        for hit in pattern_hits(name, allowed, tailnet, user):
            yield (path, where, *hit)
        if kind == 'link':
            for hit in pattern_hits(os.readlink(path), allowed, tailnet, user):
                yield (path, 'link target', *hit)
        elif kind == 'file':
            seen = set()  # a file with NUL bytes is read twice
            for number, line in read_lines(path):
                for hit in pattern_hits(line, allowed, tailnet, user):
                    if (number, hit) not in seen:
                        seen.add((number, hit))
                        yield (path, number, *hit)


def one_line(text):
    """Return text as one line of ASCII, so a file name cannot forge a second hit line."""
    return text.encode('ascii', 'backslashreplace').decode('ascii').replace('\n', '\\n').replace('\r', '\\r')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--allow-ids', default=os.path.join(HERE, 'synthetic-device-ids.txt'),
                        help='file with one synthetic device ID per line')
    parser.add_argument('--tailnet', default='example-tailnet.ts.net')
    parser.add_argument('--user', default='operator')
    parser.add_argument('paths', nargs='*', default=[os.path.dirname(HERE)])
    args = parser.parse_args(argv)
    hits = 0
    try:
        allowed = read_allowlist(args.allow_ids)
        for path, where, rule, text in scan(args.paths, allowed, args.tailnet, args.user):
            print(one_line(f'{path}: {where}: {rule}: {text}'))
            hits += 1
    except Unreadable as exc:
        print(f'scrub-gate: {exc}', file=sys.stderr)
        return 2
    if hits:
        print(f'scrub-gate: {hits} hit(s)', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
