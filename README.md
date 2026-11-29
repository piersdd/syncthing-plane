# syncthing-plane

`syncthing-plane` is a registry-driven control plane for [Syncthing](https://syncthing.net/). One JSON file, the registry, declares every device, every folder and which device holds which folder. Two commands use that file:

- `st-registry` edits the registry with typed verbs and checks a change for CI.
- `syncthing-converge` runs on a node, compares the node's part of the registry with the local Syncthing daemon, and applies the difference.

## The problem

Syncthing keeps its configuration on each node. Two nodes share a folder only when both configurations agree, and no single place states the intended result. A change by hand has no review, and a wrong removal can leave a folder with one writable copy or none.

The registry is that single place. A change to it is one reviewed step with a known class of risk. Each node then converges to its own slice, with guards on every removal.

## Who it is for

The tool is for an operator who runs several Syncthing nodes of their own and keeps configuration in git. It assumes that you can run a command on each node that you manage. It does not replace Syncthing discovery, relays or the Syncthing GUI.

## The pair model

You use two repositories.

| Repository | Visibility | Holds |
|---|---|---|
| This tool repository | Public | The model, the schema, the two commands and the tests |
| Your registry repository | Private, yours | One `registry.json`, a pinned copy of the tool files, and a CI check |

The registry is plaintext and holds no secret. It is private for another reason: it lists your device IDs, host names and folder paths.

## Quick start

The commands below run from the root of this repository. They need Python 3.9 or later and nothing else. The example registry is [`examples/registry.json`](examples/registry.json); every value in it is synthetic.

Print the membership matrix:

```console
$ python3 -B st_registry.py --registry examples/registry.json matrix
| folder | alpha | beta | nas-a | nas-b | phone |
|---|---|---|---|---|---|
| documents | sendreceive | sendreceive | sendreceive | sendreceive | - |
| music | receiveonly | - | sendreceive | sendreceive | - |
| notes | sendreceive | sendreceive | - | receiveencrypted | - |
| photos | sendreceive | - | sendreceive | sendreceive | sendreceive |
```

Make two copies of the example, a base and a head. Run one verb on the head:

```console
$ work="$(mktemp -d)"
$ cp examples/registry.json "$work/base.json"
$ cp examples/registry.json "$work/registry.json"
$ python3 -B st_registry.py --registry "$work/registry.json" folder join music beta
class: R0      serial: 7 -> 8
intent: folder join music beta
nodes changed: 4 of 5
  alpha   folder music: +member beta
  beta    +folder music (receiveonly) at media/music
  nas-a   folder music: +member beta
  nas-b   folder music: +member beta
removals: none          sendreceive copies: 2 -> 2
```

The verb writes the head file and prints the effect view. Now check the head against the base, as CI does. `check` prints the same effect view and exits 0:

```console
$ python3 -B st_registry.py check "$work/base.json" "$work/registry.json"
```

`derive-intent` names the verb and the class behind the difference:

```console
$ python3 -B st_registry.py derive-intent "$work/base.json" "$work/registry.json"
class: R0
intent: folder join music beta
```

A verb that breaks an invariant exits 1 and leaves the file unchanged:

```console
$ python3 -B st_registry.py --registry "$work/registry.json" folder leave documents @nas
st-registry: refused: documents sendreceive count drops 4 -> 2; at most one per change [invariant: sendreceive-step]
```

## The registry model

The registry is one JSON object. [`registry.schema.json`](registry.schema.json) defines its shape, and [`registry_model.py`](registry_model.py) defines its rules. Every top-level key is required.

| Key | Content |
|---|---|
| `schema` | The format number. It is `1`. |
| `serial` | A counter. Each change raises it by one. |
| `devices` | One row per device, by name. |
| `groups` | Named lists of device names. |
| `folders` | One row per folder, by folder ID. |
| `ignoreSets` | Named, ordered lists of Syncthing ignore patterns. |
| `versioningPolicies` | Named Syncthing versioning settings. |
| `defaults` | The default `ignores` and `versioning` names, and `rescanIntervalS`. |
| `options` | Syncthing options that every node gets. |
| `retired` | Device IDs and folder IDs that must never return. |

The file has one canonical form: two-space indent, sorted keys, UTF-8, one final newline. Both commands refuse a file in another form.

No verb creates a registry, and no verb adds a group, an ignore set, a versioning policy, an option or a default. To start your own registry, copy [`examples/registry.json`](examples/registry.json) and edit it by hand, with `serial` 1. Then write it in the canonical form:

```console
$ python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); open(sys.argv[1], "w").write(json.dumps(d, indent=2, sort_keys=True, ensure_ascii=False) + "\n")' registry.json
$ st-registry --registry registry.json matrix
```

`matrix` loads the file through the schema and the model, so it reports a fault of the first file. For a later hand edit of those parts, raise `serial` by one and use `check --manual`.

### Devices

| Field | Meaning |
|---|---|
| `id` | The Syncthing device ID, with valid check characters. |
| `class` | A label of your choice, for example `workstation` or `nas`. No rule reads it. |
| `site` | The home site of the device. The site `mobile` marks a roaming device. |
| `alwaysOn` | `true` for a device that runs all the time. |
| `managed` | How the device gets its Syncthing configuration. `darwin` and `omarchy` name hosts that run `syncthing-converge`: macOS, and one Linux family. `truenas` and `manual` name hosts that you configure by hand. The list is closed. For another Linux host that runs `syncthing-converge`, use `omarchy`; the value selects no code path that depends on the distribution. |
| `addresses` | One or more of `dynamic`, `tcp://host[:port]` and `quic://host[:port]`. |
| `versioning` | Optional. A policy name, `none`, or `exempt`. |

`syncthing-converge` prints a `by hand:` list for each peer whose `managed` value is `truenas` or `manual`. The list names the steps that you do on that peer yourself.

A device with `versioning` set to `exempt` carries no Syncthing versioning for any folder. Use it for a host that has other snapshot coverage.

### Folders, groups and membership

| Field | Meaning |
|---|---|
| `path` | The folder path, relative to the sync root of each node. It never changes. |
| `members` | A map from a device name or `@group` to a folder type. |
| `set` | Optional. A label that lets `folder join @<set>` join every folder of the set. |
| `minCopies` | Optional. The least number of `sendreceive` members. The default is 2. |
| `offsite` | Optional. `true` requires `sendreceive` members at two sites or more. |
| `ignores` | Optional. An ignore set name, or `none`. |
| `versioning` | Optional. A policy name, or `none`. |

The folder types are `sendreceive`, `receiveonly`, `receiveencrypted` and `sendonly`. The schema accepts `sendonly`, but no verb sets it.

A member key that starts with `@` names a group. Each device of the group gets the type of that row. A device must not get two different types in one folder.

### Ignore sets and versioning policies

A folder uses the ignore set that its `ignores` field names. Without that field it uses `defaults.ignores`. A `receiveencrypted` member gets no ignores.

A versioning policy holds a `type` (`simple`, `staggered`, `trashcan` or `external`) and the keys that `syncthing-converge` can write: `keep`, `cleanoutDays`, `maxAgeDays`, `versionsPath`, `command`, `fsPath`, `fsType` and `cleanupIntervalS`. The policy of a folder on a node comes from the first of these that has a value:

1. The device row, when it says `exempt`.
2. The folder row.
3. The device row.
4. `defaults.versioning`.

### Retired devices and `serial`

`retired.devices` holds one entry per device ID that left the registry: `id`, `name` and `retiredOn`. `retired.folders` holds folder IDs. No change can remove an entry, and no live row can use a retired ID.

`serial` orders the changes. `syncthing-converge` stores the last serial that it applied on a node and refuses a registry with a lower one. It also uses the serial to remove a device in two steps.

### Invariants

A refusal names its invariant: `st-registry: refused: <message> [invariant: <name>]`.

Rules for reading and writing the file:

| Invariant | Rule |
|---|---|
| `registry-readable` | The registry file can be read. |
| `schema` | The file is JSON, is nested 64 levels or fewer, and matches the schema. |
| `utf-8` | Every key and string is valid UTF-8. |
| `control-character` | No key, string or output line holds a control, bidi or zero-width character. |
| `canonical-form` | The file is in the canonical form. |
| `registry-writable` | The registry file can be replaced. |

Rules for one registry:

| Invariant | Rule |
|---|---|
| `device-id-check-characters` | Each device ID has valid check characters. |
| `device-id-canonical` | Each device ID is in the spelling that Syncthing stores: its unused bits are zero. |
| `device-id-unique` | No two devices share an ID. |
| `retired-id-returns` | No device uses a retired ID, no folder uses a retired folder ID, and no change removes a retired entry. |
| `member-resolves` | Each member names a known device or group, and a device has one type per folder. |
| `versioning-resolves` | Each `versioning` value names a known policy or `none`. A device row can also carry `exempt`. |
| `ignores-resolves` | Each `ignores` value names a known ignore set or `none`. |
| `exempt-device-only` | Only a device row uses `exempt`. |
| `versioning-declared` | An always-on `darwin` or `omarchy` device names a policy or `exempt`. |
| `path-case-collision` | No two folder paths differ only in case or Unicode normal form. |
| `path-not-nested` | No folder path equals another folder path or is inside it. |
| `replication-floor` | A folder has `minCopies` `sendreceive` members or more. An `offsite` folder has them at two sites or more, and `mobile` is not a site. |

`versioning-declared` binds the result of a change, not its base. A registry written before the rule stays readable, and its next change must declare the value.

Rules for one change, base against head:

| Invariant | Rule |
|---|---|
| `serial-step` | `serial` rises by exactly one. |
| `device-id-retired` | A device ID that leaves `devices` gets an entry in `retired.devices`. |
| `folder-immutable` | A folder path does not change, and a folder that leaves `folders` enters `retired.folders`. |
| `sendreceive-step` | A folder loses at most one `sendreceive` member per change. |
| `one-intent` | The difference is the result of exactly one verb. |

Refusals of a single verb:

| Invariant | Rule |
|---|---|
| `device-id-source` | The command that reads a device ID ran and printed one ID line. |
| `device-name-unique` | `device add` needs a new name. |
| `unknown-device` | The named device exists. |
| `unknown-folder` | The named folder exists. |
| `unknown-set` | `folder join @<set>` names a set that has a folder. |
| `unknown-ignore-set` | `ignore add` names a known ignore set. |
| `unknown-policy` | `policy set` names a known policy, `none`, or `exempt` for a device. |
| `folder-exists` | `folder add` needs a new folder ID. |
| `already-member` | `folder join` adds a member to one folder or more. |
| `not-a-member` | `folder promote` and `folder leave` name a row in `members`. |
| `not-receiveonly` | `folder promote` starts from `receiveonly`. |
| `already-present` | `ignore add` adds a pattern that the set does not hold. |
| `no-sendonly` | `folder add` does not set `sendonly`. |
| `no-change` | `device rekey`, `device set-address`, `device set-site` and `policy set` change the value. |

## `st-registry`

`st-registry` is the only writer of the registry. It never calls the Syncthing REST API.

```text
st-registry --registry <file> <verb> ...
st-registry --registry <file> matrix
st-registry check [--manual] [--repair-base] <base> <head>
st-registry derive-intent <before> <after>
```

`--registry` comes before the verb. `check`, `derive-intent` and `matrix` are read-only.

### Verbs

| Verb | What it changes | Class |
|---|---|---|
| `device add <name> --from-node <host> --class <c> --site <s> --managed <m> --always-on <true or false> --address <a> [--versioning <policy or exempt>]` | Adds a device row. | R0 |
| `folder join <folder or @set> <device>` | Adds the device to the folder, or to each folder of the set, as `receiveonly`. | R0 |
| `folder promote <folder> <member>` | Changes a `receiveonly` member to `sendreceive`. | R1 |
| `ignore add <set> <pattern>` | Appends one pattern to an ignore set. | R1 |
| `device set-address <name> --address <a>` | Replaces the addresses of a device. | R1 |
| `device set-site <name> <site>` | Sets the site of a device. | R1 |
| `policy set versioning <device or folder> <name> <value>` | Sets the versioning value of a device row or a folder row. | R1 |
| `device rekey <name> --from-node <host> [--date <YYYY-MM-DD>]` | Replaces the device ID. The old ID moves to `retired.devices`. | R2 |
| `device retire <name> [--date <YYYY-MM-DD>]` | Removes the device from `devices`, from every group and from every folder. Its ID moves to `retired.devices`. | R2 |
| `folder add <id> --path <p> --member <name>=<type> [--set <s>] [--min-copies <n>] [--offsite]` | Adds a folder row. | R2 |
| `folder leave <folder> <member>` | Removes one row from the members of a folder. | R2 |
| `folder retire <id>` | Removes the folder. Its ID moves to `retired.folders`. | R2 |

`--address` and `--member` repeat. `--date` defaults to today.

`device add` and `device rekey` do not take an ID on the command line. They run `ssh -o BatchMode=yes <host> syncthing device-id` and read one line. Set `ST_REGISTRY_SSH` to replace the `ssh -o BatchMode=yes` part. The host must match `[A-Za-z0-9][A-Za-z0-9.-]*`, so it holds no user name.

Some devices have no ssh, for example a phone. For those, point `ST_REGISTRY_SSH` at a script that ignores its arguments and prints the device ID that you read from the device:

```console
$ printf '#!/bin/sh\necho "$DEVICE_ID"\n' > print-id && chmod +x print-id
$ DEVICE_ID=<the ID from the device> ST_REGISTRY_SSH=./print-id st-registry --registry registry.json device add phone-b --from-node phone-b --class phone --site mobile --managed manual --always-on false --address dynamic
```

A verb replaces the registry file with a new file. A second hard link to the old file keeps the old content.

### Change classes

Each verb has a fixed class. `VERB_CLASS` in `registry_model.py` is the source.

| Class | Verbs | Common property |
|---|---|---|
| R0 | `device add`, `folder join` | The change adds a device or a `receiveonly` member. |
| R1 | `folder promote`, `ignore add`, `device set-address`, `device set-site`, `policy set` | The change alters how current members behave. |
| R2 | `device rekey`, `device retire`, `folder add`, `folder leave`, `folder retire`, and every `--manual` change | The change replaces an identity, removes something, or creates a folder. |

The tool only assigns the class. Your registry repository decides what review each class needs.

### One pull request, one typed intent, serial plus one

`check <base> <head>` accepts a change only when all of these are true:

- Both files pass the rules for one registry.
- The change passes the rules for one change.
- In particular, `serial` in the head is `serial` in the base plus one.
- In particular, the head is exactly what one verb makes from the base.

So one pull request carries one typed intent. A reviewer reads one line, `intent:`, and one class.

Line 1 of the output is `class: R<n>      serial: <before> -> <after>`. It holds no text from the registry. Read the class and the serial from line 1 only, because a later line can hold registry text.

Two flags relax `check`:

- `--manual` skips `one-intent` and forces class R2. Every other rule still runs. Use it for a hand edit that no verb can make.
- `--repair-base` is for a base that a newly tightened rule refuses. It prints each base fault as a `st-registry: warning: base:` line on stderr and checks the head in full.

## `syncthing-converge`

`syncthing-converge` runs on the node that it configures. It talks only to the local daemon, over loopback.

```text
syncthing-converge plan  --registry <file> --node <name> [--sync-root <dir>] [--config <file> | --config-json <capture>] [--wait <seconds>] [--state-dir <dir>]
syncthing-converge apply --registry <file> --node <name> [--sync-root <dir>] [--config <file>] [--wait <seconds>] [--state-dir <dir>] [--approve-changes <digest>] [--allow-removals <digest>] [--daemon-down-ok]
```

`--node` is the name of this node in the registry. The daemon must have the device ID that the registry gives that name. `--sync-root` is the directory that folder paths are relative to; the default is `~`. `--wait` is the number of seconds to wait for the daemon, from 1 to 120; the default is 10.

### Effect view and plan

The two views answer different questions.

| View | Printed by | Input | Question |
|---|---|---|---|
| Effect view | `st-registry` verbs and `check` | Two registry files | Which nodes does this change touch? |
| Plan | `syncthing-converge plan` | One registry file and one daemon | What does this node write to reach its slice? |

The effect view has these parts:

- `nodes changed:` gives a count, then one row per node whose folders or members change.
- `config changes:` lists each node that gets a different configuration, by kind: `options`, `device id`, `device addresses`, `ignores` and `versioning`.
- `config changes on no node:` names a registry change that `syncthing-converge` applies nowhere. These are a change of `defaults.rescanIntervalS` and an option removed from `options`.
- `removals:` counts removal events, one per node that loses a folder or a device from its configuration. `sendreceive copies:` gives the count before and after for each folder that changes.

### `plan`

`plan` is read-only. It sends only GET requests and writes no file. It prints one line per difference and ends with `drift: <n> changes, <m> removals` or `no change`.

```console
$ syncthing-converge plan --registry registry.json --node alpha
plan: node alpha  serial 8
no change
```

| Line prefix | Meaning |
|---|---|
| `+device`, `~device`, `-device` | Add, change or remove a device in the daemon. |
| `+folder`, `~folder`, `-folder` | Add, change or remove a folder in the daemon. |
| `~option` | Set a Syncthing option. |
| `by hand:` | A step for you: a peer that the tool does not configure, a device not in the registry, or a pause that the tool does not own. |
| `review:` and `approval: --approve-changes <digest>` | A guarded policy change, and the digest that approves it. |
| `removal:`, `due:` and `approval: --allow-removals <digest>` | The removals of this run, and the digest that approves more than one. |
| `pending:` | A removal in its first step. |
| `paused:`, `blocked:` | A folder that is paused, or a change that apply refuses in this combination. |
| `kept on disk:` | The path of a folder that leaves the configuration. |

With `--config-json <capture>`, `plan` replays a saved copy of the daemon configuration and does not connect to the daemon. A capture is a JSON object with `options`, `devices` and `folders`. A capture has no ignore data, so the replay assumes an empty ignore list for each folder. A replay prints the configuration plan only: it runs no guard, and it prints no `review:`, `approval:` or `pending:` line.

### `apply`

`apply` computes the same plan, prints it, and then writes it. The order is:

1. Options.
2. Devices: add, rename, set addresses, pause or resume.
3. Folders: add, set type, members, versioning and flags.
4. Ignores.
5. Activation of each new folder.
6. Folder removals, then device removals.

It then reads the configuration back and compares it with the slice. A clean run ends with `read-back: clean`.

`apply` writes these parts of the daemon configuration:

- Each option that the registry lists.
- The name of the node and the name and addresses of each peer.
- For a new folder: ID, label and path.
- For every folder: type, members and versioning.
- Five folder flags, all set to `false`: `syncXattrs`, `sendXattrs`, `syncOwnership`, `sendOwnership` and `caseSensitiveFS`.
- The ignore patterns of each folder that is not `receiveencrypted`.

A new folder that is not `receiveencrypted` is registered paused. `apply` writes its ignores, compares the rules on disk and in the daemon, and only then activates the folder. If a run stops in between, the folder stays paused.

The example ignore set holds `(?d).fseventsd`, which is not a plain exclusion. So the first `apply` of the example on a node needs `--approve-changes` with the digest from `plan`.

Removal has two steps. A device that leaves the slice is paused at one serial and removed at a later serial. A member that leaves one folder is held at one serial and removed at a later serial:

```console
$ syncthing-converge plan --registry registry.json --node alpha
plan: node alpha  serial 9
~device phone paused: false -> true
pending: device phone <device ID> paused at serial 9; removed at a serial above 9
drift: 1 changes, 0 removals
```

`apply` keeps its state in `$XDG_STATE_HOME/syncthing-converge/` when `XDG_STATE_HOME` is an absolute path. Otherwise it uses `~/.local/state/syncthing-converge/`. `--state-dir` names another directory. The state holds the last applied serial, the pending removals and the pauses that `apply` made. The directory `ignore-backups/` inside it holds the previous bytes of each ignore file that `apply` replaced.

### Guards and refusals

A guard refusal exits 4, and the command sends no further write. Most refusals ask you to run `plan` again and review.

| Guard | Refuses when | Also in `plan` |
|---|---|---|
| State directory | The state directory is a symbolic link, belongs to another user, or is open to group or other users. | No |
| One apply at a time | Another `apply` of the same user is running. | No |
| Serial floor | The registry serial is lower than the last applied serial. | Yes |
| Sync root | A folder path resolves outside the sync root. | Yes |
| Adoption | The directory of a new folder is not empty and has no `.stfolder` marker. | Yes |
| Folder move | The daemon path of a folder is not the registry path. `apply` does not move a folder. | Yes |
| Promotion | A folder goes to `sendreceive` and the node is below 100 %, no other `sendreceive` member is connected with its index received, or the `receiveonly` folder is paused, not idle, or has local changes. | Yes |
| Tilde form | A Syncthing path starts with `~` in a form other than `~` or `~/...`. | Yes |
| Ignore backup | The backup directory is inside a synced folder, or it is not private. | In part |
| Removal budget | The run removes more than one device, one folder or one peer membership, and `--allow-removals` does not hold the digest from `plan`. | No, `plan` prints the digest |
| Policy approval | A versioning change can shorten retention or touch an existing version store, or an ignore change does more than append plain exclusions, and `--approve-changes` does not hold the digest from `plan`. | No, `plan` prints the digest |
| Stale digest | A digest differs from the current plan. | No |
| Ignores with a new peer | An active folder gets an ignore change together with a new member or a resumed peer. | No, `plan` prints `blocked:` |
| Changed since review | A device, a folder, an ignore file or a version store changed between the plan and the write. | No |

Other faults exit 3. The main ones are:

- The daemon does not answer in the `--wait` time, or it rejects the API key.
- The daemon address in the configuration is not loopback.
- The device ID of the daemon is not the registry ID of `--node`.
- A request is not in the API allowlist, or a request body holds a forbidden key.
- A daemon answer or an output line holds a control character, or an output line holds the API key.
- The state file is malformed or belongs to another node.

**API allowlist.** Every request passes one check before it leaves. The allowlist holds these paths only: `/rest/noauth/health`, `/rest/system/status`, `/rest/system/connections`, `/rest/config/options`, `/rest/config/devices`, `/rest/config/folders`, `/rest/db/ignores`, `/rest/db/status`, `/rest/db/completion` and `/rest/db/localchanged`. Requests use no proxy and follow no redirect.

**Forbidden keys.** No request body can hold a key named `gui`, `ldap`, `apikey`, `password` or `user`, in any letter case.

**Pause ownership.** `apply` resumes a paused device only when its own state records that `apply` paused it. A pause that you set by hand stays, and `plan` reports it as `by hand: ... remains paused`.

### What it never touches

- The GUI settings, the API key, and the LDAP settings.
- The device certificate and key.
- A device that the registry does not know, in `devices` or in `retired.devices`. Such a manually paired peer stays, and so does each folder shared with it.
- An option that the registry does not list. An option removed from the registry keeps its value in the daemon.
- Files in a folder. Removing a folder deletes its configuration entry and prints its path.
- A daemon whose GUI address is not a loopback address.

One removal needs care. A folder that the daemon has and the node's slice does not have is removed from the configuration when every member is a registry device. Syncthing can still propagate file changes and clean up versions after a configuration change.

A promotion also needs a connected `sendreceive` peer that has sent its index for the folder. A peer whose copy of the folder has never held a file sends no index. A deleted file still counts, because the index keeps its delete record. So `plan` and `apply` refuse to promote a folder that has never held a file on any connected `sendreceive` peer. This is by design: add a file on a `sendreceive` peer, wait for this node to receive it, then re-run `apply`. The refusal names each connected `sendreceive` peer with its `remoteState` and `sequence`.

Before you promote a `receiveonly` folder, stop local writers, rescan the folder in Syncthing and wait until it is idle. `apply` checks the indexed local changes twice, but it cannot see a file edit that the daemon has not scanned.

## Exit codes

`st-registry`:

| Code | Meaning |
|---|---|
| 0 | Success. |
| 1 | Refusal. One line on stderr names the invariant. The registry file is unchanged. |
| 2 | Usage error. |

`syncthing-converge`:

| Code | Meaning |
|---|---|
| 0 | `plan`: no change, or pending removals only. `apply`: converged, or the daemon did not answer and `--daemon-down-ok` is set. |
| 2 | `plan`: drift that `apply` can act on. |
| 3 | Error, including a usage error and a daemon that does not answer. |
| 4 | Refused by a guard. |
| 5 | `apply`: the read-back differs from the slice. |

## Secrets

The registry holds no secret. The one secret in this system is the Syncthing API key. For the two commands it stays on the node. The [exporter](#the-exporter) is the one exception.

`syncthing-converge` has no flag and no environment variable for the key. It reads the key from the `<gui>` element of a Syncthing `config.xml`, together with the GUI address. It uses the first of these files:

1. The file that `--config` names.
2. `$STCONFDIR/config.xml`, then `$STHOMEDIR/config.xml`, when the variable is set.
3. On macOS: `~/Library/Application Support/Syncthing/config.xml`.
4. On Linux: `$XDG_CONFIG_HOME/syncthing/config.xml` or `~/.config/syncthing/config.xml` when the file exists, else `syncthing/config.xml` under `$XDG_STATE_HOME` or `~/.local/state`.

On most nodes this is the daemon's own file, and you keep no other copy of the key. `plan --config-json` needs no key.

Some hosts need the key in a separate file, for example when another user runs the daemon. `--config` accepts a file that holds only the `<gui>` element:

```xml
<configuration>
  <gui tls="false">
    <address>127.0.0.1:8384</address>
    <apikey>0123456789abcdef0123456789abcdef</apikey>
  </gui>
</configuration>
```

Keep that file encrypted at rest with [sops](https://github.com/getsops/sops) and [age](https://github.com/FiloSottile/age). Encrypt it once for the age public key of the host. In these lines, `$AGE_RECIPIENT` is that public key, and `$key_dir` is a directory that only the user of the tool can read:

```console
$ sops encrypt --age "$AGE_RECIPIENT" --input-type binary --output converge-gui.xml.sops converge-gui.xml
```

On the host, sops decrypts it to a private file, and `--config` names that file. The tool itself does not call sops.

```console
$ (umask 077; sops decrypt --input-type json --output-type binary --output "$key_dir/converge-gui.xml" converge-gui.xml.sops)
$ syncthing-converge plan --registry registry.json --node alpha --config "$key_dir/converge-gui.xml"
```

The key in such a file must equal the key in the daemon's configuration. The tool only reads it.

## Deployment with Nix

The flake has one package, `syncthing-plane`, with both commands, the [exporter](#the-exporter) and the [read API](#the-read-api). It is also `packages.<system>.default`. The systems are `aarch64-darwin`, `aarch64-linux` and `x86_64-linux`.

Run a command from a checkout:

```console
$ nix run .#st-registry -- --registry examples/registry.json matrix
$ nix run .#syncthing-converge -- --help
```

Use the flake as an input of your own flake:

```nix
{
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  inputs.syncthing-plane.url = "<this repository>";
  inputs.syncthing-plane.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, syncthing-plane, ... }: {
    # Add this package to the package list of a host:
    # syncthing-plane.packages.${pkgs.stdenv.hostPlatform.system}.default
  };
}
```

The `follows` line makes the tool use your `nixpkgs`. Without it, your closure holds a second `nixpkgs`.

## Deployment without Nix

The tool needs Python 3.9 or later and uses the standard library only. It runs on macOS and Linux.

1. Copy these four files into one directory: `registry_model.py`, `st_registry.py`, `syncthing_converge.py` and `registry.schema.json`.
2. Run a command with `python3 -B <directory>/st_registry.py` or `python3 -B <directory>/syncthing_converge.py`.

The four files must stay together. Each script imports `registry_model.py` from its own directory, and the model reads the schema from beside itself. `-B` stops Python from writing a bytecode cache into that directory.

The [read API](#the-read-api) is one more file, `syncthing_plane_api.py`, in the same directory. It also needs `git`.

The [exporter](#the-exporter) is one file, `exporter/syncthing_exporter.py`. It uses the standard library only. It imports no other file of this repository, so it can live in any directory. Run it with `python3 -B <directory>/syncthing_exporter.py --config exporter.json`. Without Nix, a container needs an image that you build yourself, with Python and this file.

## A registry repository

A registry repository needs one data file, a copy of three tool files, and one check.

```text
registry.json
tools/registry_model.py
tools/st_registry.py
tools/registry.schema.json
tools/SHA256SUMS
ci/check.sh
```

`tools/` is a vendored copy from one commit of this repository. `tools/SHA256SUMS` pins it:

```console
$ (cd tools && sha256sum registry_model.py st_registry.py registry.schema.json > SHA256SUMS)
```

`sha256sum` is the GNU coreutils command. On stock macOS, use `shasum -a 256` in its place.

`ci/check.sh` verifies the pins, then checks the head against the merge base:

```sh
#!/bin/sh
set -eu
(cd tools && sha256sum --check --strict SHA256SUMS)
base="$(git merge-base origin/main HEAD)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git show "$base:registry.json" > "$work/base.json"
python3 -B tools/st_registry.py check "$work/base.json" registry.json
```

Run it on every pull request. The check needs no secret and no network. A pull request that changes `tools/` also changes what the check runs, so review such a change as a tool upgrade.

## The exporter

[`exporter/syncthing_exporter.py`](exporter/syncthing_exporter.py) is a read-only Prometheus exporter for the Syncthing REST API. It is separate from the two commands: it reads no registry and it changes nothing. One exporter can read many nodes.

The exporter is optional. The two commands and the read API run without it, and the read API reads no metrics.

Each scrape sends GET requests only, to four paths of each target: `/rest/system/status`, `/rest/system/connections`, `/rest/config/folders` and `/rest/db/status`. The exporter follows no redirect, and it uses no proxy from the environment or the system settings. A target that fails gives `syncthing_plane_target_up 0`, and the scrape still answers for the other targets. The `reason` label of `syncthing_plane_target_error` is `tls_error` for a TLS failure, and `connection_error` for a target that does not answer.

The exporter needs the API key of each target, so it is the one part that holds a key away from its node. The configuration file holds the name of an environment variable for each target, not the key:

```json
{
  "timeoutSeconds": 5,
  "targets": [
    {"name": "nas-a", "site": "site-a", "url": "http://nas-a.example.net:8384", "apiKeyEnv": "ST_KEY_NAS_A"}
  ]
}
```

```console
$ ST_KEY_NAS_A="$(cat "$key_dir/nas-a.key")" python3 -B exporter/syncthing_exporter.py --config exporter.json
```

A target can also name a `caFile`: a PEM file of certificates that the exporter trusts for that target, in place of the system CAs. It needs an `https://` URL. The exporter reads the file at start. It refuses to start when it cannot read the file, or when the file holds no certificate.

The exporter serves `/metrics` on `127.0.0.1:9174` by default, and it has no authentication. Keep it on loopback or on a private network.

Five limits apply to a target:

- With an `http://` URL, the API key travels in clear text. Use such a URL only on a network that you trust, for example a tailnet.
- With an `https://` URL, the exporter checks the certificate and the host name. It has no option to skip either check. By default it trusts the system CAs only, so the self-signed certificate that Syncthing makes for its GUI fails the certificate check. A `caFile` that holds that certificate passes the certificate check. On Syncthing v2.1.7, that certificate holds one name: the host name of the node. So the URL must use exactly that name. Any other name, for example an IP address, fails the host name check.
- `syncthing-converge` manages a node only when its GUI address is loopback. An exporter on another host can read such a node only through a reverse proxy on that node, for example `tailscale serve`. The proxy serves the whole GUI, not only the REST API, to every client that its network admits. `syncthing-converge` changes no GUI setting. No test in this repository reads a node through such a proxy.
- A loopback GUI refuses a request whose `Host` header is not loopback. A proxy that sets `Host` to the loopback address passes that check. A proxy that passes the client's `Host` header, as `tailscale serve` does, needs the GUI option `insecureSkipHostcheck`. That option turns off the Syncthing defence against DNS rebinding: a web page in a browser on the node can then reach the GUI on loopback, without the proxy. So with the option on, set a GUI user and password.
- Without such a proxy, a remote exporter can read only the nodes that you configure by hand, such as the NAS in the example. For a node that `syncthing-converge` manages, the other choice is to run the exporter on the node itself.

The exporter has three placements, the places where it can run:

1. On the Syncthing host, as a service or as a container on the host network. The exporter reads the GUI on loopback, so the key stays on its node, and the GUI host check passes. A scraper must reach the node. [`examples/exporter/compose.yaml`](examples/exporter/compose.yaml) is an example. With GUI TLS on, Syncthing answers an `http://` request with a redirect to `https://`, and the exporter follows no redirect. The certificate that Syncthing makes holds only the host name, so `https://127.0.0.1` fails the host name check. So with that certificate, a loopback URL needs GUI TLS off.
2. In Kubernetes on a private network. One exporter reads many nodes, so it holds every key. The limits above apply: a node that `syncthing-converge` manages needs a proxy that serves its GUI. [`examples/exporter/kubernetes/`](examples/exporter/kubernetes/) holds plain manifests and a NetworkPolicy.
3. As a service on another host, for example with the NixOS module below. The limits above apply.

A push mode is an open question, for a node that no scraper can reach, such as a laptop that travels. This repository does not build it.

The module docstring lists each metric and its labels. Each metric has the labels `target` and `site`.

On NixOS, use the module of the flake. The API keys come from a dotenv file with one `NAME=key` line for each `apiKeyEnv`. Write that file with your secret manager, for example sops, to a path outside the Nix store. The module refuses a path in the store.

```nix
{
  imports = [ syncthing-plane.nixosModules.exporter ];

  services.syncthing-plane-exporter = {
    enable = true;
    environmentFile = "/run/secrets/syncthing-plane-exporter.env";
    targets = [
      { name = "nas-a"; site = "site-a"; url = "http://nas-a.example.net:8384"; apiKeyEnv = "ST_KEY_NAS_A"; }
    ];
  };
}
```

On Linux, the flake also builds the exporter as a container image, for `x86_64-linux` and `aarch64-linux`. The image holds the interpreter, the CA bundle of nixpkgs and the exporter script. It holds no shell, and its config sets no `PATH`. It runs as user and group 65534. Build it on a Linux system, or with a Linux builder, and load it:

```console
$ nix build .#packages.x86_64-linux.exporter-image
$ docker load < result
```

The image runs the exporter with `--config /etc/syncthing-plane/exporter.json`. Mount your configuration file at that path. The user of the container must be able to read the file. A `caFile` names a path in the container, so mount each CA file too. In the image, the system CAs are the CA bundle of nixpkgs. Give the keys as environment variables, for example with `--env-file`. The exporter binds to loopback by default. So a container with its own network needs `--listen-address 0.0.0.0`. Arguments replace the default arguments, so they must name the configuration file again:

```console
$ docker run --rm --env-file exporter.env \
    -v "$PWD/exporter.json:/etc/syncthing-plane/exporter.json:ro" \
    -p 127.0.0.1:9174:9174 syncthing-plane-exporter:latest \
    --config /etc/syncthing-plane/exporter.json --listen-address 0.0.0.0
```

In rootful Docker or rootful Podman without user namespaces, user 65534 is also the user `nobody` of the host. A host process that runs as `nobody` may be able to read the keys in the environment of the exporter. It may also be able to send the exporter a signal. So give the container a user ID that no other process uses, for example with `--user`, or use rootless Podman.

This repository publishes no image to a registry.

[`examples/exporter/compose.yaml`](examples/exporter/compose.yaml) runs the image on the host network (placement 1). The container runs as user 10001, with a read-only root, no capabilities and `no-new-privileges`. Compose never pulls the image (`pull_policy: never`). The exporter reads the GUI at `127.0.0.1:8384`, and it serves `/metrics` on `127.0.0.1:9174`. Put `exporter.json` beside the compose file, and an `exporter.env` file with one `NAME=key` line for each `apiKeyEnv`. Then run `docker compose up -d`. A scraper on another host needs a different `--listen-address`: an address on a private network, which a firewall limits to the scraper.

[`examples/exporter/kubernetes/`](examples/exporter/kubernetes/) holds plain manifests for placement 2, with no Helm chart:

- a Namespace that enforces the `restricted` Pod Security Standard;
- a ConfigMap with the configuration;
- a Deployment that runs as user 10001, with a read-only root and no service account token;
- a Service on port 9174;
- a NetworkPolicy.

The manifests hold no Secret. Create the Namespace first, then the Secret from your dotenv file, then the rest:

```console
$ kubectl apply -f examples/exporter/kubernetes/00-namespace.yaml
$ kubectl -n syncthing-plane create secret generic syncthing-plane-exporter --from-env-file=exporter.env
$ kubectl apply -f examples/exporter/kubernetes/
```

The Deployment never pulls the image (`imagePullPolicy: Never`), so load the image into each node. To use a registry of your own, name the image there and set `imagePullPolicy: IfNotPresent`.

The Deployment runs the exporter as user 10001, not as 65534, the user of the image. A process on the node that runs as 65534 may be able to read the keys, for example a node exporter with the host PID namespace. If another process on the node uses 10001, set `runAsUser` and `runAsGroup` to a free ID.

The ConfigMap names `http://` targets. With such a URL, each key travels in clear text to its node, so use it only on a network that you trust. For `https://` to a self-signed certificate, add a `caFile` for each target, and mount the CA files in the pod. A certificate from a public CA, for example from `tailscale serve`, passes with the CA bundle of the image.

The NetworkPolicy admits one scraper on port 9174: pods labelled `app.kubernetes.io/name: prometheus` in the namespace `monitoring`. It lets the exporter reach DNS, and the targets on port 8384 in the range of its `ipBlock`. Edit the rules for your cluster:

- the scraper;
- the targets and their port: a proxy that serves a GUI can use another port, for example 443;
- DNS, when your cluster serves DNS from other pods or from another address than the `kube-dns` pods in `kube-system`, for example with NodeLocal DNSCache.

A NetworkPolicy has an effect only when the network plugin of the cluster enforces it.

[`dashboards/syncthing-plane.json`](dashboards/syncthing-plane.json) is a Grafana dashboard for these metrics. Import it and select your Prometheus data source.

## The read API

[`syncthing_plane_api.py`](syncthing_plane_api.py) serves the registry as JSON, read-only. It is the read API of the management plane (Starbase ADR 0048 decision 5). It reads the registry from a git checkout and contacts no Syncthing daemon.

```console
$ python3 -B syncthing_plane_api.py --registry "$registry_checkout/registry.json"
syncthing-plane-api: listening on 127.0.0.1:9175 (registry serial 7, commit 0123456789ab)
```

At start, the service:

- reads the registry file once;
- takes the commit from the HEAD of the file's git checkout;
- refuses to start when the file differs from that commit, is not committed, or fails a registry check. A refusal exits 2.

Two paths answer, to GET only:

| Path | Answer |
|---|---|
| `/v1/intent` | `serial`, `commit`, and the `devices` and `folders` of the registry as written |
| `/v1/matrix` | `serial`, `commit`, the sorted device names, and for each folder its members resolved to devices: the table that `st-registry matrix` prints |

Every answer names the commit that it was built from. A commit after start changes no answer; restart the service to serve it. A GET of any other path gives 404. Any method other than GET gives 405 on every path, HEAD included; a health probe must use GET. Each error reply is JSON and holds no request content.

The service writes no file, holds no API key, reads no Syncthing config and makes no name lookup. It runs `git` at start only. The packaged command names git from the flake's `nixpkgs`. Without Nix, git comes from `PATH`, or from the variable `SYNCTHING_PLANE_GIT`.

The service serves on `127.0.0.1:9175` by default, and it has no authentication. The registry holds no secret, but keep the service on loopback or behind a proxy that authenticates.

## Development

Run every check that the flake declares:

```console
$ nix flake check
```

The flake has four checks on each system:

- `tests` runs the whole suite with pytest;
- `package` starts the packaged commands;
- `scrub` runs the personal-data gate over every file;
- `module` evaluates the exporter module in a NixOS configuration.

On Linux, a fifth check, `image`, builds the container image and checks it.

To run the suite without the flake, you need Python with pytest and PyYAML. You also need these on `PATH`: `git`, Syncthing, OpenSSL, `docker-compose` and `kubectl-validate`.

```console
$ python3 -B -m pytest -q -p no:cacheprovider
```

Every fixture is synthetic. Some tests start a real Syncthing daemon on loopback in a temporary directory. Without `git`, the read API tests fail. A test that needs one of the other tools skips when the tool is missing. Set `ST_REQUIRE_SYNCTHING=1` to make a missing daemon or tool a failure; the flake check sets it.

[`tests/test_example_registry.py`](tests/test_example_registry.py) loads the example registry and runs the quick start, so the example stays valid.

### The personal-data gate

Every value in this repository is synthetic, and [`ci/scrub_gate.py`](ci/scrub_gate.py) keeps it so. The gate holds patterns only. It reads file content, file and directory names, and the target text of each link. It refuses these shapes:

- a device ID that [`ci/synthetic-device-ids.txt`](ci/synthetic-device-ids.txt) does not list, in upper or lower case, with dashes, spaces or no separator, and with `0`, `1`, `8` written for `O`, `I`, `B`;
- a tailnet name outside `example-tailnet.ts.net`;
- a private or link-local IPv4 address;
- an IPv6 unique local or link-local address;
- a home path for a user other than `operator`;
- an e-mail address outside the reserved example domains.

The gate exits 0 for no hit and 1 for a hit, with one line per hit. It exits 2 when it cannot read a file or list a directory, because then it cannot answer.

Run it before you open a pull request:

```console
$ python3 -B ci/scrub_gate.py
```

A pattern cannot know a real host name or folder name. It does not see an encoded value, a value split over two lines, a public address, a hardware address, an API key or a short device ID. Read your own change for those. When you paste command output, check it first: Syncthing names a new device after its host.

### Merging

A mirror publishes `main` to a public repository, so every commit message on `main` is public. No check reads a commit message: the gate reads the tree only, and a squash message is written at merge time.

Every change reaches `main` through a pull request. Do not push to `main` directly.

Every merge to `main` follows two rules:

1. Squash-merge with the title as the whole message. Add no body and no trailer. Then no branch commit message reaches `main`.
   - In the web merge form, clear the message box. The form fills it with a `Reviewed-on:` line that names the forge, with `Reviewed-by:` lines, and with the branch commit messages.
   - Through the API, send an empty message field.
2. Before the merge, run the gate over the title as it will land on `main`. The web form adds ` (#N)` to the pull-request title. Set `title` to that text:

```console
$ work="$(mktemp -d)"
$ printf '%s\n' "${title:?}" > "$work/title.txt"
$ python3 -B ci/scrub_gate.py "$work/title.txt"
$ rm -r "$work"
```

Do not merge while the gate exits 1 or 2. Change the title, then run the gate again. Then read the title for the values that a pattern cannot see.

## Licence

Apache License 2.0. See [`LICENSE`](LICENSE).
