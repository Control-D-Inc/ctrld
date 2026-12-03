# Runtime internal logging

## Purpose

ctrld writes its own log when the configuration sets no log file. The log gives Control D support and ctrld developers the evidence they need after a problem. Two of the three streams are files on disk. They keep their content across a restart and a self-upgrade.

## When it is on

Internal logging is on when these three conditions are true at the same time:

- ctrld runs in Control D mode, with the `--cd` flag
- The configuration sets no `log_path`
- Silent mode is off

When `log_path` is set, ctrld writes that file and starts no internal stream. The journal needs internal logging, so `log_path` mode has no journal.

## Streams and files

ctrld writes three streams. The debug file and the journal file live in the ctrld home directory, next to each other.

| Stream | Level filter | File | Desktop budget | Router budget | Survives a restart |
|---|---|---|---|---|---|
| Console | Notice and above. The `-v` flag adds the lower levels | stdout. The service manager can keep it, see [Redaction](#redaction) | none | none | Depends on the service manager |
| Debug | Every level | `ctrld.log` | 10 MB, 4 backup files | 5 MB, 1 backup file | Yes |
| Journal | Warning and above, plus every event with `journal=true` | `ctrld-journal.log` | 2 MB, 2 backup files | 1 MB, 1 backup file | Yes |

The `-v` flag changes the level of every stream, the files included. Without the flag, ctrld sets the level to debug and holds the console at notice. With `-v` the level is info, so no debug line reaches the debug file. With `-vv` the level is debug again, and the console shows every line.

The `--log-level` flag of `ctrld run` and `ctrld start` sets the level of the debug and journal files in place of debug, when there is no `-v`. A `log_level` key in the config wins over the flag, as it does for the `log_path` file. `QUERY` and `REPLY` lines are at info, so `--log-level notice` keeps DNS query names out of the files.

A backup file carries a number suffix. On a desktop the debug backup files are `ctrld.log.1` to `ctrld.log.4`, and `ctrld.log.1` holds the newest rotated content. The journal backup files are `ctrld-journal.log.1` and `ctrld-journal.log.2`.

Rotation is by size. A write that crosses the size limit rotates the file first. ctrld deletes the file beyond the backup count.

Each stream also keeps a memory buffer: 5 MB for the debug stream and 1 MB for the journal. These buffers serve `ctrld log tail` and the fallback path when a file cannot open. The files hold the history.

A restart deletes the memory buffers and keeps the files. The new process appends a header line, which marks the restart point inside each file. When the header would make a file larger than its size limit, ctrld rotates the file first, and the header starts the new file. If the file cannot move, the header goes to the end of the current file. After an open error, ctrld opens the file again and appends the header with no rotation, so that file can pass its limit by one header.

## Header and rotation events

Every debug file and every journal file starts with one JSON line, the header. ctrld writes the header when it opens a file at start and after every rotation. On an existing file at start, ctrld appends the header.

The message of the line is `Log header`. The line carries these fields:

- Build: `version` and `commit`
- Host: `os`, `arch`, `pid`, and `start_time`
- Mode: `intercept_mode`, `listeners`, `upstream_count`, and `upstream_types`
- Identity: `resolver_uid`
- Files: `log_files`
- Network: `network`, the network snapshot of the host

The header holds no provisioning token, no upstream endpoint URL, and no query name. `upstream_types` holds the type words, for example `doh` or `os`. `listeners` holds the listen addresses.

The `network` object holds the routes, the gateways, the interfaces, the resolvers, the link type, and the intercept state. It has no `default_route_interface` field. The runbook [Network-recovery diagnostics](network-recovery-diagnostics.md) lists every field of the object.

After each rotation ctrld logs one `Log rotated` event at info level, with the fields `file`, `bytes_written`, `first_event_at`, `last_event_at`, and `backups`. This event is a journal event, so it lands in the debug stream and in the journal.

## Network state events

The journal holds the events that describe the host network. `Network snapshot` renders the `network` object at start, at each accepted transition, and at each begin and end of a recovery.
A snapshot equal to the snapshot written last reaches no journal, and one snapshot per 60 s is the limit. A new default route and a new resolver set pass that limit. `Network interface changed`, `Network transition`, `Host woke`, `OS resolver set changed`, and `DNS configuration changed` name each change of the network. `Recovery begin`, `Recovery end`, `PF anchor list changed`, and `Tunnel interface changed` name the repair work.

AirDrop and virtual adapters produce a storm of network callbacks. ctrld puts these interfaces in a noise class. A delta that touches noise interfaces alone skips the handler. The first delta of a storm writes one `Network delta noise` journal line, and one more line covers each 10 minutes of the storm.

`Query health` grades the query path over a window of 15 minutes. It logs at each change between the classes `healthy`, `degraded`, and `failing`, and once every 15 minutes as a heartbeat. A class change reports after it holds for two reads of the window.

The runbook [Network-recovery diagnostics](network-recovery-diagnostics.md) lists every event with its trigger, its level, and its fields.

## Sampling of per-query errors

A broken network produces one error line per query. ctrld bounds this flood for each error class and each upstream. The first 5 lines in a 60 s window stay at error level. Later lines in the same window drop to debug level, so the debug stream stays complete. A run with `-v` holds every stream at info, and the debug stream then loses these lines.

When a window closes, ctrld logs one `Per-query errors sampled` summary at error level. The summary carries `class`, `upstream`, `count`, `suppressed`, and `window_s`. ctrld logs the summary only when the window suppressed at least one line.

An upstream logs one `Upstream state changed` event per transition. The down event is at warn level and carries `state` `down`, `failure_count`, and `reason`. The up event is at info level and carries `state` `up`, `down_for_ms`, and `failure_count`. Both are journal events.

## Configuration keys

Without `--log-level`, the `log_level` key does not change the internal streams. The debug file keeps every level, and the journal keeps the warnings, the errors, and the journal events. The `log_level` key changes the console output and the `log_path` file. The `-v` flag changes every stream, as the section "Streams and files" explains.

Two keys in the `[service]` section size the debug stream:

- The key `log_max_size_mb` sets the size limit of `ctrld.log` in MB. The default is 10 on a desktop and 5 on a router.
- The key `log_max_backups` sets the number of backup files. The default is 4 on a desktop and 1 on a router. The value 0 keeps no backup file.

Both keys also apply to the `log_path` file, which rotates the same way. The journal budget is fixed per platform.

A change to the keys takes effect with no restart. This includes the first start, when the keys come from the Control D API, and a managed configuration refresh. When the backup count decreases, ctrld deletes the extra backups of `ctrld.log`. ctrld does not delete backups of the `log_path` file, because that directory can hold files of other programs.

## Redaction

ctrld removes secrets from each log line before the line reaches a stream. This applies to the console, the `log_path` file, the debug stream, and the journal, on every platform.

The service manager can keep the console output on disk. The launchd service definition sends it to `/usr/local/var/log/ctrld.out.log`. systemd sends it to the system journal. The sysv and OpenRC scripts and the UbiOS script write it to a file in `/var/log`.

ctrld replaces these values with `[redacted]`:

- The userinfo, the path, the query, and the fragment of each URL, for every scheme
- The first label of a `*.dns.controld.com` or `*.dns.controld.dev` host, which is the resolver ID
- The resolver UID, the UID part of a `--cd` value of the form `<uid>/<client ID>`, and the provisioning code

The host and these values match in every letter case, because a resolver can change the letter case of a query name.

A value with fewer than 6 characters stays, because it also matches the keys of a JSON line. The header shows only the first 4 characters of the resolver UID in `resolver_uid`. An upload sends the UID with its request, so support can match the upload to the device.

The error text in the answer of `ctrld log send` gets the same redaction. Two help links stay whole. They are the links to the community.ui.com pages about Content Filtering and DNS Shield. `ctrld start` prints them on EdgeOS and UniFi routers.

ctrld does not change the lines that a file already holds. A file that an older ctrld wrote can still hold secrets. The logger does not write to stderr, and ctrld does not redact it. The Go runtime writes a panic there, and launchd keeps it in `/usr/local/var/log/ctrld.err.log`.

## Uploads

`ctrld log send` uploads the log to Control D. The body holds these parts, in this order:

- One header line rendered at send time, with the field `trigger` set to `send`
- The newest 10 MB of the debug files, oldest file first, cut at a line boundary
- The marker `=== LOG_END ===`
- Every journal file, oldest first

The `network` object of the send-time header comes from a fresh read of the interfaces and of the route table. The resolvers come from the list that ctrld stored at its last resolver initialization, not from a fresh read. `ctrld log send --full` sends every debug file in place of the newest 10 MB. The reported size equals the number of bytes uploaded.

`ctrld log view` prints the same composition on the terminal and takes the same `--full` flag. ctrld accepts one upload per minute. The body is plain text without gzip.

In `log_path` mode the body holds the send-time header, then the `log_path` file and its backup files, oldest first. This body has no marker and no journal.

`ctrld log tail` follows the live debug stream and prints each new line, journal events included.

## Standard-user uploads on macOS

Administrator opt-in `service.allow_unprivileged_log_send` defaults to `false`.
See the [configuration and activation requirements](config.md#allow_unprivileged_log_send).
Enabling it allows **all local-user processes** to request machine-wide diagnostic
uploads. Diagnostics can include other users' activity. It does not expose log
contents to the requester and is not a general authorization framework.

The CLI connects directly to `/private/var/ctrld-log-send/send.sock`, without
checking the user's launchd service status or searching their home directory.
Its root-owned protected parent and connected peer credentials are checked.
The daemon creates the leaf directory without changing existing ancestor
permissions. It does not use macOS's group-writable `/private/var/run`.
The separate socket permits only a bodyless `POST /log/send`, with no query
parameters. Its responses contain status codes only. It cannot select files,
identity, upload destination, commands, or configuration. The administrative
socket remains restricted to mode 0600; `--full` still requires elevation.

Unlike privileged uploads described above, delegated uploads use only checked,
file-backed source snapshots: up to 10 MiB of newest debug bytes and, in internal
logging mode, up to 6 MiB of journal bytes separated by `=== LOG_END ===`.
There is no fresh send-time header, network-command collection, memory fallback,
or line-boundary scan. Existing file headers remain in the retained bytes.
Source/config trust is checked again for every attempt. Unsafe sources fail closed
instead of being skipped. The daemon fixes the device identity and destination.
Trusted empty logs do not prevent socket startup, but an upload requires actual
log bytes; the separator alone is not an upload.

Both privileged and delegated sends share one single-flight gate. The gate is
reserved before collection, and every admitted attempt, successful or failed,
starts a one-minute cooldown on completion. Reloading logs does not reset it.
Delegated requests have a five-minute operation deadline, short header/read
timeouts, bounded headers, at most eight accepted connections, and no keep-alive.
Admitted attempts record caller UID and outcome, without log contents or API error
text. Rejected/malformed/cooldown requests do not produce a per-request audit log,
so local callers cannot force diagnostic rotation by flooding rejections.

Refusals and recovery:

- `log send --full requires administrator privileges`: use the administrator path.
- `log send unavailable: ask an administrator ...`: the opt-in socket may be
  disabled, unavailable, unsafe, or absent on an older daemon. Have an administrator
  check configuration and restart; the CLI never falls back to a user-owned socket.
- `log send busy or cooling down; retry after one minute`: wait for the current
  operation and its cooldown; parallel callers do not bypass the shared limit.
- `administrator must check configuration and log permissions`: the opt-in was
  removed or config/log trust checks failed. Correct the protected paths as admin.
- Other failures return a generic message directing the administrator to the
  daemon log, without returning upload payloads or upstream credentials.

### Native macOS validation

Before release, verify default-off, enable/restart, disable-before-restart,
restart socket removal, shutdown during upload, standard-user success, `--full`
refusal, privileged command compatibility, older/unavailable daemon behavior,
forbidden direct IPC, and socket impersonation. Verify root-owned default service
paths and actual Darwin peer-credential/ACL syscalls, including extended-ACL
refusals. Linux tests and Darwin cross-compilation do not satisfy this gate.
Automated boundary tests use only temporary synthetic files/sockets and upload
stubs; they do not run service, DNS, or PF operations or upload real diagnostics.

## Notes

- Internal logging is not a replacement for a configured `log_path` file in production.
- The journal is small on purpose. It keeps the events that describe a problem, not the events of each query.
- Support reads the upload without access to the host. The header line names the build, the mode, and the network, so support does not have to ask for them.
