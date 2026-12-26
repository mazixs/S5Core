# Service logs and retention

See [session boundaries and visibility](session-privacy.md) for what
the client, network, frontend, server and destination can observe.

Set `LOG_PRIVACY=minimal` on each standalone s5client and s5core process
whose service logs you plan to collect. Restart that process to apply the
setting. `LOG_LEVEL` can still be changed independently. A nonempty
unrecognized privacy value selects minimal output and produces a warning.
The default `normal` keeps the client's local troubleshooting fields,
including destinations and the upstream address.

In minimal mode, the JSON and console handlers retain time, severity,
selected constant event names, short failure categories, setup and
transfer counters and selected UDP path state. The same filter applies
at debug level. Unknown messages become `Service event`. Unknown fields,
arbitrary error strings, account and connection identifiers, route
patterns, filenames and endpoint addresses are omitted. Without connection
IDs you cannot join client and session journal records. Timing, packet
counts and volume can still correlate activity.

## Inventory

| Store | Contents and limits | Operator action |
| --- | --- | --- |
| Standard output and error | Normal client service logs can include destinations. The supervisor or container runtime controls retention. | Set limits on the external collector. Check its own labels before sharing logs. |
| Client `LOG_FILE` | Optional. Archives the previous run. Default rotation is 10 MiB and 40 archives. `LOG_KEEP=0` keeps every archive. | Set a bounded count and use a private directory. Switching modes leaves old files unchanged. |
| Server session journal | Off by default. When enabled it can contain account names and destination prefixes. Defaults are 20 MiB, 10 archives and 168 hours for rotated files. | Keep `SESSION_LOG=off` unless needed. `SESSION_LOG_DST=none` removes the network, while the account remains. The service log filter never edits the journal. |
| Metrics | Aggregate counters, bounded labels and build information. The scraper controls storage time. | Restrict access to the metrics endpoint. Inspect scraper-added instance and network labels. |
| Latency incidents and traces | Off by default. The private incident directory has a 256 MiB budget and a 256 MiB free-space reserve. Automatic incidents can rotate. Manual incidents require operator review. | Give runs opaque names. Keep raw traces private. Remove resolved incidents under your retention policy. |
| Account database | Persistent user records, credentials, quotas and traffic totals. Reload and validation errors use zero-based record positions where available. | Restrict permissions and backups. Never attach the account file to an incident. |
| Other services | Router, reverse proxy, DNS service, crash dumps, SDK loggers and capture tools have independent outputs. | Check their own policies. Service log settings do not sanitize them. |

## Interrupted writes

The server checks the final JSON record before reopening its session
journal. If the record is invalid or has no terminating newline, the server
archives the damaged file under the normal retention policy, starts a new
file and sets `prev_unclean`. A partial `process_stop` cannot mark a clean
shutdown. Existing complete journals still support appending.

The UDP measurement tool reports output errors to the caller. A full
disk ends the run so missing measurements cannot pass as a complete
report. Its optional log contains test identifiers and addresses. Keep
the file private and set a retention period before recording.

## Local verification

A two-host Linux fixture exercised TCP and UDP, a rejected password, a full
outage and recovery. With minimal output and debug logging, the two server
streams, two client consoles and two client files contained no test account
names, ingress or destination addresses, or connection identifiers. Counts
of completed connections and failed setups remained available. A separate
test covers nested attributes, arbitrary messages and wrapped errors.
Review any support bundle before distribution.
