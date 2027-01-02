# S5Core development backlog

This is the single queue for open development work. The baseline is
`b9c2165` (after 2.4.0). Earlier plans, audit checklists and field notes
preserve the original evidence. Track changes of status here. No release
or deployment is implied.

- **Build** means an implementation and regression tests are needed.
- **Verify** means check existing evidence first, then run only missing cases.
- **Investigate** means reproduce or measure before deciding on a fix.
- **Proposal** requires a design decision before implementation.

[Integration PR #91](https://github.com/mazixs/S5Core/pull/91) includes
the work in #77 through #90 and the subsequent fixes. The component PRs
overlap. Use #91 for one integration review.

On the integration branch, 36 of 54 tracked items have
[local acceptance evidence](#completed-local-acceptance). The remaining 18 include
3 Investigate, 2 Proposal, 13 Verify. Field checks use isolated candidates. Deployment decisions remain outside this review.

### Integration snapshot for 2026-12-22

`cfb13a1` is the tested code revision. `0d56409` adds the Windows findings.
The [Linux job](https://github.com/mazixs/S5Core/actions/runs/50929325451)
reported 1,432 passes, zero failures, 14 skips and 80.2% coverage. All 14
[skips passed separately](../bench/local-reports/s5core-arm64-20261222/regression.md)
on the same code. Seven needed Linux network
namespaces, three needed an uninstrumented allocator, one needed Windows
file locking and three needed explicit benchmark fixtures. All seven
ohmyGO stages passed. The expanded audit still reports 248 warnings.
The [final CI run](https://github.com/mazixs/S5Core/actions/runs/50931928374)
passed all three jobs with 80.3% coverage and the same 14 skip reasons.

The previous 34 open entries included 13 proposals. The integrated
[client](guides/sdk.md#explicit-routes-through-multiple-servers) and
[session](guides/sdk.md#bidirectional-sessions) SDKs keep extra hops,
session continuity, bidirectional services, isolated streams, reverse
forwarding, multipath and key renewal separate from normal proxy ports.
[Automatic recovery](benchmarks/automatic-recovery-2026-12-21.md) applies
to shared listeners without a separate game profile. Packet duplication
and FEC remain off given the cost in [controlled tests](benchmarks/game-loss-recovery-2026-12-21.md).
The test profile names in earlier notes are research labels only.

The [local router bundle](../bench/local-reports/s5core-arm64-20261222/README.md)
records the saved files, backups, inactive DNS variant, stock Mihomo,
the separate local patch and the limits of each measurement. No binary
upgrade or router service restart was part of the offline acceptance.

| Outstanding evidence | IDs in the open tables below |
| --- | --- |
| Login, normal movement, mixed load, path changes, loss and MTU | DNS-05, GAME-01 through GAME-05, GAME-08 |
| Two-way voice and socket handoffs | GAME-09, NET-08 |
| Socket attribution, an upload stall, exit routing, recovery and rollout counters | GAME-07, NET-01, NET-02, NET-04, NET-09 |
| Measurements on physical networks and small devices | PRIV-06, ENG-05 |
| Decide only with new evidence on queue markings or service profiles | GAME-10, Б-1 |

### Earlier measurements and fixes

Earlier component timings below describe the revisions named in each
entry. Use the linked integration results for the current behavior.

- [Game measurements](benchmarks/game-port-pairs-2026-12-21.md) used 18
  pairs of UDP ports and 23,040 application echoes per path. On a
  lossless 50 ms link, rejected route candidates used to leave three false
  gaps per association. With `02922cf` they leave none. One induced drop
  after transmission still counted as lost and 639/640 echoes arrived.
- [Reply source selection](guides/network-incidents.md#checking-the-udp-reply-address)
  at `cd9c560` reports a missing Linux packet destination on wildcard
  listeners. A connected client timed out when the reply used the wrong IP.
- At `a3beca0` log reopening and compression reject named pipes and resume
  when normal files are available. At `ba2bfc1` the HTTP measurement tool
  rejects redirected and malformed probes and limits detached socket setup.
  All ten local scenarios succeeded both directly and through S5Core.
- The [pinned Go audit](guides/testing.md) includes the four source
  directories omitted by the tool's interpretation of root-level ignores.
  The project uses one local Go skill from boracomet/ohmyGO.

DNS-03 and DNS-04 now have local evidence. Schedule DNS-05, GAME-01
and two-way voice acceptance with the operator after the offline checks.
For closure, replace the open row with
a link to the decision or implementation and its acceptance evidence.
Keep the ID stable. A local pass cannot close a WAN or hardware check.

## DNS and ingress recovery

[Failure matrix](plan/gaming-dns.md) · [Configuration](guides/configuration.md) · [Ingress implementation](../internal/s5client/ingress.go)

Local progress on DNS-01/02: the [WSS loopback test](../internal/s5client/ingress_integration_test.go)
reaches a second backup while preserving TLS identity and an established stream.
The [timing test](../internal/s5client/ingress_retry_test.go) covers a silent primary
and first backup. The [UDP queue test](../internal/socks5/udp_dispatch_test.go)
covers numeric IPv4 and IPv6 destinations encoded as names during DNS overload.

On Linux with [PR #77](https://github.com/mazixs/S5Core/pull/77) at
`8c7095f`, a fresh client faced a silent primary, a refused first backup
and a reachable second backup. A dummy default route kept the test isolated.
The first TCP echo took 10.66 s with defaults and 5.19 s with client
`DIAL_TIMEOUT=2s`. A separate cold UDP run with that setting took 5.18 s
to the first echo over TCP, then used verified native UDP. Short dial limits
also affect WSS setup. These single runs do not justify a shorter default.
The client resolver saw no queries before an explicit system lookup.
The server resolved the SOCKS hostname from its hosts file. The system
lookup timed out and both established TCP streams kept working.
The [three-network follow-up](benchmarks/dns-ingress-2026-12-21.md)
used separate namespaces for client, exit and destinations, with a
dummy default route and explicit physical ingress pins. With a 1.5 s
dial timeout, obfs and WSS used the second alternate in 4.74–4.82 s on
fresh TCP-first and UDP-first runs. A wrong certificate name failed.
The [full-tunnel follow-up](benchmarks/dns-ingress-2026-12-21.md#full-tunnel-follow-up)
replaced the dummy route with a live Linux TUN adapter and Mihomo.

[PR #77](https://github.com/mazixs/S5Core/pull/77) at `4779eac` adds
the optional loopback s5dns forwarder. Primary failures, per-question
SERVFAIL, positive caching, simultaneous lookups, recovery probes and
tunnel loss have local checks. With a silent primary DoH endpoint and
ingress, a refused first backup and a working second backup, a cold
query against an isolated TLS fixture took 12.23 s with defaults, 6.73 s
with a 2 s dial limit and 4.46 s with the integrated low-latency listener.
The next cached query took under 1 ms. The local resolver saw no queries.
The test rejected the private suffix, stripped ECS and returned SERVFAIL
when the client stopped. These are individual samples. A caller with a
short deadline can give up before the cold connection succeeds.

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| DNS-05 | Verify | The [full tunnel](benchmarks/dns-ingress-2026-12-21.md#full-tunnel-follow-up) handled two silent ingress IPs and stalled primary DNS. The [three-member Mihomo group](../examples/mihomo/README.md#two-transports-on-the-first-host) handled complete host loss with no direct route. A different host answered through its own client even when all three primary IPs and primary DNS were silent. With [ordered IP recovery](benchmarks/dns-ingress-2026-12-21.md#a-silent-wss-spare-during-ingress-failure) at `cfb13a1`, two silent addresses left TCP and UDP working on the third in 2.764 s instead of 11.124 s. A full outage cost 6 SYNs instead of 74 in two application bursts. The [private ARM64 report](../bench/local-reports/s5core-arm64-20261222/README.md) includes the separate [Mihomo candidate](../bench/local-reports/mihomo-20261222/README.md), DNS observations, timings and archive checksums. With a remote-only health hostname, a [cold start](../bench/local-reports/s5core-arm64-20261222/README.md#cold-boot-with-a-hostname-for-the-health-check) on stock Mihomo reached the second exit in 3.953 s despite silent primary IPs and unavailable local DNS. On the staged router, verify actual match login and recovery with both DNS traces after activation is authorized. |

## Games, voice and transport

[Original gaming plan](plan/gaming-dns.md) · [Long sessions](plan/gaming.md) · [UDP work](plan/game-fixes.md) · [Native UDP review](plan/native-udp-review.md) · [Field findings](plan/draft.md)

[PR #78](https://github.com/mazixs/S5Core/pull/78) adds a zero-loss jitter
scenario and per-path gap percentiles, late ticks and reordering. All nine
local cells returned all 3,840 echoes each. Injected 100 ms delay spikes
produced four gaps over 100 ms per path, including the direct control.
This covers the controlled timing part of GAME-01.
The WAN baseline remains open.

[PR #81](https://github.com/mazixs/S5Core/pull/81) at `9151844`
originally added two opt-in game listeners and fixed fallback writes after shutdown.
The [automatic path](benchmarks/automatic-recovery-2026-12-21.md) now
replaces the profile, server MTU switch and early egress switch. The
following measurements describe the earlier listeners.
At 64 Hz with 50 ms link RTT, each mode returned 3,840 of 3,840 packets
on the clean and jittered links. During one 12 s native outage the maximum
gap was 1,187 ms for ordinary native UDP, 595 ms for low-latency and
1,063 ms for stable-route. Injected delay spikes caused 3.36% late ticks
without loss. Saturating a 3 Mbit/s FIFO produced roughly 743 ms p99 RTT
in all modes. Wake and load tests did not declare the native path lost.
The results support testing dedicated listeners, keeping the general
default intact. They do not measure an actual game server.

The [TCP load comparison](benchmarks/tcp-game-queue-2026-12-21.md)
in [PR #78](https://github.com/mazixs/S5Core/pull/78) recorded
2,304/2,304 echoes for each of six runs. Under a 3 Mbit/s FIFO,
low-latency TCP p99 reached 1,402 ms during uploads. On FQ-CoDel
it fell to 55 ms. Confirm the bottleneck and actual access link
in GAME-01. The test did not change a real router.

[PR #86](https://github.com/mazixs/S5Core/pull/86) records
[continuous traffic, burst and size results](benchmarks/game-recovery-2026-12-21.md).
In GAME-03 each profile kept a single exit port across two one-way
interruptions, two switches to TCP and two returns to native. With a
2.4 Mbit/s echo in each direction the longest pauses were 707 ms for
low-latency and 1,024 ms for stable-route. This did not reproduce an
application login after an exit IP change. For GAME-08, both profiles
delivered all payload sizes from 1,001 to 1,400 bytes in both directions
under loopback conditions. The mobile and filtering WAN checks remain.

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| GAME-01 | Verify | [TCP queue baseline](benchmarks/tcp-game-queue-2026-12-21.md) and [private timing report](../bench/local-reports/aion2-20261218.html) (local only). In 526 s of AION2 TCP, 21 outbound and two inbound gaps between new payloads exceeded 100 ms. During the longest outbound gap (712 ms), 14 inbound data packets and ten outbound ACKs continued. In the [second private report](../bench/local-reports/aion2-20261222.html) (local only) all six outbound gaps over 500 ms still had inbound data and ACKs. The two longest (2.54 s and 2.28 s) coincided with loading. The only inbound gap over 100 ms lasted 101.8 ms. Local TCP does not establish WAN loss or frame timing. The [opt-in read wait report](guides/operations.md#tcp-read-waits) at `5afcd01` located independently imposed 712 ms application and 219 ms destination pauses within 1 ms on both peers. Correlate frame times, routing and outer TCP counters on the next game run. Alternate direct, current and candidate runs. Repeat З5/З6 for an hour on lossy Wi-Fi or mobile. Repeat the [paired У-5/У-6 measurements](benchmarks/game-port-pairs-2026-12-21.md) on the WAN with independent port pairs and interval estimates. The historical WAN p99 gap was 1.085 ms against a 1 ms goal. Record p50/p95/p99, tick gaps, missed deadlines, stalls, CPU, bytes and jitter at zero loss with idle and saturated links. |
| GAME-02 | Verify | [PR #89](https://github.com/mazixs/S5Core/pull/89) covers reply queue recovery on native fallback. All 2,700 burst and 1,125 long-path replies arrived. A severely overloaded downlink still had p95 over 2 s. Compare the automatic listener on GAME-01 paths, especially game TCP under bulk load and handoff. Reject starvation, extra disconnects or repeatable clean-path regressions. |
| GAME-03 | Verify | [Stable-route checks](benchmarks/game-switch-2026-12-21.md) in both directions and after returning, with different and shared exit IPs, delivered 17,920/17,920 ticks. First UDP on return took 7.35-9.03 ms. The 56-second delay did not recur on the transport fixture. Verify actual match actions, instance selection and application recovery around both handoffs. |
| GAME-04 | Verify | [Adaptive parity](benchmarks/game-loss-recovery-2026-12-21.md) reduced burst misses by only 0.087 percentage points at 25% extra payload. A [two-tunnel run](benchmarks/game-loss-recovery-2026-12-21.md#two-isolated-tunnels-with-a-wire-budget) with MTU 1280, variable sizes and an instrumented receiver recovered 15 of 64 losses on time on independent paths and zero with a shared outage or slower backup. Extra TX was 24.49-24.58%. Keep redundancy off. Field use would require truly independent paths and a common receiver that deduplicates before delivery. |
| GAME-05 | Verify | [Automatic server port retry](benchmarks/udp-region-probes-2026-12-21.md) restored 12/12 short checks versus 0/12. The previous socket accepted late replies after 890 ms in twelve concurrent sessions with no cross-session delivery. Check real discovery and delayed replies in a match. |
| GAME-07 | Investigate | [Single-vCPU Linux](benchmarks/automatic-recovery-2026-12-21.md#single-vcpu-check) delivered 10,800/10,800 per mode under real background load with no receive buffer errors. The deployed DE namespace still logged 174,087 drops across 134 one-minute reports in 96 h. [Socket pressure checks](benchmarks/automatic-recovery-2026-12-21.md#per-socket-pressure) on the same hardware delivered 2,450/2,450 on two adjusted sockets against 1,821/2,450 on a control. Identify the affected production socket on recurrence. |
| GAME-08 | Verify | У-0/М-3. [Game MTU runs](benchmarks/game-tcp-mtu-2026-12-21.md) covered 1,001, 1,300, 1,364 and 1,400 byte payloads on isolated IPv4 and IPv6 links. With no PTB at MTU 1400, limiting the outer TCP segment raised delivery from 700 to 1,600 of 1,600 per direction. The server option also recovered both directions with the earlier client. In [receiver-verified transfers](benchmarks/game-tcp-mtu-2026-12-21.md), gaming carried 8/8 transfers of 512 KiB at MTU 1400 with feedback suppressed, default 0/4 and direct 0/12. In [mixed-version tests](benchmarks/automatic-recovery-2026-12-21.md#client-and-server-version-combinations), with the latest client both old and current servers returned 150/150 mixed UDP replies. The previous clients lost eight per run even with a current server. Upgrade the client first. Repeat on the real A/B, mobile and filtering-network paths, recording both directions and direct controls. |
| GAME-09 | Verify | A short 2026-12-22 local connection sample carried transport traffic but no outgoing audio. Run several real Discord sessions of at least two hours with speech, silence and normal Mihomo traffic. Verify both audio directions and sustained UDP, correlate outages with gateway events and session logs. See [audit follow-up](reports/code-audit-followup-2026-10-05.md). |
| GAME-10 | Proposal | [CS4 under upload](benchmarks/tcp-game-queue-2026-12-21.md#does-marking-udp-help-tcp-game-updates) reached the ingress intact. FIFO with CS4 still had UDP p99 of 769.85 ms. Giving CS4 priority left TCP p99 at 1,471.85 ms. Unmarked FQ-CoDel kept both below 56 ms. Leave global marking off. Verify WMM mapping, contention and the effect on other traffic on a physical Wi-Fi link. See [deferred work](plan/v2.3.md). |

## S5Veil sessions and routing

[Extension scope](plan/README.md#proposed-s5veil-extensions) · [Wire format](veil-spec.md)

The [new SDK](guides/sdk.md#bidirectional-sessions) implements these
extensions independently of the ordinary listener. See the [local checks](#completed-local-acceptance)
and ENG-05 for remaining hardware measurements.

## Privacy and observability

[Privacy requirements](plan/privacy.md) apply to all profiles, transports and proposed extensions.

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| PRIV-06 | Verify | [Seven baseline workloads](benchmarks/session-workloads-2026-12-21.md) and [three WSS follow-ups](benchmarks/session-workloads-2026-12-21.md#per-connection-early-frame-counts) include R4-12 per-session early frame counts. All 30 early connections completed setup. Repeat on physical paths. Keep endpoint classification, website challenges and exit reputation separate. Publish aggregates and performance costs only. |

## Reliability, compatibility and field acceptance

[Defect history](fix-plan.md) · [2.3 RC5](plan/v2.3-rc5.md) · [2.3 RC6](plan/v2.3-rc6.md) · [2.3.0](plan/v2.3.0.md) · [2.4 RC4](plan/v2.4-rc4.md) · [Setup measurements](benchmarks/connection-setup-2026-10-06.md)

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| NET-01 | Investigate | WAN-UP-01 and Ч-11. [PR #84](https://github.com/mazixs/S5Core/pull/84) adds sender wait counters on Linux and Windows. A [slow lab upload](benchmarks/upload-window-2026-12-21.md) spent 95.9% of busy time limited by the receiver without retransmissions. Capture the WAN sender counters and wait profiles alongside alternating direct and tunneled transfers. [Ten controlled scp uploads](benchmarks/upload-window-2026-12-21.md#rechecking-the-261120-byte-offset) succeeded with concurrent UDP. The first 261,120-byte progress step followed the SFTP buffer size, including on the direct route. The historical six-minute stall remains unexplained. |
| NET-02 | Verify | [PR #84](https://github.com/mazixs/S5Core/pull/84) checks Windows route selection at startup and on status. PowerShell 5 and 7 fixtures covered preexisting pins, a different uplink and rollback on a loop. [Server exit detection](guides/network-incidents.md#checking-for-an-extra-hop) at `773f0fc` identified a router sending TCP, native UDP, both or neither through a second exit across 1,200 obfs and WSS exchanges. Client routes looked physical in all four cases. For Ч-12 confirm real full-tunnel paths with independent observations at the router and receiving server. |
| NET-04 | Verify | [Recovery reference](guides/network-incidents.md#recovery-reference-from-2026-12-21) in [PR #84](https://github.com/mazixs/S5Core/pull/84). Both half-close orders preserved final writes. A two-way cut ended the affected stream in 45.4-45.8 s as parallel TCP and UDP continued. Abrupt server death closed both controls within 35 ms. At `6c75a0a` an interrupted stop record was archived byte-for-byte, the next start reported `prev_unclean=true` and the new journal contained two valid records. At `4a2037e` deadline failures before relay end the association cleanly, a locally closed Linux spare is rejected and an early peer close still preserves final data. At `165cba6` unsupported read deadlines no longer leave a half-closed stream stuck. Revocation cannot lengthen an existing idle budget. Repeat over WAN including application retry time. |
| NET-08 | Investigate | Ч-39. The [UDP handoff comparison](benchmarks/voice-handoff-2026-12-22.md) delivered every echo after readiness. On the last two WSS switches the first reply went from 296-297 ms to 150-152 ms. Misses over 100 ms fell from 31 to 10 of 500. Voice NACKs and actual speech remain unmeasured. Compare the first five seconds after each socket change with steady traffic during GAME-09. |
| NET-09 | Verify | R4-15 and [rollout follow-up](plan/v2.3-audit-fixes.md). The [archived router day](#historical-rollout-evidence) reconciles exactly. Real Linux/Mihomo session evidence is missing. Confirm peer versions and the same 24-hour counters for any new rollout. Do not redeploy historical candidates. |

### Historical rollout evidence

Local archive review on 2026-12-21. Keep the underlying records private.

- The 2026-10-06 RC4 archive identifies clean source `254f5128002e`.
  The installed ARM64 process digest matches the archived client and
  its manifest. The installed Linux amd64 server digest matches the
  executable inside the archived container image. Its metadata names
  the same source revision. The standalone server is a different file.
  The manifest labels the Go launcher 1.26.0. Embedded build metadata
  on the actual binaries identifies Go 1.26.8.
- The first complete contiguous set of 1,440 one-minute summaries
  on the October 6 router boot ends at 2026-10-07 22:01 UTC. All
  48,346 TCP closures reconcile to individual records (43,662 app,
  4,643 server, 36 timeout, 5 tunnel_error). All 509 UDP closures
  were attributed to the application. No other close categories and
  no setup failures in this window. Other days did have dial failures.
- Windows logs labelled v2.4.0-rc4 on November 11 span about seven
  hours with 5,937 two-way TCP sessions and 5,218 two-way UDP
  associations. Two Linux samples with that version label on October
  14 contain only five two-way TCP sessions and nine two-way UDP
  associations. Neither a version string nor a packaged binary proves
  the running hash or a sustained Mihomo session.
- [Rollback reference](reports/v2.4-rc1-rollout-2026-10-04.md).
  Retain the exact previous image, executable, routes and matching
  configuration. If the route or session checks regress, restore the
  prior pair and verify the running hashes, HTTPS and two-way UDP.
  A historical pass gives no acceptance for today's draft code.

## Engineering and platforms

[October audit](plan/code-audit-2026-10-05.md) · [Publication checks](reports/publication-validation-2026-10-09.md) · [MIPS](plan/mips.md) · [Earlier results](plan/result.html)

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| ENG-05 | Verify | MIPS З7. Run physical hardware tests beyond QEMU and cross-builds. Include weak ARM without AES acceleration. Record cipher, throughput, latency, CPU, RSS and binary size before enabling costly options. |

## Existing transport work

The original notes follow for historical context. See completed work
below for the current status of the listener changes.

| ID | Stage | Work and completion criteria |
| --- | --- | --- |
| Б-1 | Proposal | Leave service-specific profiles out of the default tunnel. The [synthetic WSS measurements](benchmarks/session-workloads-2026-12-21.md#per-connection-early-frame-counts) provide no evidence that one would help. Reconsider after PRIV-06 only with a documented need on an operator-controlled domain. |

## Completed local acceptance

- ENG-01. [PR #84](https://github.com/mazixs/S5Core/pull/84) covers PowerShell
  5 and 7, temporary paths, process identity and synthetic secrets. In the
  [Windows socket and tun2socks tests](benchmarks/windows-client-2026-12-22.md),
  1,024 unacknowledged bytes timed out in 45.037 s with a 45 s setting and
  5.041 s with a 5 s control. The v2.7.0 stack answered all 12 ICMP requests
  with no uplink. The CLI has no switch to suppress replies. This used the
  Windows I/O endpoint in memory. Gameplay remains under GAME-01.

- PROTO-02, PROTO-03 and PROTO-04. The [bidirectional SDK](guides/sdk.md#bidirectional-sessions)
  requires an explicit grant on each peer. [Controlled checks](benchmarks/bidirectional-2026-12-21.md)
  cover simultaneous requests, stalled readers, optional isolated streams,
  renewal by time and volume and byte-level delivery across replacement.
  The CLI retains the original transport.
- REV-01 and REV-02. [Loopback forwarding](guides/sdk.md#bidirectional-sessions)
  restricts TCP to registered endpoints. The SOCKS listener verifies each
  user and the selected client permits only exact numeric destinations.
  Tests verify revocation, unauthenticated and unauthorized requests,
  exit loss, shutdown and refusal of public binds.
- PATH-01, PATH-02 and PATH-03. [Rebinding and path selection](benchmarks/bidirectional-2026-12-21.md)
  cover disconnected streams, a rejected replacement with rollback,
  live source changes, lost closing acknowledgements, stale generations
  and expiry. Multipath assigns whole streams across authenticated paths.
  All three asymmetric runs preserved every application reply after a cut.
  Route independence and costs on actual hardware require field testing.
- PRIV-04. [Per-instance state](guides/sdk.md#isolate-local-applications)
  and [explicit chains](guides/sdk.md#explicit-routes-through-multiple-servers)
  isolate accounts and per-hop credentials. The new SDK refuses both a
  different peer and a new instance with the same leaf credentials and
  no matching session. One session must belong to one account and policy.
- ENG-07. [Compatibility review](design/session-compatibility.md) retains
  the ordinary opening, with no change to its process-local history.
  The separately authenticated SDK does not implement the proposed new
  legacy wire format. Its adoption still requires independent review
  and the full acceptance matrix.

- ENG-02. [Workflow timestamps](reports/release-verification-2.4.0.md#follow-up-with-an-accessible-workflow-run) for dry run 50911200607 confirm checks, binaries and container in order. The workflow skipped signing and publication. Historical v2.4.0 artifact verification remains separate.

- PATH-04 and PATH-05. [Explicit routes](guides/sdk.md#explicit-routes-through-multiple-servers)
  at `d0fd64b` use two to four independent S5Veil deployments and only one
  loopback listener. Local WSS, uTLS and obfs peers verified bidirectional
  TCP, UDP carried inside the exit stream, denial at the intermediate
  hop and successful reconnect. A four-hop route permits only IP
  destinations at each relay and only the requested name at the exit.
  The socket policy saw only the first hop. Operator independence is a
  deployment choice. Timing correlation remains possible.

- DNS-03 and DNS-04. [Physical router checks](benchmarks/router-dns-2026-12-21.md)
  covered both candidate resolvers on isolated loopback ports. Private
  suffixes and single labels did not reach the primary. Verified the
  physical ingress routes and actual Quad9 fallback via S5Core. Both
  resolvers returned a public answer in 1.554 s during a primary timeout.
  s5dns coalesced twelve misses and restored the primary only after two
  consecutive successful probes. The production resolver was untouched.

These items have implementation or decision evidence in draft PRs.
They do not imply a main-branch merge or production rollout.

- Б-4. [QUIC DATAGRAM comparison](benchmarks/quic-game-2026-12-21.md)
  in [PR #78](https://github.com/mazixs/S5Core/pull/78) uses 24 runs.
  QUIC delivered no repeatable improvement over native UDP. Linking
  the client symbols alone exceeded all four size budgets. Keep it
  in the measurement module. Reconsider physical router CPU and RAM
  under ENG-05 if there is a reason to reopen transport development.

- ENG-08. [Current complexity and paired benchmarks](benchmarks/native-watch-2026-12-21.md)
  support splitting the native UDP timer and handlers in [PR #81](https://github.com/mazixs/S5Core/pull/81).
  Fixed a missed fallback notification. The original C6/C7 labels
  did not identify specific functions in the available material.

- ENG-06. [PR #90](https://github.com/mazixs/S5Core/pull/90) records
  [the Android scope](design/android-client.md) and adds an optional
  [SDK uplink hook](guides/sdk.md#choose-the-uplink-for-tunnel-sockets).
  Go builds passed for Android arm64 and amd64. Linux verified the hook
  before connect and 108 echoes on each transport through IP failover.
  Windows and Linux checked callback rejection. The acceptance here is
  the scope decision. No Android app or device qualification is claimed.

- NET-03. [PR #84](https://github.com/mazixs/S5Core/pull/84) adds
  [incident triggers and a collection guide](guides/network-incidents.md)
  for Ч-20/26/29 and the RC6 gateway reports. Existing aggregates cannot
  identify a failed route or provider. A local server exposed 29 series
  in 9 families. Four IPv4 and IPv6 controls passed, an empty control
  list sent no probes, and the collector rejected redirects, incomplete
  scrapes and missing DNS answers. A new incident still needs live data.

- PRIV-01 and PRIV-05. [PR #85](https://github.com/mazixs/S5Core/pull/85)
  records [visibility, ownership and forward secrecy](guides/session-privacy.md)
  for current transports, a TLS frontend and both DNS paths. The WSS test
  reported fresh and resumed TLS 1.3 sessions on Windows and Linux.
  New routing modes require separate review.
- PRIV-02. [PR #82](https://github.com/mazixs/S5Core/pull/82) includes
  [the Linux TUN and firewall check](../examples/mihomo/locked-client.md).
  Seven unguarded packets reached the test uplink. No further packets
  escaped during startup, graceful or abrupt shutdown and recovery.
  Windows, physical routers and forwarding remain under NET-02 and DNS-03.

- DNS-01. [PR #77](https://github.com/mazixs/S5Core/pull/77) includes
  [Linux TUN acceptance](benchmarks/dns-ingress-2026-12-21.md#full-tunnel-follow-up).
  Two silent IPs and a verified second alternate at 240 ms RTT took
  4.387-4.911 s for the first TCP or UDP echo. IPv4 and IPv6 used
  the exit without resolver queries. WSS rejected the wrong identity.
  At `e57d3d8` an oversized UDP query no longer terminates the Windows
  DNS listener. The next valid query succeeds.

- PROTO-01. [PR #89](https://github.com/mazixs/S5Core/pull/89) adds
  [per-tunnel negotiation](design/capability-negotiation.md) to existing
  setup writes. Required feature refusal and zero-mask compatibility have
  local tests. Eight current and mixed v2.4.0 pairs carried 20/20 messages
  each across a native UDP cut on WSS and obfs.

- NET-05 and NET-06. [PR #88](https://github.com/mazixs/S5Core/pull/88)
  records [connection setup and resource costs](benchmarks/connection-warmup-2026-12-21.md).
  Two runs with TFO used data on 21 of 22 SYNs. A warm route saved one
  RTT without prewarming. Leave TFO opt-in. Five sparse WSS polls now
  use five connections instead of nine. Varied gaps retained 14 spare
  hits in 16 exchanges and concurrent bursts retained five in 30.
  With [ten-second checks](benchmarks/connection-warmup-2026-12-21.md#ten-second-health-checks-with-mihomo),
  both standby clients opened seven connections for seven polls. The
  selected client kept all 11 useful spares on WSS and obfs.
- DNS-02. [Three isolated networks](benchmarks/dns-ingress-2026-12-21.md)
  verified separate exit and local DNS. Private answers were blocked,
  a mixed response used the public address and local DNS failure left
  literal and hostname flows usable. With exit DNS down, IP traffic
  continued and the healthy ingress never rotated.
- GAME-06. [PR #86](https://github.com/mazixs/S5Core/pull/86)
  traced cold optimistic setup, a refusal from v2.2.0, a current
  server with no native port and a wake after a 2.4 s gap. All 17
  losses in the affected legacy run matched the old server socket
  counters. The current controls had none. No extra buffering needed.
- PRIV-03. [PR #85](https://github.com/mazixs/S5Core/pull/85)
  documents retention and redaction, removes account and key material
  from migration errors and adds opt-in minimal logging. Six console
  and file logs across two clients and servers retained 45 TCP closes
  and 37 setup failures without the fixture's addresses, account names
  or connection IDs. Supervision and exported bundles still have their
  own retention rules.
- DNS-06. [PR #82](https://github.com/mazixs/S5Core/pull/82) uses separate
  authenticated clients behind Mihomo. New TCP and UDP echoes reached
  the other host in 9.0 s on termination and 12.9 s with both IPs silent.
  Invalid credentials failed, a held stream stayed on the secondary
  after recovery, and both exits down produced no direct delivery.
- Б-2, Б-3, NET-07. [PR #83](https://github.com/mazixs/S5Core/pull/83)
  covers explicit loopback TLS termination, refused unsafe listeners,
  HTTP/1.1 ALPN, and upgrades through nginx and HAProxy. A 503 before
  upgrade retried once. Six 16 KiB exchanges arrived exactly once on
  each proxy. Direct and proxied Go echoes covered 1 MiB per direction.
- ENG-03. Both packages compiled and ran as an external Go module. Server
  examples and the client encrypted echo passed. The exported type walk
  found three client and five server internal types, all publicly aliased.
- ENG-04. [PR #84](https://github.com/mazixs/S5Core/pull/84) replaces port
  reservation with kernel binding and startup error reporting. Injecting
  a collision reproduced the earlier misleading connection refusal.
  The 33 s HTTPS stream and sixteen competing fixtures passed on one CPU.

## Reconciliation notes

- The [release history](../CHANGELOG.md), [wire specification](veil-spec.md)
  and [setup report](benchmarks/connection-setup-2026-10-06.md) supersede old
  implementation checklists for optimistic setup, prewarm, TFO and WSS early
  data. Keep only the outstanding interoperability and field work above.
- [User storage](../internal/userstore/store.go) already waits for periodic
  flush completion and syncs files and directories. The [audit follow-up](reports/code-audit-followup-2026-10-05.md)
  and [rollout report](reports/rc3-fleet-rollout-2026-10-05.md) distinguish
  local fixes from deployed builds. Check the build before repeating a rollout.
- The [draft](plan/draft.md) extends beyond its summary table. Ч-34 and Ч-38
  have documented fixes. The [publication report](reports/publication-validation-2026-10-09.md)
  records the synthetic CPU topology for Ч-35. Keep new failures as reproductions.
- [Historical plans](plan/details.md), [gate decisions](gates/details.md)
  and [audit findings](plan/code-audit-2026-10-05.md) retain rejected ideas
  and completed work. Reopen them only with new evidence.

---

## Б-1. Мимикрия под конкретный сервис (отдельно включаемая)

**Зачем.** Сейчас стелс построен на отсутствии формы: открытие печатаемое,
кадры без постоянных байтов, отказ оформлен молчанием. Это обходит правило,
которое ищет шифрованный шум, но не обходит политику белого списка, где
пропускается только узнаваемый трафик известных сервисов.

**Что уже есть.** Половина механизма стоит и работает в поле:

- `WS_DECOY_UPSTREAM` (`pkg/transport/tlsdecoy/proxy.go`) - неаутентифицированный
  запрос получает ответ настоящего апстрима, вплоть до его 404. Это серверная
  половина мимикрии, ее переделывать не придется.
- `TLS_FINGERPRINT` через uTLS - ClientHello как у браузера.
- Шейпер кадров (`pkg/transport/ws/shaped.go`) - ритм записей уже управляемый,
  профилю нужны только свои параметры полосы.

**Чего нет.** Клиент не притворяется клиентом конкретного сервиса: апгрейд на
`WS_PATH` со своим набором заголовков - это собственная форма, отличимая и
активным зондом, и статистикой.

**Объем.** Новый слой профилей рядом с транспортами (`pkg/transport/mimicry`),
формат кадра не трогается: путь и порядок заголовков, User-Agent/Origin/Cookie,
размеры и ритм первых записей, и для части сервисов не WebSocket, а chunked
POST или long-poll. Архитектура это уже допускает - транспорты отделены
(`internal/arch/arch_test.go` держит границу), `veil.Scheme` подменяема.

**Два ограничения, которые надо принять до начала работы:**

1. Домен наш. Чужой взять нельзя, domain fronting почти везде прикрыт.
   Получится "похоже на сервис X на нашем домене", а не "неотличимо от X".
   Против правила, смотрящего на форму, это работает; против белого списка
   доменов - нет.
2. Профиль обязан быть согласован с приманкой. Если клиент притворяется
   сервисом X, а `WS_DECOY_UPSTREAM` отдает другое, у зонда появляется
   расхождение, которого у безликого шума нет, - то есть мимикрия без
   согласованной приманки снижает стелс, а не повышает. Правило
   "отказ неотличим от молчания" (`RefuseLinger`, [`design/decoy.md`](design/decoy.md))
   должно распространиться и на профиль.

**Выполнено, когда:** чек-лист уровня 1 зеленый на профиле, активный зонд не
отличает наш ответ от ответа настоящего сервиса на тех же запросах, и это
зафиксировано тестом рядом с `pkg/s5server/decoy_probe_test.go`.

## Б-2. WSS за чужим фронтом, без ключей на нашей стороне

**Зачем.** В типовом развертывании 80 и 443 уже заняты nginx proxy manager или
похожим фронтом, у которого есть настоящий домен и настоящий сертификат
Let's Encrypt. Сейчас `WS_ENABLED=true` требует собственных ключей, поэтому
такое развертывание вынуждено либо отдавать s5core отдельный порт, либо
дублировать сертификат.

**Почему это не просто удобство.** Настоящий домен с настоящим сайтом рядом на
том же 443 - приманка лучше, чем наш `staticDecoy`, и достается бесплатно:
`WS_DECOY_UPSTREAM` в этой схеме не нужен, фронт сам отдает все прочие пути.

**Конфиденциальность не теряется.** Терминация TLS на фронте снимает только
внешнюю оболочку: полезную нагрузку шифрует наш слой (`pkg/obfs`) ключом,
выведенным из PSK, которого у фронта нет. Фронт видит шифротекст внутри
WS-кадров.

**Что мешает сейчас.** `pkg/s5server/config.go` требует `WS_CERT_FILE` и
`WS_KEY_FILE` при `WS_ENABLED=true`, а `pkg/transport/tlsdecoy/listener.go`
всегда вызывает `tls.LoadX509KeyPair` и оборачивает слушатель в `tls.NewListener`.

**Объем.** Разрешить пустые cert/key в валидации и не оборачивать в TLS при
пустом `CertFile`. Клиента менять не надо: `pkg/transport/ws/dialer.go` уже
умеет `ws://` (он и так переключает схему, когда сам делает uTLS). Примерно
полдня с тестом. Отдельная ручка не нужна - пустой путь к сертификату и есть
заявление "TLS снимает кто-то другой", но валидация обязана требовать, чтобы
такой слушатель не смотрел в интернет напрямую.

**Выполнено, когда:** интеграционный тест поднимает s5core за обратным прокси
без своих ключей и прогоняет через него туннель, а README описывает схему
рядом с существующей таблицей `WS_*`.

## Б-3. Сервер выбирает ALPN, который клиент предложил

**Что.** `pkg/transport/tlsdecoy` поднимает TLS без `NextProtos`, поэтому
браузерный профиль клиента предлагает `h2, http/1.1` и не получает в ответ
ничего. Обычный сайт в этом месте выбирает один протокол, и расхождение видно
в первом же ответе - тому самому наблюдателю, ради которого выставлен
`TLS_FINGERPRINT`.

**Почему это стоит отдельного пункта, а не правки в одну строку.** Согласовать
`h2` нельзя: наш WebSocket идет по HTTP/1.1 (`gorilla/websocket`), и клиент,
получивший `h2`, сломается. Значит сервер обязан выбирать `http/1.1`, а
приманка при `WS_DECOY_UPSTREAM` - отвечать по тому же протоколу, который сама
заявила. То есть выбор ALPN связан с приманкой, а не только с транспортом:
браузерный отпечаток, который просит `h2` и получает сайт по HTTP/1.1, - это
свое расхождение, просто другое.

**Как это видно.** Уровень 4 чек-листа, `cmd/fpcollect` печатает строку про
предложенный без ответа ALPN отдельно от остального отчета
([`field/stealth.md`](field/stealth.md)).

**Выполнено, когда:** `fpcollect`, поднятый против нашего WSS-слушателя, не
печатает эту строку, тест транспорта фиксирует выбранный протокол, а приманка
с `WS_DECOY_UPSTREAM` отвечает тем же протоколом и на своих путях.

## Б-4. UDP для WSS и QUIC как носитель туннеля

**Зачем.** В 2.3 UDP делится на два пути: `0x83` внутри TCP-туннеля (любой
транспорт, включая WSS, надежно, но потеря сегмента держит все датаграммы за
ним) и native `0x84` (отдельный UDP-сокет сервера `UDP_PORT`, формат `veil`,
датаграмма теряется сама и не задерживает соседей). Игре и голосу нужен второй,
а на WSS он не доезжает ровно там, где WSS выбирают: пробы native идут на
адрес, к которому подключен клиент, то есть за CDN или за чужим nginx (Б-2) - на
IP фронта, где UDP-порта сервера нет, и UDP остается на `0x83` с его хвостом на
потерях ([`benchmarks/udp-over-tcp.md`](benchmarks/udp-over-tcp.md)). Второе
следствие: native на произвольном UDP-порту выглядит как собственный UDP-поток,
а не как QUIC.

**Идея, которую надо проверить, а не принять.** QUIC (HTTP/3, датаграммы по
RFC 9221, возможно MASQUE `CONNECT-UDP` по RFC 9298) как носитель туннеля:
ненадежная доставка без потери порядка соседей и маскировка под HTTP/3 на
UDP/443. Для WSS это означало бы второй транспорт рядом с WebSocket, а не
замену.

**Что неизвестно (ресерч до решения).**

- Что из этого проходит через фронты, которыми пользуются развертывания:
  nginx и nginx proxy manager, Cloudflare и другие CDN. Предположение, которое
  надо проверить: HTTP/3 они держат до клиента, а до апстрима идут по H2 или H1
  и датаграмм не несут. Если так, QUIC имеет смысл только напрямую, и тогда он
  дублирует native `0x84` с другой маскировкой, а не решает задачу WSS.
- Цена по CPU и памяти на роутере (ARM, 3 ядра) против `0x84`: у quic-go свой
  стек, `scripts/matrix` уже тянет его в отдельный `go.mod`.
- Что цензор делает с UDP/443 на фильтрующем пути: проба вроде `cmd/fpprobe`,
  но для UDP; без нее маскировка - предположение.
- Нужен ли серверу собственный сертификат (как у `WS_ENABLED`) и как это
  согласуется с Б-2.

**Объем.** Сначала ресерч и стенд (ячейка quic-go с потерями в
`scripts/matrix`), потом, если измерение это оправдает, транспорт
`pkg/transport/quic` рядом с `ws`. Своя библиотека не пишется (правило
проекта: внешняя зависимость только если задача узкая и ее не заменить), но
quic-go весит много, поэтому вопрос "есть ли это в клиенте для роутера"
решается замером размера бинаря.

**Выполнено, когда:** записан вердикт в `docs/research/` с ответами на четыре
вопроса выше и цифрами стенда (p50/p99 датаграммы под потерями: `0x83`,
native `0x84`, QUIC datagram, у каждого контроль без туннеля), а в этом файле
пункт либо закрыт ссылкой на вердикт и решением "не делаем", либо разбит на
задачи реализации.
