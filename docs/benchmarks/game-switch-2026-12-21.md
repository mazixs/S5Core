# Stable-route handoff check, 2026-12-21

A past field report describes a 56-second delay after returning to an
earlier exit. The new UDP association was already receiving answers during
the delay. Check transport continuity separately from game state.

## Setup

The profile below belonged to an earlier draft. With the [current client](automatic-recovery-2026-12-21.md),
set `UDP_NATIVE_ROUTE_CANDIDATES=0` to keep the tested route stable.

Used the combined draft client and server on Linux in a private network
namespace. Two servers had separate addresses, accounts and credentials.
Each had its own s5client with `GAME_PROFILE=stable-route` and prewarming
off. A local Mihomo v1.19.35 selector sent SOCKS traffic to either client.
There was no direct option. Two exit configurations used distinct source
IPs or a shared source IP. The latter still used separate host processes.

1. Select the first node, open TCP and UDP and send 200-byte game updates
   at 64 Hz for 3 seconds.
2. Select the second node and repeat for 5 seconds with new sockets.
3. Return to the first node and keep sending for 62 seconds. Repeat the
   experiment starting at the other node.
4. Once per second check each older TCP stream and UDP association. The
   target echoes the observed source. Check every sequence number and
   the stable UDP address and port for each association.

Use ready listeners before the first selection. One discarded trial with
a fixed startup sleep sent the initial request before the second server
had started accepting connections. It failed before any switch.

## Results

Times in milliseconds start when the selector confirms the change. The
client opens TCP and verifies its echo before opening UDP. First use of
the other client includes cold setup. The return is to a warm client.

| Exit IP | Order | First switch, UDP | Return, TCP | Return, UDP | Return ticks | Longest return gap |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Changes | A-B-A | 226.35 | 4.02 | 8.76 | 3968/3968 | 32.55 |
| Changes | B-A-B | 220.37 | 3.65 | 9.02 | 3968/3968 | 17.10 |
| Shared | A-B-A | 222.93 | 3.79 | 9.03 | 3968/3968 | 16.54 |
| Shared | B-A-B | 188.22 | 3.00 | 7.35 | 3968/3968 | 16.35 |

All 17,920 scheduled echoes arrived. The older sockets remained usable
on their original paths and the DNS observer saw zero queries. No
56-second transport gap occurred in these runs.

This is a manual selector change with both hosts healthy. A dead host
takes time to detect, and an established connection cannot follow another
independent exit automatically. There is no game login or server-side
match state in the fixture. A field run still needs timestamps for the
last accepted game action, the first reply on the new association, the
first accepted action after switching and any server-instance change.
Only those events can distinguish gameplay recovery from packet delivery.
