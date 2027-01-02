# Android client scope

The first target is Android arm64, API 29 or later. Use amd64 for emulator
checks. This is a proposed support floor for the first implementation.
A Go package cross-build does not establish support on a device. iOS,
always-on startup and automatic session migration need separate designs.

## Ownership

* The Android app owns permission, the foreground service and the TUN
  descriptor. Follow the [Android VPN service lifecycle](https://developer.android.com/develop/connectivity/vpn)
  and the [foreground service requirements](https://developer.android.com/develop/background-work/services/fgs/service-types)
  for the app's target version. Ask the OS for permission again at start.
  A cancellation or a null interface stops setup.
* A userspace IP adapter owns TCP and UDP translation. Use the existing
  S5Core client for upstream transport. Before shipping, isolate the local
  API from other apps. A loopback SOCKS port without client authentication
  is suitable only on an isolated test device. Require a private in-process
  adapter or [authenticated local access](../guides/sdk.md#isolate-local-applications)
  with UDP association isolation. The latter requires an adapter that can
  reserve and announce its UDP port before opening the association.
* The app chooses an underlying non-VPN network. The SDK's
  [TunnelControl](../guides/sdk.md#choose-the-uplink-for-tunnel-sockets)
  gives the platform bridge temporary access to each upstream descriptor.
  Call [VpnService.protect](https://developer.android.com/reference/android/net/VpnService#protect(int))
  before connect. When binding explicitly, apply
  [Network.bindSocket](https://developer.android.com/reference/android/net/Network#bindSocket(java.io.FileDescriptor))
  to the unconnected socket and report the current underlying networks
  to the VPN service. Reject the attempt on any failure. Do not bind the
  entire process or exclude the app's traffic as a shortcut.
* The app owns both default routes and DNS configuration through
  [VpnService.Builder](https://developer.android.com/reference/android/net/VpnService.Builder).
  Advertise a virtual resolver intercepted by the adapter. Keep DNS
  requests inside the tunnel. A standalone desktop DNS proxy is outside
  the hook. Configure literal ingress IPs and verify TLS identity separately.
  If one address family cannot be serviced, block it explicitly.
* Use a separate client instance per account and uplink. Do not carry spare
  connections or TLS caches across account changes. On a network change,
  retain TUN ownership, stop dispatch to the old client and establish a new
  one. Confirm a round trip before accepting new requests. An application
  with an old connection may need to reconnect. During a failure, reject
  traffic instead of switching it to a direct path.
* Treat stop and permission revocation as idempotent, including calls from
  another thread. Stop the adapter, close the TUN descriptor, cancel the Go
  context and await client termination within the configured shutdown
  budget. The OS may already have rerouted traffic on revocation. Test
  system lockdown separately before making any claim about protection
  following service death.

## Release criteria

1. On a physical phone and an emulator, exercise permission denial,
   revocation during startup and active use, process death, repeated
   connect/stop cycles and replacement by another VPN.
2. On two controlled uplinks, observe both families outside TUN during
   startup, network loss, Wi-Fi to cellular and back, resolver failure
   and reconnect. Verify allowed upstream connections, zero direct
   destination or DNS traffic while the VPN is active, explicit errors
   on failed protection and correct handling of stale callbacks.
3. Test another app and account against the local adapter, including UDP
   port reuse. Confirm access denial, zero surviving associations after
   teardown and no credentials, destination names or contents in logs.
4. Measure battery use while idle and screen-off, CPU, first byte, UDP
   delivery, jitter, late ticks and reconnection after sleep. Cover a
   60-minute real network run. Keep these results separate from Linux
   measurements and mobile network tests using the desktop client.

## Evidence available on 2026-12-21

The Go SDK built for Android arm64 and amd64 with CGO disabled. Windows
tests rejected denied control callbacks on TCP, Fast Open, both WebSocket
schemes, alternate and cached WSS, the alternate TLS implementation and
native UDP. In three isolated Linux namespaces an SDK caller verified each
descriptor was unconnected, bound it to the test uplink and reached a
second alternate IP after a silent primary and refused first alternate.
On each of obfs and WSS this covered 11 TCP and 3 UDP control calls and
108 matching echoes.

Two local SDK instances on each transport used independent application
credentials. Both rejected cross-login. Each transport delivered two TCP
and 22 UDP test messages without cross-delivery. A port reused after
teardown received no reply on the old association and worked after fresh
authentication. The other client's exchange continued. Neither synthetic
application secret appeared in the client or server logs. No APK, platform
bridge, Android process isolation or real device lifecycle was exercised.
