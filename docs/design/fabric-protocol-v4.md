# Fabric protocol version 4

Protocol version 4 uses one fabric dataplane for IP packets and Ethernet frames.

## Packet model

`FabricPacket` contains one payload kind and one zero-copy packet buffer.

`FabricBatch` contains packets of one payload kind.

The sender uses one `send_fabric_batch` function for all platform interfaces.

The IP payload kind uses the compact routed representation.

The Ethernet payload kind retains the complete Ethernet frame when L2 data is necessary.

The receiver continues to use authenticated peer headers for both payload kinds.

## Platform interface

By default the kernel interface delivers routed IP through TUN. Linux and FreeBSD can select TAP explicitly or through `auto` with bridging enabled. TAP still uses compact IP for eligible traffic. Complete frames require separate bridge authorization.

Linux can use multiqueue devices with virtual network headers to split outgoing TSO packets and aggregate eligible incoming packets with GRO. The UDP socket can use GSO or batch ready sends with `sendmmsg`. Support depends on the kernel, socket and path.

Quinn splits mutable receive slots into disjoint segments. An authenticated single DATAGRAM can reach the packet buffer without a payload copy. Mixed frames use the general parser. Buffer pressure or a small payload that would retain a large allocation can trigger a copy.

## Route planes

Node topology computes reachability and the next hop for each gateway node.

The service RIB stores IPv4 and IPv6 prefix routes separately.

A service route contains a prefix, gateway peer ID, preference, metric, path ID, and action.

Longest-prefix matching occurs before preference and metric selection.

Equal routes use rendezvous selection across live gateways.

A bounded cache pins each flow to its selected gateway for 300 seconds.

Route withdrawal moves only flows whose gateway is no longer eligible.

The supported actions are `FORWARD`, `EXIT_SNAT`, and `BLACKHOLE`.

## Migration rule

Protocol version 4 requires an exact peer protocol version match during the authenticated handshake.

A version 3 node cannot join a version 4 network.

Upgrade all nodes during one controlled network maintenance operation.

Do not operate a mixed version 3 and version 4 network.
