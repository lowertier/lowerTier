# Ethernet

The default kernel interface is a routed L3 TUN on Linux, FreeBSD, macOS and Windows. Use it for ordinary IPv4 and IPv6 traffic. It carries IP packets directly and needs no Ethernet header reconstruction.

Linux and FreeBSD also support L2 TAP. To keep a local Ethernet interface without accepting arbitrary frames from peers, set `network.interface_mode = "tap"`. For a shared Ethernet segment with ARP, VLANs, QinQ, LLDP and non-IP traffic, enable bridging on the participating nodes. The other nodes can stay on TUN.

**Upgrading an existing TAP node?** If scripts, firewall rules or a system bridge depend on a TAP device, choose TAP or enable bridging before restarting. Check the device name and update rules that reference the old interface.

## Turn on full Ethernet

```toml
[l2]
bridge = true
```

Set it on every node that should send or receive complete frames, including any node whose TAP device you bridge to a physical LAN.
Without it, a node accepts no arbitrary Ethernet input, and peers do not send it broadcast or unknown-unicast frames.
Bridge the TAP device to a LAN with your system's tools; lowertier does not create the bridge.

Use one bridging node per physical LAN segment. lowertier does not run STP, so two bridges into one LAN make a loop.
While a MAC address belongs to one port, frames that claim it from another port are dropped, which stops reflected frames.
Redundant bridges into the same physical segment rely on switch loop protection.

## Limit what crosses

```toml
[l2]
bridge = true
flood_bytes_per_second = "64MiB"   # broadcast, multicast, and unknown unicast; 0 disables the limit
max_macs_per_peer = 256            # 0 disables the limit
mac_move_hold = "5s"               # a MAC must stay quiet this long before it may move to another peer
vlans = [0, 100, 200]              # empty allows all; 0 means untagged
ether_types = [2048, 2054, 34525, 35020]   # IPv4, ARP, IPv6, LLDP; empty allows all
```

A finite flood limit bounds broadcast and unknown-unicast traffic.
Every VLAN tag must be allowed, including inner QinQ tags. Restart the instance after changing these.

## How frames travel

The node learns source MAC addresses into a forwarding table, 16,384 entries by default, each kept 5 minutes (`l2.fdb_capacity`, `l2.fdb_age`).
A frame for a known address goes to one peer. Broadcast, multicast, and unknown unicast go to every peer that accepts Ethernet input, within the flood limit.

Ordinary IP traffic travels as compact IP packets without the Ethernet header, on TAP and TUN alike.
Frames that need their Ethernet header keep it: non-IP protocols, VLAN-tagged frames, and unicast from bridged hosts.

With `bridge = true`, the TAP MTU is at least 1516 bytes, enough for a 1500-byte payload with four VLAN tags.
Over QUIC, large frames are split across datagrams; losing one piece loses the frame. HTTP/2 and WSS carry whole frames.

`lowertier l2 fdb` lists learned addresses and `lowertier l2 stats` shows the counters.

The [forwarding rules](design/l2-forwarding.md) describe learning, flooding, MAC ownership, and the test harness in detail.

## TUN limits

TUN carries only IPv4 and IPv6 on every platform. It cannot carry ARP, VLAN tags or non-IP protocols.
A Linux or FreeBSD node can bridge those devices instead.
