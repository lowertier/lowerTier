# Configuration

A node reads one TOML file. Every option has one dotted path, such as `relay.policy`, and the same path works everywhere:

| Where | How |
| --- | --- |
| Configuration file | `[relay]` then `policy = "latency"` |
| Starting a node | `lowertier run -c node.toml --set relay.policy=latency` |
| Running node | `lowertier set relay.policy=latency` |
| Documentation | `lowertier config explain relay.policy` |

The [option reference](options.md) lists every path with its type, default, and when a change takes effect.

## A complete example

A Linux node that accepts peers on all three transports and bridges its LAN:

```toml
[node]
hostname = "node-a"

[network]
name = "office"
secret_file = "/etc/lowertier/office.secret"

[identity]
private_key_file = "/etc/lowertier/office.key"

[address]
ipv4 = "10.44.0.1/24"

[transport]
listen = ["quic://0.0.0.0:11012", "h2://0.0.0.0:11010", "wss://0.0.0.0:11012"]

[[peer]]
uri = "quic://192.0.2.11:11012"

[l2]
bridge = true

[relay]
policy = "latency"
```

## Check, run, and change

```bash
lowertier check -c /etc/lowertier/office.toml          # report every problem at once
sudo lowertier run -c /etc/lowertier/office.toml
sudo lowertier run --config-dir /etc/lowertier/nodes   # every .toml file in a directory
```

`--set PATH=VALUE` overrides the file for one run and leaves the file unchanged.
Without a file, `--set` values alone describe a node:

```bash
lowertier run --set network.name=office --set network.secret_file=office.secret \
  --set tun.mode=userspace --set proxy.socks5=127.0.0.1:1055 --set peer=quic://192.0.2.10:11012
```

On a running node, `lowertier set`, `unset`, and `edit` save the change to the file and apply it.
Each change reports whether it applied now, applies to new connections, or waits for a restart.
Changes that need a restart require `--stage`; the node then restarts the affected instance.
Add `--remote NODE` to apply the same commands to another node across the network (see [remote control](remote-management.md)), or edit them in the [web interface](web-interface.md).

```bash
lowertier set relay.policy=latency relay.transit_bps_limit=50Mbit
lowertier set tun.mtu=1300 --stage
lowertier --remote node-a set relay.policy=latency
lowertier get relay
```

The node also watches its configuration file and the key, secret, token, and TLS files it names.
It checks them every second and applies valid edits.
An invalid edit keeps the running configuration, and `lowertier get` shows the error.
A node started with `--set` overrides does not reload its file; restart it instead.
Run services with explicit files so changes survive a service restart.

## Kernel interface and addresses

With the default `tun.mode = "kernel"`, `network.interface_mode` selects which packets enter the device. Restart the instance after changing the interface or bridge setting.

| Mode | Linux and FreeBSD | macOS and Windows |
| --- | --- | --- |
| `auto` (default) | L3 TUN, or TAP when `l2.bridge = true` | L3 TUN |
| `tun` | L3 TUN | L3 TUN |
| `tap` | L2 TAP | IP only (TUN) |

`tun` conflicts with `l2.bridge = true`. On Linux, `LOWTIER_INTERFACE_MODE=tun` or `LOWTIER_INTERFACE_MODE=tap` overrides the device choice at process startup. The override cannot force TUN on a bridge. Choosing TAP alone does not authorize [complete Ethernet frames](ethernet.md).

```toml
[network]
interface_mode = "auto"

[address]
ipv4 = "10.44.0.1/24"
ipv6 = "auto"
```

Choose a distinct private IPv4 address per node. With IPv4 or DHCP enabled, omitting `address.ipv6` or choosing `"auto"` derives a stable intra-mesh IPv6 unique local address (ULA) on a /64. Set an explicit IPv6 address with a prefix length or use `"off"` to disable it.

## Interface MTU

Without bridging, the kernel interface MTU is `tun.mtu` minus 20 bytes.

The userspace TCP proxy has a fixed MTU of 1280 bytes.
Its device MTU does not follow `tun.mtu`.

For example, these settings give both modes the same IP MTU.

| Endpoint mode | `tun.mtu`, bytes | Effective IP MTU, bytes |
| --- | ---: | ---: |
| Kernel, without Ethernet bridging | 1300 | 1280 |
| Userspace TCP proxy | 1280 | 1280 |

Verify the kernel interface MTU after the restart.
Default values can be absent from `lowertier get tun` JSON output.
An absent `mtu` field means the configured default of 1380 bytes.

QUIC discovers its outer path MTU independently.
It splits an overlay packet when that packet exceeds the current DATAGRAM limit.
Delivery checks must include full-size packets on the actual paths.

Native Ethernet bridging has a separate MTU contract.
With `l2.bridge = true`, the TAP MTU is at least 1516 bytes.
See [Ethernet](ethernet.md).

## Values

- Durations: `30`, `30s`, `5m`, `1h`.
- Rates in bit/s: `8000000`, `8Mbit`, `1Gbit`.
- Sizes: `1048576`, `256KiB`, `1GiB`.
- A plain number uses the base unit listed in the reference.

Files may use `${NAME}`, `$NAME`, and `${NAME:-default}`.
A file that expands a variable is read-only through the management commands.
`LOWTIER_CONFIG` holds comma-separated file paths for `run` and `check` when `-c` is absent.

Options from older releases are rejected with the name of their replacement, and `lowertier check` lists every one in a file.
There is no automatic migration. The [renamed options](design/renamed-options.md) table maps old names to new ones.

## Peers and listeners

Peer and listener URLs name the transport:

| Scheme | Carries | Default port |
| --- | --- | ---: |
| `quic` | HTTP/3 over QUIC over UDP | 11012 |
| `h2` | HTTP/2 over TLS over TCP | 11010 |
| `wss` | WebSocket over TLS over TCP | 11012 |

QUIC is preferred. A node tries every transport both sides allow and keeps the others as backups.
After connecting, it picks by measured delivery rate and round-trip time; `transport.prefer` only breaks ties.
`transport.protocols` limits a node to some transports, for example `["quic"]`.

Plain `ws://` and raw `udp://` are rejected.
Peers may also use the discovery schemes `http`, `https`, `txt`, and `srv`; Unix builds accept `unix` sockets.

```toml
[[peer]]
uri = "quic://192.0.2.10:11012"
public_key = "<base64 X25519 public key>"   # optional pin
```

The local `[camouflage]` section describes incoming connections. Its default WSS endpoint is `/lowertier-transport`. Outbound connections use the remote listener advertisement or an explicit bootstrap URI. Optional `[[camouflage.peers]]` entries select overrides by public key for the next connection. [Listener and connection settings](camouflage.md#listener-and-connection-settings) describes the URL fields and precedence.

An empty `transport.listen` makes an outbound-only node.
Listeners bound to `0.0.0.0` automatically add a best-effort IPv6 companion on `[::]` on the same port whenever IPv6 (`tun.ipv6`) is enabled, unless an IPv6 listener for that protocol and port is already listed.
Port `0` lets the system pick, which suits a node behind NAT: `quic://0.0.0.0:0`.
A node that others bootstrap from needs a stable, reachable port.
`transport.advertise` announces a public URL when a port mapping sits in front of the node.
For bootstrap on a custom port, add a `[[peer]]` entry for each transport endpoint that you want to use.
LowTier generates transport alternatives on ports `11010`, `11012`, and `443`.

QUIC does not need port 443. Bind `quic://0.0.0.0:443` only on a network that blocks other UDP;
it needs root or `CAP_NET_BIND_SERVICE` and collides with a local HTTPS server.

## Identity

Each node has an X25519 identity key. Without `identity.private_key` or `identity.private_key_file`, the node generates one at startup, so its identity changes on restart.
`lowertier init` writes a key file for you.

Pin a peer's `public_key` when a shared or relay node must keep a verified identity.

Instead of a shared `network.secret`, a node can join with `network.credential`, a signed bundle issued by `lowertier creds issue`.

## Subnets, delegation, forwards, and access

```toml
[[export]]                          # share a local IPv4 or IPv6 subnet with the network
cidr = "10.20.0.0/16"               # or "fd00:20::/64"
mapped_cidr = "172.20.0.0/16"       # optional: remap to same-family, same-prefix CIDR
allow = ["tcp", "udp", "icmp"]      # optional

[[delegate]]                        # delegate IPv4 or IPv6 addresses/prefixes to peers
name = "dmz-v4"
cidr = "192.168.50.0/24"            # or IPv6 CIDR, or "auto" (Linux ISP IPv6 prefix)
prefix_len = 32                     # default 32 (v4) / 128 (v6); supports sub-prefixes like 64
exclude = ["192.168.50.1/32"]
auto = false                        # true allows automatic leases to unpinned peers
proxy_arp = true                    # Linux LAN ARP proxy (proxy_ndp for IPv6)
assignments = ["<peer pubkey>=192.168.50.10/32"]

[[forward]]                         # local port to a network address
proto = "tcp"
bind = "127.0.0.1:8080"
dest = "10.44.0.2:80"

[acl]
tcp_ports = ["22", "8000-8100"]     # local ports peers may reach; empty allows all
```

Peers set `address.accept_delegated = true` to accept delegated addresses and prefixes. [Routing](routing.md) covers exit nodes, delegation pools, and how subnet routes are chosen.

## Access control

ACL chains filter inbound, outbound, or forwarded IP traffic. Ethernet frames that are not IP skip them.
This chain lets administrators reach an exported subnet and drops other forwarded traffic:

```toml
[[acl.acl_v1.chains]]
name = "protect-exported-subnet"
description = "Permit administrators and drop other forwarded traffic."
chain_type = 3          # forward
enabled = true
default_action = 2      # drop

[[acl.acl_v1.chains.rules]]
name = "allow-administrators"
description = "Permit the administrator overlay range."
priority = 1000
enabled = true
protocol = 5            # any
ports = []
source_ports = []
source_ips = ["10.44.0.0/24"]
destination_ips = ["10.20.0.0/16"]
source_groups = []
destination_groups = []
action = 1              # allow
rate_limit = 0
burst_limit = 0
stateful = true
```

| Field | Values |
| --- | --- |
| `chain_type` | `1` inbound, `2` outbound, `3` forward |
| `protocol` | `0` unspecified, `1` TCP, `2` UDP, `3` ICMP, `4` ICMPv6, `5` any |
| `action`, `default_action` | `0` no operation, `1` allow, `2` drop |

Higher `priority` runs first. `ports` matches destination ports and `source_ports` source ports. A `rate_limit` of 0 means no packet rate limit.

Groups share a name and a secret:

```toml
[acl.acl_v1.group]
members = ["administrators"]

[[acl.acl_v1.group.declares]]
group_name = "administrators"
group_secret = "<group secret>"
```

The web interface edits the same rules.

## Underlay rules

The underlay carries connections between machines. Its IPv4 and IPv6 addresses are separate from the overlay addresses above. Rank local interfaces with `underlay.interfaces` or select bind IPs with `underlay.addresses`. Addresses are ranked within each family. A family omitted from the list keeps automatic selection.

```toml
[underlay]
addresses = ["192.0.2.10", "2001:db8::10"]
```

Replace these examples with addresses assigned to the local machine. To exclude another VPN or a particular interface instead, use deny rules.

```toml
[underlay]
deny_interfaces = ["tailscale0", "utun5"]
deny_cidrs = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
```

Deny CIDRs match local source addresses and remote destinations. Interface names must match exactly, and macOS `utun` numbers can change after a restart.

Strict rules disable hostname lookups, so peers and STUN servers must be IP literals.
The built-in STUN lists use hostnames, so set `nat.stun` and `nat.stun_tcp` to IP addresses.
Restart the instance after changing underlay rules.
