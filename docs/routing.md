# Routing and relays

Every node routes on its own. Traffic to a peer uses a direct connection when one exists.
When none does, automatic routing picks **one best relay path** through other members, which carry it without being able to read it.

To aggregate multiple relays (`mode = "parallel"`) or chain multiple relay layers (`layers`), configure explicit `[[path]]` and `[[group]]` rules (see [paths and relay groups](paths.md)).

## Relay fallback

`relay.policy` ranks relay routes when no direct connection exists:

| Policy | Picks the route with |
| --- | --- |
| `hop` (default) | the fewest hops |
| `latency` | the lowest measured round-trip time |
| `goodput` | the highest measured delivery rate at its slowest link |

## Speed tests

With `relay.probe_budget_bps` above zero, the node runs speed tests: every `relay.probe_interval_seconds` (30 by default) it sends test packets over each direct connection and measures how fast they arrive.
The budget caps the bandwidth all tests use together, for the whole machine. It is off (0) by default.

The results are used three ways:

- the `RATE` column of `lowertier peers` and the web interface;
- when a peer has several connections (QUIC, HTTP/2, WSS), each new flow to it starts on the fastest one, unless `relay.policy = "latency"`, which picks by round trip;
- the `goodput` policy ranks relay routes by them, so it requires a budget.

```toml
[relay]
probe_budget_bps = "2Mbit"     # speed tests may use up to 2 Mbit/s in total
probe_interval_seconds = 30
policy = "goodput"
```

Goodput measures each direction separately.
It first avoids nodes that set `transit = "avoid"`, then maximizes the slowest link, then breaks ties by cost, hop count, and peer ID.
Routes without fresh samples fall back to latency, then hops.
Set `probe_budget_bps = 0` to stop the tests; switch the policy away from `goodput` first.

`lowertier routes trace 10.44.0.2` shows the path a packet takes, hop by hop.

## Carrying traffic for others

```toml
[relay]
use_relays = true          # false: send only over direct connections
transit = "allow"          # allow | avoid | deny: carry data for other peers
transit_networks = []      # foreign networks this node relays; ["*"] allows all
# transit_bps_limit = "50Mbit"
# transit_burst_bytes = "1MiB"
```

- `use_relays = false` keeps this node's own traffic on direct links. It does not change what the node carries for others.
- `transit = "deny"` refuses to carry other peers' data. The node stays reachable as an endpoint.
- `transit = "avoid"` keeps the node usable as a relay, but routes pass through as few `avoid` nodes as possible.
- A node only relays for its own network unless `transit_networks` names others. A public relay must list each network it serves:

```toml
[relay]
transit = "allow"
transit_networks = ["office"]
```

All transit, in every direction and for every network, shares `transit_bps_limit`. Leave it out for no limit.
The default burst holds one second of traffic or one 256 KiB packet, whichever is larger.
`limits.receive_bps` caps everything the instance receives, including foreign traffic.

`[[relay.link_cost]]` biases one adjacent link: `peer` (a public key) and a non-negative `bias_ms`.

Nodes that run an older version without `relay_semantics_v1` stay reachable as endpoints but cannot carry transit.

## Exit nodes, subnets, and IP delegation

LowerTier routes IP by default. Each client chooses its own gateway. An internet exit handles destinations outside the mesh, while a subnet gateway provides access to specific prefixes. [Ethernet bridging](ethernet.md) carries complete Layer-2 frames on participating Linux and FreeBSD nodes. Joining a physical LAN also requires an OS bridge. Applications can use [SOCKS5 or HTTP](proxy-mode.md) without a kernel interface.

A node becomes an exit for internet traffic with `routes.serve_exit = true`.
Other nodes send internet traffic through it with a path:

```toml
[[path]]
to = "internet"
gateway = "<exit peer key or virtual IP>"
```

The simple picker stores a single peer public key as `gateway`. **None** removes only the internet rule. **Active** means the forwarding table has a reachable gateway advertising exit capability. It does not measure connectivity beyond the gateway. If that gateway disappears or withdraws the capability, captured internet packets have no usable exit. The userspace proxy blocks unresolved internet connections and DNS requests for this selection instead of falling back to local sockets. Advanced [paths](paths.md) retain their configured fallback behavior.

The rule governs traffic that enters LowerTier. On desktop systems, OS routes or application proxy settings determine which traffic enters the mesh. Selecting a gateway in a browser does not change the browser device’s OS routes. On [iPhone and iPad](ios-app.md), the packet tunnel also installs default routes and VPN DNS.

A node shares a local IPv4 or IPv6 subnet with `[[export]]` (see [configuration](configuration.md#subnets-delegation-forwards-and-access)).
Peers route to it automatically, or can restrict installed OS routes with `routes.manual` (accepting both IPv4 and IPv6 CIDRs).

A node can also delegate individual IPv4/IPv6 addresses or sub-prefixes from a range it owns using `[[delegate]]` pools:

```toml
[[delegate]]
name = "dmz-v4"
cidr = "192.168.50.0/24"
prefix_len = 32
exclude = ["192.168.50.1/32"]
auto = false
proxy_arp = true
assignments = ["<peer public key>=192.168.50.10/32"]

[[delegate]]
name = "site-v6"
cidr = "2001:db8:ab00::/56" # or "auto" on Linux for an ISP-delegated IPv6 prefix
prefix_len = 64
auto = true
default_route = true
proxy_ndp = true
```

Receiving peers enable `address.accept_delegated = true` (live) to accept pinned static assignments or automatic leases, install the delegated address/prefix on their TUN device, and advertise it back across the mesh so peers route directly to it while traffic to the rest of the delegated range returns through the delegating provider.

For IP traffic, a node picks routes in this order:

1. Overlay and delegated host addresses of peers go to that peer.
2. Delegated sub-prefixes go to the assignee peer.
3. A subnet path with a gateway.
4. Automatic subnet routes from `[[export]]`.
5. Delegated pool return routes and delegated default gateways (`default_route = true`).
6. The internet path, for everything else.

To send traffic through chosen nodes, balance flows across several relays or exits, or pin a subnet to a set of gateways, see [paths and groups](paths.md).
