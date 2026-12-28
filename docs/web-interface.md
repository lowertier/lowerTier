# Web interface

Every node serves a management page. It lists machines, edits routes and settings, shows logs, creates join codes, and can manage other nodes across the network.

The Solid control panel uses `@ui-sdk/solid`. Views follow the URL, so browser Back and Forward restore navigation. In Settings → General → Virtual interface, choose the packet mode and Ethernet bridging together. Restart the instance to apply them.

For keyless access from a trusted local or overlay subnet, add its source CIDR to `gui.open`. Other allowed sources need the access key. Review [access](#access) before opening management to a whole subnet.

## Open it

There are two ways to open the page:

1. **Built into every running node.** By default, each instance serves the page on loopback (`gui.loopback_port`, default `15880`) and on its overlay IPv4 address at TCP port `15880` (`gui.port`).
   Allowed members can open `http://10.44.0.1:15880/` using the node’s overlay address and access key (see [access](#access)).
   `[gui] enabled = false` turns both listeners off.
2. **From the command line (`lowertier gui`).** Starts a local loopback proxy using your control token:

```bash
sudo lowertier gui              # open the page with a temporary access key
lowertier gui --no-open         # print the address only
lowertier gui --listen 127.0.0.1:18080
```

To reach a node's loopback page from another machine without the overlay, forward a port over SSH:

```bash
ssh -L 18080:127.0.0.1:18080 host 'sudo lowertier gui --listen 127.0.0.1:18080 --no-open'
```

## What it shows

- **Machines.** This machine and every peer: address, connection, round trip, traffic, version.
  Filter for direct peers, relayed peers, or peers that need attention: no direct connection, an older version, or 1% loss or more.
  Each row can be renamed and annotated, and opens a detail sheet with live figures, the route, the path editor, and connections.
  The **Offline** filter shows saved machines and their last online times.
  Offline records do not provide routes or network access.
- **Routes.** Organized into four perspectives:
  - **Topology & Policy**: live mesh graph, relay policy, speed tests, relay fallback (`relay.use_relays`), transit, exit service, direct peer dialing (`nat.p2p`), and `limits.max_direct_peers`.
  - **Subnets & Exports**: IPv4 and IPv6 `[[export]]` management with NAT remapping, overlap/conflict detection, system router forwarding, and `routes.manual` overrides.
  - **IP Delegation**: IPv4 and IPv6 `[[delegate]]` pools with utilization bars, static per-peer IP/sub-prefix pinning (with next-free suggestion), live dynamic leases, and the `address.accept_delegated` client switch.
  - **Paths & Routing Table**: `[[path]]` rules, `[[group]]` pools, and a unified filterable IPv4/IPv6 routing table covering peers, exported subnets, and delegated ranges.
- **Logs.** Recent log lines.
- **Settings.** General, Keys, Access, Connectivity, Camouflage, and All options, which lists every option with search and a TOML view.

Options that need a restart are staged, and the page offers to restart the instance.
The header switch picks Auto, Light, or Night.

Names and notes for peers stay on the machine that serves the page, as `[[note]]` tables. Other machines keep their own.
Renaming this machine changes `node.hostname`, which peers see.

The action menu also offers **Offline retention…** for each peer.
This override applies on the node that serves the page.
It preserves the peer's name and note.
Overrides use the public key, so machines that share a reusable credential share the override.
**Forget offline record** removes a saved record.
The record appears again if the machine rejoins.
Record removal does not revoke a credential or change network admission.

```toml
[[note]]
peer = "N2BdrcGbQFyGOmutpWhewjc0ufbs1E80Xlk5BFIFLhg="
name = "builder"
text = "Build box in rack 2."
```

## Select an internet exit

**Machines → Exit node** lists reachable machines advertising exit service. **Use as exit node** in a machine’s detail sheet selects the same gateway. These controls edit the internet path on the managed node, including when managing a remote node. **Serve as exit** in Routes offers the managed machine to other clients.

The selection uses the peer’s public key. **Pending** waits for the routing snapshot, **Active** means the gateway is reachable, and **Unavailable** retains a selection that cannot currently route. **None** clears the internet path. Replacing **Custom routing** requires confirmation and leaves other paths and groups intact. [Routing](routing.md) describes OS capture and proxy behavior.

## Manage other nodes

You can switch the page to manage any other reachable node across the network, using the local node as a bridge over an end-to-end Noise control session:

- Click **Manage node** in a peer's action menu (`...`) or detail sheet, or click **Remote…** in the top bar.
- You can pick a connected peer, a pinned alias from `control.keys` (or `default` when `control.default` is set), or enter any peer's `pubkey:<base64>` and an optional control phrase (`control.secret`).
- While managing a remote node, **Machines**, **Routes**, **Logs**, and **Settings** read and edit that remote node. Click **Return to this machine** in the banner to switch back.

Authorization on the remote node is governed by its `[control]` policy (`control.allow`, `control.grant`, or `control.secret`), not by `[gui]` settings. See [remote control](remote-management.md).

## Join codes

**Add machine**, or **Create join code** under Settings, Keys, makes a code and install commands for Linux, macOS, and Windows.
Any member can make one; there is no coordination server.
A code names the network, carries its admission material, and defaults to tracker discovery (using this node's `discovery.trackers` or the built-in public trackers) so machines can join and maintain the mesh even when no node has a public IP.
You can also select optional bootstrap peers for the new machine to dial first.

- **Network secret code.** Embeds the shared secret and does not expire.
- **Signed credential code.** Embeds a credential issued on the spot, with a lifetime, a reuse limit, and optional groups.
  It needs `network.credential_file` on this machine and `camouflage.admission_secret` on every member,
  because credential machines hold no network secret. Settings, Keys lists issued credentials and revokes them.

When `camouflage.admission_secret` is set, every code carries it.
The new machine uses a code with `lowertier init FILE --join CODE` or `install.sh install --join CODE`.
Join codes need a build newer than release 0.01.

The onboarding form offers three offline retention policies:

| Policy | Behavior |
| --- | --- |
| **Temporary** | Remove the record when the machine loses its route. Use this for VMs and containers. |
| **Keep for a period** | Keep the last online time for 1 hour, 1 day, 7 days, or 30 days. The default is 7 days. |
| **Keep until removed** | Keep the record until you remove it. |

The join code writes the policy to `node.offline_retention` on the new machine.
The joining machine needs a build that supports this option.
The value uses seconds.
`0` selects temporary records.
`-1` selects permanent records.
Positive values cannot exceed 365 days.
The machine advertises this policy to other nodes.
Each observer can override the policy through its action menu.
Retention controls display metadata.
Credential lifetime and revocation still control network access.
Shared-secret codes retain their existing unlimited reuse.

Nodes sample authenticated routes once each second, even when no browser is open.
History starts when the updated observer first sees a machine.
The last online time means the last route observation by that node.
Different observers can report different times.
The observer saves history beside its configuration as `<name>.machines.json`.
History survives daemon restarts.
Steady observations are saved once each minute.
Membership and retention changes are saved immediately.
Instances without a configuration file keep history in memory.
History holds at most 1024 machines.
The oldest finite records make space when the history is full.
Permanent records remain.
If all records are permanent, the observer cannot retain additional records.

## Access

```toml
[gui]
port = 15880
loopback_port = 15880             # give each instance on one host its own port
allow = ["10.44.0.0/24"]          # sources that may connect; they need the key
open = ["10.44.0.10/32"]          # sources that may connect and control without the key
# key_file = "/etc/lowertier/gui.key"
```

- Without `allow`, peers in the node's overlay subnet may connect with the access key. An empty list allows only the node itself and `open` sources.
- The key lives in `gui.key` beside the control token (mode 0600), or at `gui.key_file`.
- `open` trusts the source address alone. Use it only for networks you control; a router that masquerades a LAN makes the whole LAN one address.
- Changes need an instance restart. Settings, Access edits the same options.

The page is plain HTTP inside the encrypted overlay. Sources outside `allow` and `open` get no response, and at most 32 connections are served at once.
The daemon-served `[gui]` listener is pinned to the local daemon and instance that serve it (it cannot switch to other local daemons on the same host), whereas `lowertier gui` can switch between local daemons and instances. Both can manage remote nodes across the network via [remote control](remote-management.md).
With a userspace interface, the overlay listener runs inside the userspace stack.

## Security

The `lowertier gui` process holds the control token; the browser never sees it.
Each run creates a random key and passes it in the URL fragment, which browsers do not send to servers.
Every API request carries the key in an `x-lowertier-key` header, and the browser keeps it in `sessionStorage` for the tab.
Requests whose `Host` or `Origin` names another site are refused, which blocks DNS rebinding.
Responses forbid framing and load scripts and styles only from the server.
The overlay's SOCKS5 and HTTP proxies cannot connect to loopback listeners, so peers reach the page only through its overlay listener and its source checks.

## API

Requests and responses use JSON with `Content-Type: application/json`.
RPC messages use generated protobuf JSON.
Protobuf 64-bit integers are decimal strings. Default fields can be absent.
HTTP envelope fields, including sample times and the top-level configuration revision, remain JSON numbers.
Configuration editor documents retain TOML syntax.

| Request | Returns or does |
| --- | --- |
| `GET /api/nodes` | Running nodes on this machine. |
| `GET /api/schema` | The option registry: path, type, values, default, and when a change applies. |
| `GET /api/snapshot` | Node, peers, routes, relay, discovery, and listeners in one sample. |
| `GET /api/config` | Active and staged configuration and options waiting for a restart. |
| `POST /api/config` | Apply `set` values keyed by option path and a `clear` list. `stage: true` stores restart-class options. |
| `POST /api/rpc/<Method>` | Any Control API method by protobuf name, for example `ReadLogs`. |

`GET /api/snapshot` returns saved records in `offline_machines`, separate from live `peers`.
`ListOfflineMachines` reads history in pages of at most 128 records and 64 KiB.
`ForgetMachine` removes one offline record by its `id`.
Remote removal requires `config.write` access to `note`.

Add `?node=<portal or name>` and `?instance=<name>` when using `lowertier gui` to address another daemon or instance on the same machine.
Add `?remote=<alias, key, or default>` (and optionally `?via_instance=<local instance>`) to forward the request to another node over an end-to-end Noise control session. Pass the remote control phrase in the `x-lowertier-remote-secret` header when the remote node uses `control.secret`.

```bash
curl -s -H "x-lowertier-key: $KEY" -H "Content-Type: application/json" \
  -X POST --data-binary @- http://127.0.0.1:15880/api/config <<'JSON'
{"stage": true, "set": {"relay.policy": "latency"}}
JSON
```

Use dotted keys in `set` to keep the exact path.
`"acl.tcp_ports": ["22"]` changes only that list. Setting `acl` replaces the whole table.

`CreateJoinCode` needs a loopback or in-process control channel, or the `admin` grant for remote callers.
A loopback caller with the control token may also list, issue, and revoke credentials without `--admin-token`.

## Development

The page is a SolidJS app in `lowertier/gui`. The built files in `lowertier/gui/dist` are committed and embedded in the binary, so Rust builds need no Node.

```bash
cd lowertier/gui
pnpm install
pnpm build          # type-check and write dist/
pnpm dev            # dev server; proxies /api to a running `lowertier gui`
```

Build without the page by leaving out the `gui` feature.
After building, `python3 script/tests/gui-proxy-test.py --binary target/release/lowertier` checks instance selection, access keys, and Host checks with two local nodes.


## Camouflage

Settings → Camouflage (`/settings/camouflage`) shows this node’s TLS listener names, HTTP authority, WebSocket path and probe handling. The port editor updates listener URLs and existing advertisements. HTTP/2 and WSS need separate TCP sockets on a shared bind address. A reverse proxy can expose both on one public port. Listener port changes take effect after a restart.

The connection editor in Settings and in each machine’s detail drawer uses the peer’s public key. It shows the last available listener advertisements and outbound connections. Blank overrides inherit destination settings. Reset removes that peer’s overrides for subsequent connections. See [Camouflage](camouflage.md) for the corresponding configuration.
