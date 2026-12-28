# lowertier

lowertier connects your machines across NATs without a central controller or hosted management service. Each node manages its own configuration and decides which peers to trust.

- **Find peers.** Bootstrap with public or self-hosted BitTorrent trackers or a known peer. Members gossip about reachable peers, try direct paths and relay when needed. Admit a node with a shared secret or a signed credential from `lowertier creds issue`.
- **Route IP by default.** Linux, FreeBSD, macOS and Windows use L3 TUN. Choose private IPv4 addresses and get an automatic intra-mesh IPv6 ULA. Linux and FreeBSD can opt into [Ethernet bridging](docs/ethernet.md) for ARP, VLANs and other frames.
- **Choose a gateway per client.** An eligible machine can provide [internet access or a route to a private subnet](docs/routing.md). Linux and FreeBSD nodes can also bridge Ethernet networks. The [web interface](docs/web-interface.md) and [iPhone and iPad app](docs/ios-app.md) offer an exit picker.
- **Protect traffic.** Hybrid Noise combines X25519 and ML-KEM-768 and binds direct sessions to TLS 1.3 exporters. Direct neighbors use transport encryption. Relays forward end-to-end sealed payloads.
- **Choose a transport.** Use HTTP/3 over QUIC (`quic://`), HTTP/2 (`h2://`) or secure WebSocket (`wss://`). [Share port 443](docs/camouflage.md) with an ordinary website using Caddy.
- **Run one binary.** Manage nodes through the CLI or the built-in [web interface](docs/web-interface.md). Userspace SOCKS5 and HTTP proxies work without a kernel interface.

Documentation: **[lowertier.github.io](https://lowertier.github.io)**, or [docs/](docs/README.md) in this repository.

## Install

[Release archives](https://github.com/lowertier/lowerTier/releases) include both commands for Linux, macOS and Windows. The service installer also creates a configuration and starts the node.

**iPhone and iPad.** The unsigned `lowertier-ios-arm64-v<VERSION>.ipa` on [GitHub Releases](https://github.com/lowertier/lowerTier/releases) includes the app and VPN extension. Physical devices require [signing and provisioning](docs/ios-app.md#build-and-sign) for both targets.

**Linux and macOS, as a service**

```bash
curl -fsSL https://raw.githubusercontent.com/lowertier/lowerTier/main/script/install.sh | sudo bash -s -- install
```

**Python 3.9+** · Each wheel installs both commands (`lowertier` and `lowertier-tracker`).

```bash
pip install lowertier

# Or as an isolated tool
uv tool install lowertier

# Build the current Git checkout with Cargo
pip install git+https://github.com/lowertier/lowerTier.git
```

**Cargo** · The first command downloads a release binary. The second builds from Git.

```bash
cargo binstall --git https://github.com/lowertier/lowerTier lowertier
cargo install --git https://github.com/lowertier/lowerTier --locked lowertier
```

The tracker uses the same commands with `lowertier-tracker` as the final argument. [Getting started](docs/getting-started.md#install) covers build dependencies, Windows drivers and service setup.

## Connect two machines

On Node A, write a configuration and add the trackers:

```bash
lowertier init office.toml --network office --ipv4 10.44.0.1/24
cat >> office.toml <<'EOF'

[discovery]
trackers = [
  "udp://tracker.opentrackr.org:1337/announce",
  "http://tracker.opentrackr.org:1337/announce",
  "https://tracker.nekomi.cn:443/announce",
]
EOF
sudo lowertier run -c office.toml
```

On Node B, use `--ipv4 10.44.0.2/24`.
Before starting Node B, replace its `office.secret` with Node A's copy.
The secret is the shared network credential.

Neither machine needs to know the other's address. Once they find each other, `sudo lowertier status` lists the other machine and `ping 10.44.0.1` works.
Two NATs that both refuse direct paths need a third member that both can reach; it relays.

A tracker learns the network's rendezvous hash and the members' public addresses, never the secret or the traffic. See [discovery and NAT traversal](docs/nat-traversal.md).
If you know an address, `--peer quic://192.0.2.10:11012` on `init` dials it directly, with or without trackers.

[Getting started](docs/getting-started.md) continues with services, checks, and join codes.

## Documentation

| Guide | Covers |
| --- | --- |
| [Configuration](docs/configuration.md) | The config file, changing a running node, peers, listeners, access control |
| [Commands](docs/commands.md) | Every command, JSON output, exit codes |
| [Ethernet](docs/ethernet.md) | Layer 2 between nodes, bridging a LAN |
| [Proxy mode](docs/proxy-mode.md) | Joining without root |
| [Discovery and NAT traversal](docs/nat-traversal.md) | Trackers, hole punching, relays, and running your own tracker |
| [Routing](docs/routing.md) and [paths](docs/paths.md) | Relays, exit nodes, subnets, chosen routes |
| [Camouflage](docs/camouflage.md) | Port 443 with a website, CDNs |
| [Web interface](docs/web-interface.md) | The management page and join codes |
| [iOS app](docs/ios-app.md) | Native SwiftUI on iPhone and iPad, VPN setup and signing |
| [Remote control](docs/remote-management.md) | Managing and SSH into other nodes |
| [Security](docs/security.md) | Admission, encryption, what observers see |
| [Option reference](docs/options.md) | Every option |

## Status

Configuration and protocol may still change between releases without a migration path.
The protocol has not had an external security audit.

lowertier began as a fork of [EasyTier](https://github.com/EasyTier/EasyTier).

## License

[LGPL-3.0](LICENSE). See [CONTRIBUTING.md](CONTRIBUTING.md) to work on the code.
