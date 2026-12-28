# Getting started

This page installs lowertier, connects two machines, and keeps the node running as a service.

## Install

Package managers install the commands without registering a background service.

**Release archive.** Platform archives and `SHA256SUMS` are published on [Releases](https://github.com/lowertier/lowerTier/releases).
Each ZIP archive holds `lowertier` (the node, the command-line tool, and the dashboard) and `lowertier-tracker`.
Windows archives also hold the driver files.

**iPhone and iPad.** The unsigned `lowertier-ios-arm64-v<VERSION>.ipa` on [GitHub Releases](https://github.com/lowertier/lowerTier/releases) includes the app and VPN extension. Physical devices require [signing and provisioning](ios-app.md#build-and-sign) for both targets.

**Linux and macOS, as a service.** The installer downloads the matching x86_64 or ARM64 release directly from GitHub. The default configuration is `/opt/lowertier/config/default.toml`. Linux uses systemd (`lowertier@default`) or OpenRC (`lowertier`). macOS uses a system LaunchDaemon (`com.lowertier.default`) with output in `/var/log/lowertier-default.log`.

```bash
curl -fsSL https://raw.githubusercontent.com/lowertier/lowerTier/main/script/install.sh | sudo bash -s -- install
```

The same command accepts `update`, `uninstall`, and `help` in place of `install`. An update checks every `config/*.toml` with the new binary before replacing either executable, then restarts active services. Uninstall keeps configuration, keys and logs.

An absolute parent directory after the command changes the installation location. For example, `install /srv` uses `/srv/lowertier`. With `--skip-folder-fix`, the directory is used exactly as given. Updates and removal take the same directory arguments. The directory and its parents must be under administrator control. The optional `--gh-proxy URL` prefixes the archive download URL. `--no-gh-proxy` selects direct downloads.

### Python and uv

The PyPI package (`lowertier`) ships prebuilt wheels containing both native programs and the Windows drivers where applicable. It requires Python 3.9 or newer and has no Python dependencies.

```bash
pip install lowertier
python -m lowertier --version

# Alternatively, uv manages a dedicated environment
uv tool install lowertier
```

A mirror index is also served at `https://lowertier.github.io/simple/` (`--index-url https://lowertier.github.io/simple/`), and a downloaded wheel installs directly with `pip install ./<wheel-filename>`. The commands are `lowertier` and `lowertier-tracker`. The Python helper `lowertier.binary_path()` returns the installed executable path.

### Cargo

Cargo-binstall reads the package metadata from Git and downloads the corresponding release. Each command installs one executable. On Windows the full release ZIP or wheel also places the required driver files beside the node.

```bash
cargo binstall --git https://github.com/lowertier/lowerTier lowertier
cargo binstall --git https://github.com/lowertier/lowerTier lowertier-tracker
```

### Build from source

The Git commands build the current revision. It may differ from a published release with the same version. The node build requires Rust, a native C/C++ toolchain, Clang and `protoc`. The repository pins a nightly toolchain for rustup and configures the `mold` linker for GNU Linux builds in the checkout. A standalone Cargo Git install uses the caller’s Rust toolchain.

```bash
# Both commands in the current Python environment
pip install git+https://github.com/lowertier/lowerTier.git

# Individual commands in Cargo's bin directory
cargo install --git https://github.com/lowertier/lowerTier --locked lowertier
cargo install --git https://github.com/lowertier/lowerTier --locked lowertier-tracker
```

A local checkout also supports `pip install .` or a direct Cargo build.

```bash
git clone https://github.com/lowertier/lowerTier.git
cd lowerTier
cargo build --release --locked -p lowertier --bins
sudo install -m 0755 target/release/lowertier /usr/local/bin/lowertier
lowertier --version
```

The default build includes TAP/TUN, all three transports, the proxy, the `top` dashboard, and the web interface.
Add `--features full` for Magic DNS.

## Connect two machines

Machines find each other through BitTorrent trackers, so neither needs a fixed address or an open port.
Each machine announces a hash of the network name and secret to the trackers, gets back the addresses of other members, and connects to them.
Connected members then share what they know, punch direct paths through NAT, and relay for each other when a direct path fails.

`lowertier init` writes a configuration file, a random network secret, and an identity key, with mode 0600.

On Node A:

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

On Node B, run the same commands with `--ipv4 10.44.0.2/24`.
Before starting Node B, replace its `office.secret` with Node A's copy.
The secret is the shared network credential.

Add a third machine, or a tenth, the same way. Each one needs only the network name, the secret, and the trackers.

## Check it

On Node B:

```bash
sudo lowertier peers
ping 10.44.0.1
```

The peer list shows connected nodes and their available transports.
A `direct` connection carries traffic between Node A and Node B without a relay.
`sudo lowertier discovery` shows each tracker's status and the addresses it returned.
If Node A started before Node B, discovery can depend on Node A's next announce.
See [discovery and NAT traversal](nat-traversal.md#how-long-discovery-takes).

## Connect to a known address

If one machine has a reachable address, the other can dial it directly, with or without trackers:

```bash
lowertier init office.toml --network office --ipv4 10.44.0.2/24 --peer quic://192.0.2.10:11012
```

The dialed machine must accept TCP port `11010` (HTTP/2) and TCP and UDP port `11012` (WSS and QUIC).

## More checks

`sudo lowertier status` shows the node, its addresses, NAT type, trackers, listeners, and peers on one screen.
If something is wrong, `sudo lowertier doctor` checks each layer and prints a fix.
`sudo lowertier top` is a live dashboard, and `sudo lowertier gui` opens the [web interface](web-interface.md).

The commands find the running node by themselves.
A node run as root keeps its control token readable only by root, so the commands need `sudo`.
Set `control.token_group` to let a Unix group manage the node without `sudo`.

## Join codes

Builds newer than 0.01 can skip copying the secret.
Create a join code in the web interface under **Add machine**, then on the new machine:

```bash
lowertier init office.toml --join lt1.xxxx
```

On Linux and macOS, the install script takes the same code and starts the service:

```bash
curl -fsSL https://raw.githubusercontent.com/lowertier/lowerTier/main/script/install.sh | sudo bash -s -- install --join lt1.xxxx
```

A code carries the network name, the network secret or a signed credential, and the peers to dial first.
See [join codes](web-interface.md#join-codes).

## Run as a service

```bash
sudo lowertier service install -- -c /etc/lowertier/office.toml
sudo lowertier service status
```

`service install` registers `lowertier run` with the given arguments with the system service manager.
`service start`, `stop`, and `uninstall` do what they say.

## Next

- No root on this machine? Use [proxy mode](proxy-mode.md).
- Bridge a physical LAN into the network: [Ethernet](ethernet.md).
- Peers behind NAT with no public address: [NAT traversal](nat-traversal.md).
- Every option: [configuration](configuration.md) and the [option reference](options.md).
