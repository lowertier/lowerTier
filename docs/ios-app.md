# LowTier for iPhone and iPad

The universal SwiftUI app in `ios/` requires iOS or iPadOS 16 or later. The app manages one saved network. Its [packet tunnel extension](https://developer.apple.com/documentation/networkextension/nepackettunnelprovider) runs the Rust core, even when the app leaves the foreground.

## Connect a device

1. Open **Connect → Set Up Network**. Choose **Quick Setup** for a shared secret or **Import TOML** to paste a profile or choose a file up to 256 KiB.
2. For Quick Setup, enter the network name, secret, a unique private IPv4 address with a prefix such as `10.44.0.2/24`, and a reachable peer or tracker URL. Peer schemes are `quic://`, `h2://` and `wss://`.
3. Save the profile and tap **Connect**. Approve the system VPN configuration prompt. The extension validates the full configuration when starting. A saved profile alone does not establish connectivity.
4. Tap either local address to copy it. Confirm connectivity to a known member before relying on the tunnel.

For a static IPv4 profile, leaving `address.ipv6` unset or choosing `"auto"` derives the same intra-mesh IPv6 ULA as the desktop core from the network and node identity. To disable it use `address.ipv6 = "off"`. Use a static IPv6 address with prefix to override it. The interface carries routed IP. Ethernet bridging requires a separate [TAP-capable node](ethernet.md).

**Connect On Demand** is optional. Enabling it installs an `NEOnDemandRuleConnect` in the system VPN preferences. A manual disconnect turns off the rule so the system does not immediately reconnect. To replace or remove the profile, turn off On Demand and disconnect. Replacing a profile can change the node identity.

## Find peers and inspect paths

- **Connect** shows the system VPN state, observed underlay, IP addresses and byte totals for the current peer connections. Counters can reset when a connection is replaced.
- **Machines** searches names and addresses. Open a machine for its connection details. The hybrid session badge requires the core to report an established end-to-end session. A relay route alone is insufficient.
- **Routes** lists destinations, hop counts and measured RTT. A direct link counts as one hop. Missing measurements show a dash.
- **Settings** manages the profile, appearance and connection rules. Open **Network Path** to inspect cost, Low Data Mode and the last change. **Share Connection Log** exports recent in-memory lifecycle events, excluding raw core messages, secrets and peer addresses.

The app uses native tabs, navigation stacks, forms, lists and sheets. Regular-width layouts use the adaptive sidebar on iPadOS 18 and later. System controls pick up [Apple’s navigation materials](https://developer.apple.com/design/human-interface-guidelines/materials) on supported releases. Grouped content uses semantic colors and scalable text. Light, dark and system appearance are available.

The app samples the provider every two seconds while active and connected. A request identifier rejects late responses after a timeout or connection change. Snapshots request up to 256 peers and 256 routes. Browser access uses the separate Solid [web interface](web-interface.md). The browser preview at `?layout=app` has no native VPN privileges.

## Network changes and sleep

The extension combines `NWPathMonitor` with the provider’s `defaultPath` observation. It waits approximately 300 ms for changes to settle and ignores duplicate fingerprints. The snapshot includes interface type, status, cost, constraints, IP families and the last change time. Cellular is a path type and does not identify a radio generation.

An unavailable path puts the provider into reassertion. Recovery clears reassertion once the path is usable. Sleep suppresses transient notifications. Wake schedules a major refresh after approximately 400 ms of quiet.

Following the distinction between minor and major changes in [Tailscale’s public engine](https://github.com/tailscale/tailscale/blob/main/wgengine/userspace.go), LowTier applies different recovery work to each event. This is LowTier’s own implementation.

- A cost or constraint change refreshes STUN observations, wakes tracker and mapping tasks, and clears manual reconnect backoff.
- A change of interface or IP family, restoration after path loss, or wake also invalidates cached NAT and IPv6 observations. Results from probes started on an older path cannot refill those caches.
- Existing direct connections get an immediate liveness probe. If a connection has received no additional packets after four seconds and its receiver is not backpressured, the liveness task initiates closure. Active connections can survive the change. Actual recovery depends on transport, NAT and peer availability.

## Native packet path

```mermaid
flowchart LR
    UI["SwiftUI"] --> Manager["NETunnelProviderManager"]
    Manager --> Extension["Packet tunnel extension"]
    OS["iOS IP stack"] <-->|NEPacketTunnelFlow| Extension
    Extension <-->|Bounded batch FFI| Core["LowTier Rust core"]
    Core <-->|QUIC / H2 / WSS| Peers["Network members"]
```

Packets do not pass through JavaScript or WebView IPC.
The public packet-flow API supplies and accepts IP packet batches.
The C FFI passes those batches to the existing NIC forwarding and authenticated transport paths.
The adapter retains the current routing, ACL, and encryption behavior.

Each batch contains at most 64 packets.
The existing ring capacity limits each direction to 128 queued packets.
The native input loop waits for capacity before requesting another OS batch.
Closing the interface cancels blocked input and waits for the final output callback.
Consumer closure wakes a producer that waits for packet credits.
One atomic claim prevents two interfaces from attaching to one instance.
Writer generations reject errors from superseded interfaces.

The extension fixes both interface MTUs at 1280 bytes.
Profiles require a static `address.ipv4`.
The OS captures that subnet and the explicit IPv4 routes in the profile.
An explicit or automatically derived IPv6 address also installs its subnet route.
Overlay route changes do not automatically change OS capture routes.
This version does not install VPN DNS settings or support DHCP address changes.

## Credentials and control

The shared Keychain stores the profile, network secret, and generated private identity.
Items use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`.
The extension saves a generated identity before it starts network operations.
Reconnects therefore retain the node identity.
Replacing a profile creates a new identity unless the imported configuration contains its existing private key.

The system VPN configuration stores the display name, provider identifier, connection rules and a profile ID. The provider reads the credentials from the shared Keychain.
Shared UserDefaults contain the last connection error.
Parser diagnostics that can contain configuration secrets do not reach shared diagnostics.
Imports must contain credentials directly. File references are rejected.

The extension disables the embedded Web UI.
The containing app uses provider messages for inspection.
Allowed methods are `GetNode`, `ListPeers`, `ListRoutes`, `ListPaths`, `GetStats`, `ReadLogs`,
`GetDiscovery`, `GetRelay`, and `ListListeners`.
The provider selects the instance ID and rejects other methods.
Profile replacement requires a disconnected VPN.

## Build and sign

Use an Apple Silicon Mac with Xcode, XcodeGen, Rust and `protoc`. Install the Rust `aarch64-apple-ios` target for the repository toolchain. From the repository root run the following command.

```sh
script/ios/package-native.sh
```

This builds the static core, generates the project from `ios/project.yml`, builds a Release device bundle without signing, checks the host and embedded extension, then validates a ZIP with `Payload/LowTier.app`. The default output directory is `benchmark-results/.work/ios-v0.0.6-shots/`. Pass a different output directory as the first argument if needed.

For a signed device build, run `python3 script/ios/build-core.py`, generate the project with `(cd ios && xcodegen generate)`, then open `ios/LowTier.xcodeproj`. Configure the same development team on both targets. Use registered identifiers and matching provisioning profiles for the host and its `.PacketTunnel` extension. Both targets require the packet tunnel capability, a shared App Group and a shared Keychain access group. Update `LOWTIER_BUNDLE_ID` in the project specification if needed. Rebuild the static archive after Rust changes.

## Local verification

```sh
cargo test --locked --lib -- network_changes tracker_discovery peer_conn_ping
cargo test --locked -p lowertier-ffi --no-default-features --features c-abi,packet-tunnel -- --test-threads=1
cargo test --locked -p lowertier-ffi --lib -- --test-threads=1
python3 script/ios/test-control.py
script/ios/render-native.sh
```

The Swift fixtures test the control bridge, packet batches, cancellation, path transitions and On Demand policy without changing system VPN preferences. The Catalyst runner hosts the SwiftUI views with synthetic snapshots at compact and regular widths. It writes 2× PNGs for 390 × 844, 820 × 1180 and 1180 × 820 point layouts. It runs independently of CoreSimulator. The fixture target is excluded from the iOS app. Label these images as Catalyst previews when using them in a demonstration. System chrome and safe areas may differ on hardware.

For an additional user-space check, complete [Carryseed](https://github.com/everettjf/carryseed) setup interactively and drag `LowTier.ipa` onto its running window. Check startup, setup, import, navigation, appearance and long text. Agent access is optional and must be enabled by the user. Importing an unsigned IPA does not establish that the environment supports signed Network Extensions, shared Keychain access or a real VPN.

## Signed-device checklist

Test on both a phone and a tablet, including split view, large text, Reduce Transparency and both appearances. Verify the system consent prompt, Keychain persistence after restart, IPv4 and IPv6 delivery, On Demand and manual disconnect. During a sustained transfer, switch between Wi-Fi and cellular, interrupt connectivity, then lock and wake the device. Record time to the first delivered packet after each change, loss, latency, goodput, extension memory and CPU per delivered Gbit. Check that a delayed reply cannot repopulate a disconnected dashboard.
