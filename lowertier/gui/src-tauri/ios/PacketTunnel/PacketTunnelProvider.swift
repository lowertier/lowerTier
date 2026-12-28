import Foundation
import NetworkExtension
import Network

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let work = DispatchQueue(label: "com.lowertier.vpn-control")
    private var bridge: PacketBridge?
    private var instanceName: String?
    private var instanceID: String?
    private var pathObserver: NSKeyValueObservation?
    private var monitor: NWPathMonitor?
    private var recovery = PathRecovery()
    private var generation = 0
    private var starting: ((Error?) -> Void)?

    private var profile: TunnelProfile?
    private var settings: NEPacketTunnelNetworkSettings?
    private var changingExit = false

    private func prepare(_ profile: inout TunnelProfile) throws -> [String: Any] {
        var output: UnsafePointer<CChar>?
        guard profile.config.withCString({ prepare_packet_tunnel_config($0, &output) }) == 0,
              let output else { throw coreError() }
        defer { free_string(output) }
        guard let doc = try JSONSerialization.jsonObject(with: Data(String(cString: output).utf8)) as? [String: Any],
              let config = doc["config"] as? String, let custom = doc["custom_exit"] as? Bool else { throw coreError() }
        profile.config = config
        profile.customExit = custom
        profile.allowsIPv6 = doc["ipv6"] is [String: Any]
        return doc
    }

    private func publish(_ profile: TunnelProfile) throws {
        guard let name = instanceName, name.withCString({ name in
            profile.config.withCString { packet_tunnel_apply_paths(name, $0) }
        }) == 0 else { throw coreError() }
    }

    private func changeExit(_ key: String, profileID: String, reply: @escaping (Data?) -> Void) throws {
        guard !changingExit, starting == nil, let old = profile, old.id == profileID,
              let previous = settings, let stored = try ProfileStore.load(),
              stored.id == old.id, stored.config == old.config else {
            throw TunnelError.message("The profile is busy or has changed.")
        }
        var next = try old.selecting(key)
        let updated = try TunnelSettings.make(prepare(&next))
        guard next.exitKey == (key.isEmpty ? nil : key) else { throw coreError() }
        let revision = generation
        changingExit = true
        let failure = Data(#"{"error":{"message":"Could not change the exit node."}}"#.utf8)
        // Publish the route first. Until capture is installed, the new selection
        // is pending. On clear, existing captured traffic is dropped until release.
        let candidate = next
        do {
            try ExitChange.apply(from: old, to: candidate,
                current: { revision == self.generation },
                publish: self.publish,
                install: { forward, done in
                    self.setTunnelNetworkSettings(forward ? updated : previous) { error in
                        self.work.async { done(error) }
                    }
                },
                persist: ProfileStore.save,
                finish: { success, rollbackError in
                    guard revision == self.generation else { reply(failure); return }
                    self.changingExit = false
                    if success {
                        self.profile = candidate
                        self.settings = updated
                    } else if let rollbackError {
                        self.fail(rollbackError, generation: revision)
                    }
                    reply(success ? Data("{}".utf8) : failure)
                })
        } catch {
            changingExit = false
            throw error
        }
    }

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        work.async {
            self.generation += 1
            let generation = self.generation
            self.starting = completionHandler
            do {
                guard var profile = try ProfileStore.load(),
                      let configuration = self.protocolConfiguration as? NETunnelProviderProtocol,
                      configuration.providerConfiguration?["profileID"] as? String == profile.id else {
                    throw TunnelError.message("The saved VPN profile is missing or has changed.")
                }
                let prepared = try self.prepare(&profile)
                guard let name = prepared["instance_name"] as? String,
                      let id = prepared["instance_id"] as? String else { throw self.coreError() }
                let config = profile.config
                let settings = try TunnelSettings.make(prepared)
                let mtu = settings.mtu?.intValue ?? 1280
                try ProfileStore.save(profile)
                self.profile = profile
                self.settings = settings
                self.setTunnelNetworkSettings(settings) { error in
                    self.work.async {
                        guard generation == self.generation else { return }
                        do {
                            if let error { throw error }
                            let bridge = PacketBridge(
                                mtu: mtu,
                                deliver: { [weak provider = self] packets, protocols in
                                    provider?.packetFlow.writePackets(packets, withProtocols: protocols) ?? false
                                },
                                fail: { [weak provider = self] error in provider?.fail(error, generation: generation) }
                            )
                            self.bridge = bridge
                            // Enforce a single active LowTier core instance inside the iOS extension.
                            _ = retain_network_instance(nil, 0)
                            guard config.withCString({ run_network_instance($0) }) == 0 else { throw self.coreError() }
                            self.instanceName = name
                            self.instanceID = id
                            self.startPathObservation(generation: generation)
                            self.waitUntilReady(bridge, generation: generation, deadline: Date().addingTimeInterval(20))
                        } catch { self.fail(error, generation: generation) }
                    }
                }
            } catch { self.fail(error, generation: generation) }
        }
    }

    private func waitUntilReady(_ current: PacketBridge, generation: Int, deadline: Date) {
        guard generation == self.generation, bridge === current, let instanceName else { return }
        do {
            if try current.start(instance: instanceName) {
                ProfileStore.diagnostics?.removeObject(forKey: "lastError")
                readPackets(current, generation: generation)
                let complete = starting
                starting = nil
                complete?(nil)
            } else if Date() < deadline {
                work.asyncAfter(deadline: .now() + 0.1) {
                    self.waitUntilReady(current, generation: generation, deadline: deadline)
                }
            } else {
                throw TunnelError.message("The VPN core did not become ready.")
            }
        } catch { fail(error, generation: generation) }
    }

    private func readPackets(_ current: PacketBridge, generation: Int) {
        packetFlow.readPackets { [weak self, weak current] packets, protocols in
            guard let self, let current else { return }
            current.send(packets, protocols: protocols) { [weak self, weak current] in
                guard let self, let current else { return }
                self.work.async {
                    guard generation == self.generation, self.bridge === current else { return }
                    self.readPackets(current, generation: generation)
                }
            }
        }
    }

    private func coreError() -> Error {
        // Parser diagnostics can contain configuration secrets.
        return TunnelError.message("The VPN core rejected the configuration or packet interface.")
    }

    private func fail(_ error: Error, generation expected: Int) {
        work.async {
            guard expected == self.generation else { return }
            ProfileStore.diagnostics?.set(error.localizedDescription, forKey: "lastError")
            let complete = self.starting
            self.starting = nil
            self.cleanup {
                if let complete { complete(error) } else { self.cancelTunnelWithError(error) }
            }
        }
    }

    private func startPathObservation(generation: Int) {
        let monitor = NWPathMonitor()
        self.monitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self, self.generation == generation else { return }
            let value = PathFingerprint.read(path)
            guard value != self.recovery.latest else { return }
            self.recovery.latest = value
            self.scheduleRecovery()
        }
        monitor.start(queue: work)
        pathObserver = observe(\.defaultPath, options: [.initial, .new]) { [weak self] provider, _ in
            let up = provider.defaultPath.map { $0.status == .satisfied }
            self?.work.async { [weak self] in
                guard let self, generation == self.generation, self.recovery.defaultAvailable != up else { return }
                self.recovery.defaultAvailable = up
                self.scheduleRecovery()
            }
        }
    }

    private func scheduleRecovery() {
        guard !recovery.sleeping else { return }
        recovery.invalidate()
        let token = recovery.revision
        let expected = generation
        work.asyncAfter(deadline: .now() + recovery.delay) { [weak self] in
            guard let self, self.generation == expected, token == self.recovery.revision,
                  let name = self.instanceName, !self.recovery.sleeping else { return }
            self.reasserting = self.recovery.offline
            guard let change = self.recovery.settle(token) else { return }
            let result = name.withCString { name in
                change.reason.withCString { packet_tunnel_notify_network_change(name, change.major ? 1 : 0, $0) }
            }
            if result != 0 {
                ProfileStore.diagnostics?.set("Path refresh unavailable.", forKey: "lastError")
            }
        }
    }

    private func cleanup(_ completion: @escaping () -> Void) {
        generation += 1
        pathObserver?.invalidate()
        pathObserver = nil
        monitor?.cancel()
        monitor = nil
        recovery = PathRecovery()
        reasserting = false
        bridge?.stop {}
        bridge = nil
        if let name = instanceName {
            name.withCString { name in
                var names: [UnsafePointer<CChar>?] = [name]
                _ = delete_network_instance(&names, 1)
            }
        }
        instanceName = nil
        instanceID = nil
        changingExit = false
        settings = nil
        profile = nil
        completion()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        work.async {
            self.recovery.sleep()
            completionHandler()
        }
    }

    override func wake() {
        work.async {
            guard self.bridge != nil else { return }
            self.recovery.wake()
            self.scheduleRecovery()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        work.async {
            let starting = self.starting
            self.starting = nil
            self.cleanup {
                starting?(TunnelError.message("The VPN connection was stopped."))
                completionHandler()
            }
        }
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        work.async {
            let response: [String: Any]
            do {
                guard messageData.count <= 256 * 1024,
                      let request = try JSONSerialization.jsonObject(with: messageData) as? [String: Any],
                      let path = request["path"] as? String else {
                    throw TunnelError.message("The provider request is invalid.")
                }
                if path == "setExitNode", let key = request["key"] as? String,
                   let profileID = request["profileID"] as? String, let completionHandler {
                    try self.changeExit(key, profileID: profileID, reply: completionHandler)
                    return
                }
                if path == "snapshot" {
                    var node = try self.rpc("GetNode")
                    if self.changingExit {
                        node["exit_status"] = "connecting"
                        node["active_exit"] = ""
                    }
                    let peers = try self.rpc("ListPeers", ["page": ["limit": 256]])
                    let routes = try self.rpc("ListRoutes", ["include_paths": true, "page": ["limit": 256]])
                    response = [
                        "instance": self.instanceName ?? "", "sampled_at_unix_ms": Date().timeIntervalSince1970 * 1000,
                        "underlay": self.recovery.metadata, "node": node, "peers": peers["peers"] ?? [], "routes": routes["routes"] ?? []
                    ]
                } else if path.hasPrefix("rpc/") {
                    let method = String(path.dropFirst(4))
                    let allowed: Set<String> = [
                        "GetNode", "ListPeers", "ListRoutes", "ListPaths", "GetStats", "ReadLogs",
                        "GetDiscovery", "GetRelay", "ListListeners"
                    ]
                    guard allowed.contains(method) else { throw TunnelError.message("This provider command is not permitted.") }
                    response = try self.rpc(method, request["body"] as? [String: Any] ?? [:])
                } else {
                    throw TunnelError.message("Unknown provider request.")
                }
            } catch {
                response = ["error": ["code": "unavailable", "message": error.localizedDescription]]
            }
            completionHandler?(try? JSONSerialization.data(withJSONObject: response))
        }
    }

    private func rpc(_ method: String, _ payload: [String: Any] = [:]) throws -> [String: Any] {
        guard let id = instanceID else { throw TunnelError.message("The VPN core is stopped.") }
        var body = payload
        body["meta"] = ["instance_id": id]
        let text = String(decoding: try JSONSerialization.data(withJSONObject: body), as: UTF8.self)
        var output: UnsafePointer<CChar>?
        let result = "api.control.v1.ControlPlaneV1Rpc".withCString { service in
            method.withCString { method in text.withCString { call_json_rpc(service, method, nil, $0, &output) } }
        }
        guard result == 0, let output else { throw coreError() }
        defer { free_string(output) }
        guard let doc = try JSONSerialization.jsonObject(with: Data(String(cString: output).utf8)) as? [String: Any] else {
            throw TunnelError.message("The core returned an invalid control response.")
        }
        if let error = doc["error"] as? [String: Any] {
            throw TunnelError.message(error["message"] as? String ?? "The control request failed.")
        }
        return doc
    }
}
