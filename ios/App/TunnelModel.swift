import Foundation
import NetworkExtension
import SwiftUI

typealias Document = [String: Any]

private func number(_ value: Any?) -> Int64 {
    (value as? NSNumber)?.int64Value ?? Int64(value as? String ?? "") ?? 0
}

struct Machine: Identifiable, Hashable {
    var id: String
    var name: String
    var address: String
    var transport: String
    var hops: Int
    var milliseconds: Double
    var authenticated: Bool
    var version: String
    var key: String
    var canServeExit: Bool

    var path: String { hops == 0 ? "Unavailable" : hops == 1 ? "Direct" : "Relayed" }
    var latency: String { milliseconds > 0 ? String(format: "%.1f ms", milliseconds) : "—" }

    init(_ peer: Document, routeOnly: Bool = false) {
        let route = peer["route"] as? Document ?? [:]
        let connections = (peer["conns"] as? [Document] ?? []).filter { $0["is_closed"] as? Bool != true }
        let tunnel = connections.first?["tunnel"] as? Document
        let stats = connections.first?["stats"] as? Document
        let ip = (route["ipv4_addr"] as? Document)?["address"] as? Document
        let value = number(ip?["addr"])
        address = value == 0 ? "" : [24,16,8,0].map { String((value >> $0) & 255) }.joined(separator: ".")
        id = routeOnly ? peer["destination"] as? String ?? String(number(route["peer_id"])) : String(number(peer["peer_id"]))
        name = route["hostname"] as? String ?? id
        if name.isEmpty { name = id }
        transport = (tunnel?["tunnel_type"] as? String ?? "").uppercased()
        hops = connections.isEmpty ? max(0, (peer["path_peer_ids"] as? [Any] ?? []).count - 1) : 1
        milliseconds = Double(number(peer["measured_rtt_us"] ?? peer["rtt_us"] ?? stats?["latency_us"])) / 1000
        authenticated = peer["end_to_end_session_ready"] as? Bool == true
        key = peer["peer_key"] as? String ?? ""
        canServeExit = peer["can_serve_exit"] as? Bool == true && !key.isEmpty
        version = route["version"] as? String ?? ""
    }
}

struct Snapshot {
    var ipv4 = "", ipv6 = "", interface = "Unknown", pathStatus = "Unknown"
    var expensive = false, constrained = false
    var changed: Date?
    var rx: Int64 = 0, tx: Int64 = 0
    var selectedExit = "", activeExit = "", exitStatus = "off"
    var rxRate: Int64 = 0, txRate: Int64 = 0
    var machines: [Machine] = [], routes: [Machine] = []

    init(_ doc: Document = [:]) {
        let response = doc["node"] as? Document
        selectedExit = response?["selected_exit"] as? String ?? ""
        activeExit = response?["active_exit"] as? String ?? ""
        exitStatus = response?["exit_status"] as? String ?? "off"
        let node = response?["node"] as? Document
        func address(_ key: String) -> String {
            String((node?[key] as? String ?? "").prefix { $0 != "/" })
        }
        ipv4 = address("ipv4_addr")
        ipv6 = address("ipv6_addr")
        let path = doc["underlay"] as? Document
        interface = path?["interface"] as? String ?? "Unknown"
        pathStatus = path?["status"] as? String ?? "Unknown"
        expensive = path?["expensive"] as? Bool ?? false
        constrained = path?["constrained"] as? Bool ?? false
        changed = (path?["lastNetworkChangeAt"] as? Double).map(Date.init(timeIntervalSince1970:))
        let peers = doc["peers"] as? [Document] ?? []
        machines = peers.map { Machine($0) }.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        routes = (doc["routes"] as? [Document] ?? []).map { Machine($0, routeOnly: true) }
        for peer in peers {
            for connection in peer["conns"] as? [Document] ?? [] {
                let stats = connection["stats"] as? Document
                rx += number(stats?["rx_bytes"])
                tx += number(stats?["tx_bytes"])
            }
        }
    }
}

@MainActor
final class TunnelModel: ObservableObject {
    struct Profile {
        let id: String
        let name: String
        let exitKey: String
        let custom: Bool
        init(_ value: TunnelProfile) {
            id = value.id
            name = value.name
            exitKey = value.exitKey ?? ""
            custom = value.customExit == true
        }
    }
    @Published var profile: Profile?
    @Published var status: NEVPNStatus = .disconnected
    @Published var snapshot = Snapshot()
    @Published var busy = false
    @Published var ready = false
    @Published var onDemand = false
    @Published var problem: String?
    @Published var logs = "No connection events yet."
    private var lastSample: TimeInterval?
    @Published var knownExits: [String: String] = [:]
    private var manager: NETunnelProviderManager?
    private var requestID: UUID?
    private var exitRequest: (id: UUID, reply: CheckedContinuation<Data?, Error>)?
    private var events: [String] = []
    private var bundleID: String { (Bundle.main.bundleIdentifier ?? "com.lowertier.app") + ".PacketTunnel" }
    var active: Bool { status != .disconnected && status != .invalid }
    var connected: Bool { status == .connected }
    var state: String {
        switch status {
        case .connected: return "Connected"
        case .connecting: return "Connecting"
        case .reasserting: return "Reconnecting"
        case .disconnecting: return "Disconnecting"
        default: return "Disconnected"
        }
    }

    // Export only local lifecycle diagnostics. Never put profile material,
    // peer addresses or raw RPC responses into a share sheet.
    private func record(_ message: String) {
        events.append(Date().formatted(date: .omitted, time: .standard) + "  " + message)
        events = Array(events.suffix(100))
        logs = events.joined(separator: "\n")
    }

    func load() async {
        guard !busy else { return }
        busy = true
        defer { busy = false }
        do {
            let installed = try await NETunnelProviderManager.loadAllFromPreferences()
            manager = installed.first {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == bundleID
            } ?? NETunnelProviderManager()
            profile = try ProfileStore.load().map(Profile.init)
            if let profile {
                knownExits = UserDefaults.standard.dictionary(forKey: "exits." + profile.id) as? [String: String] ?? [:]
            }
            ready = true
            busy = false
            refresh()
        } catch { problem = error.localizedDescription }
    }

    func refresh() {
        guard let manager else { return }
        onDemand = manager.isOnDemandEnabled
        let current = manager.connection.status
        if current != status {
            status = current
            record(state)
            requestID = nil
            if current == .disconnected || current == .invalid {
                snapshot = Snapshot()
                lastSample = nil
                do { profile = try ProfileStore.load().map(Profile.init) } catch { problem = error.localizedDescription }
                if let error = ProfileStore.diagnostics?.string(forKey: "lastError") { problem = error }
            }
        }
        guard connected, !busy, requestID == nil, let session = manager.connection as? NETunnelProviderSession else { return }
        let id = UUID()
        requestID = id
        do {
            try session.sendProviderMessage(Data(#"{"path":"snapshot"}"#.utf8)) { [weak self] data in
                Task { @MainActor in
                    guard let self, self.requestID == id else { return }
                    self.requestID = nil
                    guard self.connected, let data, let doc = try? JSONSerialization.jsonObject(with: data) as? Document,
                          doc["error"] == nil else { self.record("Snapshot unavailable"); return }
                    var next = Snapshot(doc)
                    let now = ProcessInfo.processInfo.systemUptime
                    if let previous = self.lastSample, now - previous > 0.1 {
                        next.rxRate = Int64(Double(max(0, next.rx - self.snapshot.rx)) / (now - previous))
                        next.txRate = Int64(Double(max(0, next.tx - self.snapshot.tx)) / (now - previous))
                    }
                    self.lastSample = now
                    if let profile = self.profile {
                        var known: [String: String] = [:]
                        for peer in next.machines where peer.canServeExit && peer.hops > 0 { known[peer.key] = peer.name }
                        if !next.selectedExit.isEmpty && known[next.selectedExit] == nil {
                            known[next.selectedExit] = self.knownExits[next.selectedExit] ?? "Saved exit"
                        }
                        if known != self.knownExits {
                            self.knownExits = known
                            UserDefaults.standard.set(known, forKey: "exits." + profile.id)
                        }
                    }
                    if next.interface != self.snapshot.interface { self.record("Path: " + next.interface) }
                    self.snapshot = next
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
                if self?.requestID == id { self?.requestID = nil; self?.record("Snapshot timed out") }
            }
        } catch { requestID = nil; record("Provider unavailable") }
    }

    var exitKey: String { active && lastSample != nil ? snapshot.selectedExit : profile?.exitKey ?? snapshot.selectedExit }
    var customExit: Bool { snapshot.exitStatus == "custom" || profile?.custom == true }
    var exits: [Machine] { snapshot.machines.filter { $0.canServeExit && $0.hops > 0 } }
    var exitName: String {
        if customExit { return "Custom routing" }
        if exitKey.isEmpty { return "None" }
        return exits.first { $0.key == exitKey }?.name ?? knownExits[exitKey] ?? "Saved exit"
    }

    private func exitReply(_ id: UUID, _ result: Result<Data?, Error>) {
        guard let pending = exitRequest, pending.id == id else { return }
        exitRequest = nil
        pending.reply.resume(with: result)
    }

    func selectExit(_ key: String) {
        guard !busy, let profile, !customExit, key != exitKey else { return }
        busy = true
        requestID = nil
        Task {
            defer { busy = false; refresh() }
            do {
                if connected, let session = manager?.connection as? NETunnelProviderSession {
                    let request = try JSONSerialization.data(withJSONObject: [
                        "path": "setExitNode", "profileID": profile.id, "key": key
                    ])
                    let id = UUID()
                    let data: Data? = try await withCheckedThrowingContinuation { reply in
                        exitRequest = (id, reply)
                        do {
                            try session.sendProviderMessage(request) { data in
                                Task { @MainActor in self.exitReply(id, .success(data)) }
                            }
                        } catch { exitReply(id, .failure(error)) }
                        DispatchQueue.main.asyncAfter(deadline: .now() + 12) {
                            self.exitReply(id, .failure(TunnelError.message("No exit confirmation. Checking the provider again.")))
                        }
                    }
                    guard connected, let data, let result = try JSONSerialization.jsonObject(with: data) as? Document,
                          result["error"] == nil else { throw TunnelError.message("Exit change failed. Check the network and retry.") }
                    self.profile = try ProfileStore.load().map(Profile.init)
                    lastSample = nil
                    snapshot.selectedExit = key
                    snapshot.activeExit = ""
                    snapshot.exitStatus = key.isEmpty ? "off" : "connecting"
                } else {
                    guard !active, !onDemand, let saved = try ProfileStore.load(), saved.id == profile.id else {
                        throw TunnelError.message("Wait for the connection or turn off Connect On Demand first.")
                    }
                    let updated = try saved.selecting(key)
                    try ProfileStore.save(updated)
                    self.profile = Profile(updated)
                }
            } catch { problem = error.localizedDescription }
        }
    }

    private func clearExitCache() {
        if let profile { UserDefaults.standard.removeObject(forKey: "exits." + profile.id) }
        knownExits = [:]
    }

    func remove() {
        guard !busy, !active, !onDemand, let current = manager else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                if current.protocolConfiguration != nil {
                    try await current.removeFromPreferences()
                    manager = NETunnelProviderManager()
                }
                try ProfileStore.delete()
                clearExitCache()
                profile = nil
                ProfileStore.diagnostics?.removeObject(forKey: "lastError")
                record("Profile removed")
            } catch { problem = error.localizedDescription }
        }
    }

    func save(_ new: TunnelProfile) throws {
        guard ready, !active, !onDemand, !busy else {
            throw TunnelError.message("Turn off Connect On Demand and disconnect first.")
        }
        try ProfileStore.save(new)
        clearExitCache()
        profile = Profile(new)
        ProfileStore.diagnostics?.removeObject(forKey: "lastError")
        record("Profile saved")
    }

    func configure(demand: Bool, start: Bool = false, stop: Bool = false) {
        guard !busy, let manager, let profile else { return }
        busy = true
        Task {
            defer { busy = false; refresh() }
            do {
                if !stop || manager.isOnDemandEnabled {
                    let config = NETunnelProviderProtocol()
                    config.providerBundleIdentifier = bundleID
                    config.serverAddress = profile.name
                    config.providerConfiguration = ["profileID": profile.id]
                    manager.protocolConfiguration = config
                    manager.localizedDescription = "LowTier"
                    manager.isEnabled = true
                    DemandPolicy.apply(demand, to: manager)
                    try await manager.saveToPreferences()
                    try await manager.loadFromPreferences()
                }
                if stop { manager.connection.stopVPNTunnel() }
                if start && ![.connected, .connecting, .reasserting].contains(manager.connection.status) {
                    try manager.connection.startVPNTunnel()
                }
            } catch {
                problem = error.localizedDescription
                try? await manager.loadFromPreferences()
            }
        }
    }
}
