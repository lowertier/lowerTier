import Foundation
import Security

enum TunnelError: LocalizedError {
    case message(String)
    var errorDescription: String? {
        switch self { case .message(let message): return message }
    }
}

struct TunnelProfile: Codable {
    let id: String
    let name: String
    var config: String
    // Set only after the provider has parsed and normalized the TOML.
    var customExit: Bool?
    var allowsIPv6: Bool?

    private static let prefix = "\n[[path]]\nto = \"internet\"\ngateway = \""
    var exitKey: String? {
        guard customExit == false, let range = config.range(of: Self.prefix, options: .backwards),
              config.hasSuffix("\"\n") else { return nil }
        let key = String(config[range.upperBound...].dropLast(2))
        return Self.valid(key) ? key : nil
    }

    private static func valid(_ key: String) -> Bool {
        guard let bytes = Data(base64Encoded: key) else { return false }
        return bytes.count == 32 && bytes.base64EncodedString() == key
    }

    func selecting(_ key: String) throws -> Self {
        guard customExit == false else { throw TunnelError.message("Connect first or edit the custom path in the profile.") }
        var result = self
        if let old = exitKey { result.config.removeLast(Self.prefix.count + old.count + 2) }
        if !key.isEmpty {
            guard Self.valid(key), allowsIPv6 == true else {
                throw TunnelError.message("An exit requires a peer key and overlay IPv6.")
            }
            result.config += Self.prefix + key + "\"\n"
        }
        return result
    }
}

enum ProfileStore {
    static let service = "com.lowertier.app.vpn"
    static let account = "active-profile"

    static func query() throws -> [String: Any] {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "LowTierKeychainGroup") as? String,
              !group.contains("$("), !group.isEmpty else {
            throw TunnelError.message("Configure the shared Keychain group before using the VPN.")
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group
        ]
    }

    static func load() throws -> TunnelProfile? {
        var request = try query()
        request[kSecReturnData as String] = true
        request[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(request as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw TunnelError.message("The VPN profile is unavailable in the Keychain (\(status)).")
        }
        return try JSONDecoder().decode(TunnelProfile.self, from: data)
    }

    static func save(_ profile: TunnelProfile) throws {
        let request = try query()
        let attributes: [String: Any] = [
            kSecValueData as String: try JSONEncoder().encode(profile),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        var status = SecItemUpdate(request as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(request.merging(attributes) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else {
            throw TunnelError.message("The VPN profile could not be saved (\(status)).")
        }
    }

    static func delete() throws {
        let status = SecItemDelete(try query() as CFDictionary)
        guard status == errSecItemNotFound || status == errSecSuccess else {
            throw TunnelError.message("The VPN profile could not be removed (\(status)).")
        }
    }

    static var diagnostics: UserDefaults? {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "LowTierAppGroup") as? String else { return nil }
        return UserDefaults(suiteName: group)
    }
}

import Network
import NetworkExtension

// All callbacks run on the provider's serial queue. A stopped generation
// ignores pending writes and cannot restore routes on a replacement tunnel.
enum ExitChange {
    static func apply(from old: TunnelProfile, to next: TunnelProfile,
                      current: @escaping () -> Bool,
                      publish: @escaping (TunnelProfile) throws -> Void,
                      install: @escaping (Bool, @escaping (Error?) -> Void) -> Void,
                      persist: @escaping (TunnelProfile) throws -> Void,
                      finish: @escaping (Bool, Error?) -> Void) throws {
        try publish(next)
        install(true) { error in
            guard current() else { finish(false, nil); return }
            do {
                if let error { throw error }
                try persist(next)
                finish(true, nil)
            } catch {
                do { try publish(old) } catch { finish(false, error); return }
                install(false) { finish(false, $0) }
            }
        }
    }
}

enum TunnelSettings {
    static func make(_ prepared: [String: Any]) throws -> NEPacketTunnelNetworkSettings {
        let invalid = TunnelError.message("Invalid packet tunnel settings.")
        guard let address = prepared["ipv4"] as? String, let mask = prepared["mask"] as? String,
              let routes = prepared["routes"] as? [[String: String]], let exit = prepared["exit"] as? Bool else {
            throw invalid
        }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: [mask])
        var v4 = try routes.map { route -> NEIPv4Route in
            guard let ip = route["address"], let mask = route["mask"] else { throw invalid }
            return NEIPv4Route(destinationAddress: ip, subnetMask: mask)
        }
        if exit {
            v4.append(NEIPv4Route.default())
            // Public resolver reached over the captured default route. The proxy
            // exit DNS RPC only returns A records, not complete DNS responses.
            guard let servers = prepared["exit_dns"] as? [String], !servers.isEmpty else { throw invalid }
            let dns = NEDNSOverHTTPSSettings(servers: servers)
            dns.serverURL = URL(string: "https://dns.quad9.net/dns-query")
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        }
        ipv4.includedRoutes = v4
        settings.ipv4Settings = ipv4
        if let value = prepared["ipv6"] as? [String: Any],
           let address = value["address"] as? String, let network = value["network"] as? String,
           let prefix = value["prefix"] as? Int {
            let ipv6 = NEIPv6Settings(addresses: [address], networkPrefixLengths: [NSNumber(value: prefix)])
            var v6 = [NEIPv6Route(destinationAddress: network, networkPrefixLength: NSNumber(value: prefix))]
            for route in prepared["routes6"] as? [[String: Any]] ?? [] {
                guard let ip = route["address"] as? String, let length = route["prefix"] as? NSNumber else { throw invalid }
                v6.append(NEIPv6Route(destinationAddress: ip, networkPrefixLength: length))
            }
            if exit { v6.append(NEIPv6Route.default()) }
            ipv6.includedRoutes = v6
            settings.ipv6Settings = ipv6
        } else if exit { throw invalid }
        settings.mtu = NSNumber(value: prepared["mtu"] as? Int ?? 1280)
        return settings
    }
}

struct PathFingerprint: Equatable {
    var status: String
    var interface: String
    var expensive: Bool
    var constrained: Bool
    var ipv4: Bool
    var ipv6: Bool

    static func read(_ path: Network.NWPath) -> Self {
        let types: [(Network.NWInterface.InterfaceType, String)] = [
            (.wifi, "Wi-Fi"), (.cellular, "Cellular"), (.wiredEthernet, "Ethernet"), (.other, "Other")
        ]
        let active = types.filter { path.usesInterfaceType($0.0) }.map { $0.1 }
        return Self(status: path.status == .satisfied ? "satisfied" : "unsatisfied",
                    interface: active.isEmpty ? "Unavailable" : active.joined(separator: " + "),
                    expensive: path.isExpensive, constrained: path.isConstrained,
                    ipv4: path.supportsIPv4, ipv6: path.supportsIPv6)
    }
}

// All transitions are serialized by the provider's control queue.
struct PathRecovery {
    var latest: PathFingerprint?
    var defaultAvailable: Bool?
    private var previous: PathFingerprint?
    private var interrupted = false
    private(set) var sleeping = false
    private(set) var waking = false
    private(set) var revision = 0
    private(set) var lastChange: Date?

    var delay: TimeInterval { waking ? 0.4 : 0.3 }
    var offline: Bool { defaultAvailable == false || latest?.status == "unsatisfied" }

    mutating func invalidate() { revision &+= 1 }
    mutating func sleep() { invalidate(); sleeping = true; waking = false }
    mutating func wake() { invalidate(); sleeping = false; waking = true }

    mutating func settle(_ token: Int) -> (major: Bool, reason: String)? {
        guard !sleeping, token == revision else { return nil }
        let wake = waking
        waking = false
        let old = previous
        let restored = interrupted
        interrupted = offline
        if !offline { previous = latest }
        guard wake || (!offline && (restored || (old != nil && old != latest))) else { return nil }
        let major = wake || restored || old?.interface != latest?.interface ||
            old?.ipv4 != latest?.ipv4 || old?.ipv6 != latest?.ipv6
        lastChange = Date()
        return (major, wake ? "wake" : restored ? "restored" : major ? "path" : "cost")
    }

    var metadata: [String: Any] {
        ["interface": latest?.interface ?? "Unknown",
         "status": offline ? "unsatisfied" : latest?.status ?? "unknown",
         "expensive": latest?.expensive ?? false, "constrained": latest?.constrained ?? false,
         "supportsIPv4": latest?.ipv4 ?? false, "supportsIPv6": latest?.ipv6 ?? false,
         "lastNetworkChangeAt": lastChange.map { $0.timeIntervalSince1970 } as Any? ?? NSNull()]
    }
}

enum DemandPolicy {
    static func apply(_ enabled: Bool, to manager: NETunnelProviderManager) {
        manager.onDemandRules = enabled ? [NEOnDemandRuleConnect()] : []
        manager.isOnDemandEnabled = enabled
    }
}
