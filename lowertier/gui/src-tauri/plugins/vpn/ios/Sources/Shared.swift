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
