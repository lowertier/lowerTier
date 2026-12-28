import NetworkExtension
import Darwin
import Foundation

// The Rust tests cover bounded queues. This fixture covers Swift pointer ownership and batching.
enum CoreFixture {
    static let lock = NSCondition()
    static let entered = DispatchSemaphore(value: 0)
    static var receiver: PacketReceiver?
    static var context: UnsafeMutableRawPointer?
    static var input: [Data] = []
    static var batchSizes: [Int] = []
    static var blocked = false
    static var stopped = false
}

@_cdecl("packet_tunnel_open")
func fixtureOpen(_ name: UnsafePointer<CChar>?, _ receiver: PacketReceiver?, _ context: UnsafeMutableRawPointer?, _ handle: UnsafeMutablePointer<UInt64>?) -> Int32 {
    CoreFixture.receiver = receiver
    CoreFixture.context = context
    handle?.pointee = 1
    return 0
}

@_cdecl("packet_tunnel_batch_capacity")
func fixtureCapacity() -> Int { 64 }

@_cdecl("packet_tunnel_send")
func fixtureSend(_ handle: UInt64, _ packets: UnsafePointer<PacketSlice>?, _ count: Int) -> Int32 {
    CoreFixture.lock.lock()
    defer { CoreFixture.lock.unlock() }
    if CoreFixture.blocked { CoreFixture.entered.signal() }
    while CoreFixture.blocked && !CoreFixture.stopped { CoreFixture.lock.wait() }
    if CoreFixture.stopped { return -1 }
    for packet in UnsafeBufferPointer(start: packets, count: count) {
        CoreFixture.input.append(Data(bytes: packet.data!, count: packet.length))
    }
    CoreFixture.batchSizes.append(count)
    return 0
}

@_cdecl("packet_tunnel_close")
func fixtureClose(_ handle: UInt64) -> Int32 {
    CoreFixture.lock.lock()
    CoreFixture.stopped = true
    CoreFixture.lock.broadcast()
    CoreFixture.lock.unlock()
    return 0
}

@main
struct PacketFlowTest {
    static func require(_ condition: @autoclosure () -> Bool, _ message: String) {
        guard condition() else {
            fputs("FAIL: \(message)\n", stderr)
            exit(1)
        }
    }

    static func main() throws {
        let original = TunnelProfile(id: "fixture", name: "Fixture", config: "[network]\nname='test'\n",
                                     customExit: false, allowsIPv6: true)
        let first = Data(repeating: 1, count: 32).base64EncodedString()
        let second = Data(repeating: 2, count: 32).base64EncodedString()
        let saved = try JSONEncoder().encode(original.selecting(first))
        let selected = try JSONDecoder().decode(TunnelProfile.self, from: saved)
        require(selected.exitKey == first, "exit persistence")
        let switched = try selected.selecting(second)
        require(switched.exitKey == second && !switched.config.contains(first), "exit switch")
        let cleared = try switched.selecting("")
        require(cleared.config == original.config, "clear preserves all other TOML")
        var custom = original
        custom.customExit = true
        require((try? custom.selecting(first)) == nil, "protect advanced policies")
        require((try? original.selecting("invalid")) == nil, "invalid key")
        var prepared: [String: Any] = [
            "ipv4": "10.44.0.2", "mask": "255.255.255.0",
            "routes": [["address": "10.44.0.0", "mask": "255.255.255.0"]],
            "ipv6": ["address": "fd44::2", "network": "fd44::", "prefix": 64],
            "exit_dns": ["192.0.2.53"],
            "routes6": [["address": "fd44:1::", "prefix": 64]], "exit": true
        ]
        let full = try TunnelSettings.make(prepared)
        require(full.ipv4Settings?.includedRoutes?.last?.destinationSubnetMask == "0.0.0.0", "IPv4 default")
        require(full.ipv6Settings?.includedRoutes?.count == 3 &&
                full.ipv6Settings?.includedRoutes?.last?.destinationNetworkPrefixLength == 0, "IPv6 default")
        require(full.dnsSettings is NEDNSOverHTTPSSettings && full.dnsSettings?.matchDomains == [""], "exit DNS")
        prepared["exit"] = false
        let split = try TunnelSettings.make(prepared)
        require(split.dnsSettings == nil && split.ipv4Settings?.includedRoutes?.count == 1 &&
                split.ipv6Settings?.includedRoutes?.count == 2, "restore split routing")
        prepared["exit"] = true
        prepared["ipv6"] = nil
        require((try? TunnelSettings.make(prepared)) == nil, "reject bypass through IPv6")
        for scenario in ["success", "settings", "keychain", "stopped", "rollback"] {
            var published = selected, persisted = selected
            var installs: [Bool] = []
            var result: Bool?
            let failure = TunnelError.message("fixture")
            try ExitChange.apply(from: selected, to: switched,
                current: { scenario != "stopped" },
                publish: { published = $0 },
                install: { forward, done in
                    installs.append(forward)
                    done(scenario == "rollback" || (scenario == "settings" && forward) ? failure : nil)
                },
                persist: { candidate in
                    if scenario == "keychain" { throw failure }
                    persisted = candidate
                },
                finish: { success, error in
                    result = success
                    require((error != nil) == (scenario == "rollback"), "unrecoverable rollback")
                })
            require(result == (scenario == "success"), "transaction result")
            require(persisted.exitKey == (scenario == "success" ? second : first), "transaction persistence")
            if scenario != "stopped" { require(published.config == persisted.config, "live policy rollback") }
            require(installs == (["success", "stopped"].contains(scenario) ? [true] : [true, false]), "OS rollback")
        }
        print("PASS: exit selection, persistence, dual-stack capture, DNS, rollback and cancellation.")
        var recovery = PathRecovery()
        recovery.latest = PathFingerprint(status: "satisfied", interface: "Wi-Fi", expensive: false,
                                          constrained: false, ipv4: true, ipv6: true)
        let initial = recovery.settle(0)
        require(initial == nil && recovery.delay == 0.3, "baseline")
        recovery.latest?.expensive = true
        recovery.invalidate()
        let discarded = recovery.settle(0)
        let cost = recovery.settle(1)
        require(discarded == nil && cost?.major == false, "cost and debounce")
        recovery.latest?.interface = "Cellular"
        let cellular = recovery.settle(1)
        require(cellular?.major == true, "handoff")
        recovery.latest?.ipv4 = false
        let family = recovery.settle(1)
        require(family?.major == true, "family")
        recovery.defaultAvailable = false
        _ = recovery.settle(1)
        recovery.defaultAvailable = true
        let restored = recovery.settle(1)
        require(restored?.reason == "restored", "restored")
        recovery.sleep()
        let silent = recovery.settle(2)
        require(silent == nil, "sleep")
        recovery.wake()
        require(recovery.delay == 0.4, "wake settling")
        let wake = recovery.settle(3)
        let duplicate = recovery.settle(3)
        require(wake?.major == true && wake?.reason == "wake" && duplicate == nil, "one wake")
        require(JSONSerialization.isValidJSONObject(recovery.metadata), "snapshot metadata")
        let manager = NETunnelProviderManager()
        for enabled in [true, false] {
            DemandPolicy.apply(enabled, to: manager)
            require(manager.isOnDemandEnabled == enabled, "on demand flag")
            require((manager.onDemandRules?.first is NEOnDemandRuleConnect) == enabled, "connect rule")
        }
        let complete = DispatchSemaphore(value: 0)
        let stopped = DispatchSemaphore(value: 0)
        var replies: [Data] = []
        var families: [NSNumber] = []
        let bridge = PacketBridge(deliver: { packets, protocols in
            replies.append(contentsOf: packets)
            families.append(contentsOf: protocols)
            return true
        }, fail: { error in
            fputs("Unexpected bridge error: \(error)\n", stderr)
            exit(1)
        })
        let attached = try bridge.start(instance: "fixture")
        require(attached, "The packet interface did not attach.")
        let packets = (0..<256).map { index -> Data in
            var bytes = [UInt8](repeating: UInt8(index % 256), count: 1280)
            bytes[0] = index % 2 == 0 ? 0x45 : 0x60
            return Data(bytes)
        }
        let protocols = (0..<256).map { NSNumber(value: $0 % 2 == 0 ? AF_INET : AF_INET6) }
        bridge.send(packets, protocols: protocols) { complete.signal() }
        require(complete.wait(timeout: .now() + 3) == .success, "The input batch did not complete.")
        CoreFixture.lock.lock()
        require(CoreFixture.input == packets, "The input payload changed or lost ordering.")
        require(CoreFixture.batchSizes == [64, 64, 64, 64], "The bridge did not preserve bounded batches.")
        CoreFixture.lock.unlock()
        let storage = packets.prefix(8).map { $0 as NSData }
        let slices = storage.map { PacketSlice(data: $0.bytes.assumingMemoryBound(to: UInt8.self), length: $0.length) }
        let result = withExtendedLifetime(storage) {
            slices.withUnsafeBufferPointer { CoreFixture.receiver!($0.baseAddress, $0.count, CoreFixture.context) }
        }
        require(result == 0, "The output callback failed.")
        require(replies == Array(packets.prefix(8)), "The output payload changed or lost ordering.")
        require(families == Array(protocols.prefix(8)), "The output address family changed.")

        // Oversized (>1280) and malformed packets in both directions must drop cleanly without failing.
        replies.removeAll()
        families.removeAll()
        var oversized = [UInt8](repeating: 0xAA, count: 1300)
        oversized[0] = 0x45
        let truncated = Data([0x45, 0x00, 0x00])
        let validOne = packets[0]
        let mixedOutput = [Data(oversized), truncated, validOne].map { $0 as NSData }
        let mixedSlices = mixedOutput.map {
            PacketSlice(data: $0.bytes.assumingMemoryBound(to: UInt8.self), length: $0.length)
        }
        let mixedResult = withExtendedLifetime(mixedOutput) {
            mixedSlices.withUnsafeBufferPointer { CoreFixture.receiver!($0.baseAddress, $0.count, CoreFixture.context) }
        }
        require(mixedResult == 0, "Oversized/truncated output packets must not tear down the tunnel.")
        require(replies == [validOne], "Valid packets alongside oversized output packets must still deliver.")
        require(families == [NSNumber(value: AF_INET)], "Filtered output family mismatch.")

        let countBefore = CoreFixture.input.count
        bridge.send(
            [Data(oversized), truncated, validOne],
            protocols: [NSNumber(value: AF_INET), NSNumber(value: AF_INET), NSNumber(value: AF_INET)]
        ) { complete.signal() }
        require(complete.wait(timeout: .now() + 3) == .success, "Filtered input batch did not complete.")
        CoreFixture.lock.lock()
        require(CoreFixture.input.count == countBefore + 1, "Oversized/truncated input packets were not filtered.")
        require(CoreFixture.input.last == validOne, "Valid input packet did not pass through.")
        CoreFixture.lock.unlock()

        CoreFixture.lock.lock()
        CoreFixture.blocked = true
        CoreFixture.lock.unlock()
        bridge.send([packets[0]], protocols: [protocols[0]]) { complete.signal() }
        require(CoreFixture.entered.wait(timeout: .now() + 3) == .success, "The blocked input did not start.")
        bridge.stop { stopped.signal() }
        require(stopped.wait(timeout: .now() + 3) == .success, "Stopping did not cancel blocked input.")
        require(complete.wait(timeout: .now() + 0.1) == .timedOut, "Stopped input resumed the OS read loop.")
        print("PASS: 256 ordered input packets, bounded batches, IPv4/IPv6 output, oversized drop, borrowed pointer lifetime, and stop cancellation.")
    }
}
