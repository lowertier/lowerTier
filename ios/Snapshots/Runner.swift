import SwiftUI
import UIKit
import NetworkExtension

@main
class Delegate: UIResponder, UIApplicationDelegate {}

class Scene: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    let parent = UIViewController()
    let model = TunnelModel()
    let cases = [
        "iphone-join-light", "ipad-join-light", "iphone-exit-light", "iphone-exit-dark", "ipad-exit-light", "ipad-exit-dark",
        "iphone-machines-dark", "iphone-machine-detail-dark", "iphone-settings-dark", "iphone-routes-dark",
        "iphone-setup-dark", "ipad-settings-dark",
        "iphone-connect-light", "iphone-connect-dark", "iphone-machines-light",
        "iphone-machine-detail-light", "iphone-routes-light", "iphone-settings-light", "iphone-setup-light",
        "ipad-connect-light", "ipad-connect-dark", "ipad-machines-landscape-light", "ipad-machines-landscape-dark", "ipad-settings-light"
    ]

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        let window = UIWindow(windowScene: scene as! UIWindowScene)
        self.window = window
        window.rootViewController = parent
        window.makeKeyAndVisible()
        model.ready = true
        model.profile = TunnelModel.Profile(TunnelProfile(id: "fixture", name: "Studio Mesh", config: ""))
        model.status = .connected
        model.onDemand = true
        let names = ["Apple Silicon Workstation", "Tokyo Edge", "Frankfurt x86 Relay", "Home NAS"]
        let peers: [Document] = names.enumerated().map { i, name in
            let route: Document = ["hostname": name, "ipv4_addr": ["address": ["addr": 0x0a2c0002 + i]], "version": "v0.0.6"]
            let stats: Document = ["rx_bytes": 421000000, "tx_bytes": 81000000, "latency_us": [3200, 9700, 72100, 39700][i]]
            let conn: Document = ["tunnel": ["tunnel_type": ["QUIC", "H2", "WSS", ""][i]], "stats": stats]
            return ["peer_key": Data(repeating: UInt8(i + 1), count: 32).base64EncodedString(),
                    "can_serve_exit": i < 2, "peer_id": i + 2, "destination": String(i + 2), "end_to_end_session_ready": true,
                    "route": route, "conns": i == 3 ? [] : [conn], "rtt_us": stats["latency_us"]!,
                    "path_peer_ids": i == 3 ? [1, 3, 5] : [1, i + 2]]
        }
        model.snapshot = Snapshot(["node": ["node": ["ipv4_addr": "10.44.0.1/24", "ipv6_addr": "fd44::1/64"]],
                                   "underlay": ["interface": "Wi-Fi", "status": "satisfied"],
                                   "peers": peers, "routes": peers])
        let key = model.snapshot.machines.first { $0.name == "Tokyo Edge" }!.key
        model.profile = TunnelModel.Profile(try! TunnelProfile(id: "fixture", name: "Studio Mesh", config: "",
                                                               customExit: false, allowsIPv6: true).selecting(key))
        model.snapshot.activeExit = key
        model.snapshot.selectedExit = key
        model.snapshot.exitStatus = "active"
        model.snapshot.rxRate = 12_400_000
        model.snapshot.txRate = 2_100_000
        precondition(model.snapshot.machines.first?.address == "10.44.0.2")
        precondition(model.snapshot.machines.first?.authenticated == true)
        precondition(model.snapshot.routes.last?.hops == 2)
        precondition(model.snapshot.rx == 1_263_000_000 && model.snapshot.tx == 243_000_000)
        DispatchQueue.main.async { self.draw(0) }
    }

    func draw(_ index: Int) {
        guard index < cases.count else { exit(0) }
        let name = cases[index]
        let pad = name.hasPrefix("ipad")
        let size = pad ? (name.contains("landscape") ? CGSize(width: 1180, height: 820) : CGSize(width: 820, height: 1180))
                       : CGSize(width: 390, height: 844)
        let tab = Screen.allCases.first { name.contains($0.rawValue.lowercased()) } ?? .connect
        let view: AnyView
        if name.contains("exit") {
            view = AnyView(NavigationStack(path: .constant(["exit"])) {
                NetworkView(setup: .constant(false), tab: .constant(.connect)).navigationTitle("Network")
                    .navigationDestination(for: String.self) { _ in ExitPicker() }
            })
        } else if name.contains("detail") {
            view = AnyView(NavigationStack(path: .constant([model.snapshot.machines[0]])) {
                MachinesView().navigationTitle("Machines")
                    .navigationDestination(for: Machine.self) { MachineDetail(machine: $0) }
            })
        } else if name.contains("join") {
            let sample = """
            network = "Studio Mesh"
            secret = "sample"
            peers = ["quic://192.0.2.1:11012", "h2://192.0.2.2:11012"]
            trackers = ["udp://192.0.2.3:6969"]
            """
            let body = Data(sample.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            view = AnyView(SetupView(sampleCommand: "lowertier init node.toml --ipv4 10.44.0.2/24 --join lt1." + body))
        } else if name.contains("setup") {
            view = AnyView(SetupView())
        } else {
            view = AnyView(Dashboard(selection: tab))
        }
        let style: UIUserInterfaceStyle = name.hasSuffix("dark") ? .dark : .light
        let host = UIHostingController(rootView: view.environmentObject(model).tint(.blue)
            .environment(\.horizontalSizeClass, pad ? .regular : .compact))
        parent.addChild(host)
        parent.setOverrideTraitCollection(UITraitCollection(traitsFrom: [
            UITraitCollection(horizontalSizeClass: pad ? .regular : .compact),
            UITraitCollection(verticalSizeClass: .regular),
            UITraitCollection(userInterfaceStyle: style)
        ]), forChild: host)
        host.overrideUserInterfaceStyle = style
        host.view.frame = CGRect(origin: .zero, size: size)
        host.view.autoresizingMask = []
        parent.view.addSubview(host.view)
        host.didMove(toParent: parent)
        host.view.layoutIfNeeded()
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
            precondition(host.view.bounds.size == size)
            let format = UIGraphicsImageRendererFormat()
            format.scale = 2
            format.opaque = true
            let image = UIGraphicsImageRenderer(size: size, format: format).image { _ in
                host.view.drawHierarchy(in: host.view.bounds, afterScreenUpdates: true)
            }
            self.validate(image, size: size, style: style)
            let directory = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
            try! image.pngData()!.write(to: directory.appendingPathComponent(name + ".png"))
            print(name, size)
            host.willMove(toParent: nil)
            host.view.removeFromSuperview()
            host.removeFromParent()
            self.draw(index + 1)
        }
    }

    // Downsample only for validation. Keep the original UIKit pixels for export.
    private func validate(_ image: UIImage, size: CGSize, style: UIUserInterfaceStyle) {
        guard let pixels = image.cgImage else { fatalError("Missing bitmap") }
        precondition(pixels.width == Int(size.width * 2) && pixels.height == Int(size.height * 2))
        let context = CGContext(data: nil, width: 256, height: 256, bitsPerComponent: 8,
                                bytesPerRow: 256, space: CGColorSpaceCreateDeviceGray(),
                                bitmapInfo: CGImageAlphaInfo.none.rawValue)!
        context.draw(pixels, in: CGRect(x: 0, y: 0, width: 256, height: 256))
        let bytes = UnsafeBufferPointer(start: context.data!.assumingMemoryBound(to: UInt8.self), count: 65536)
        let mean = bytes.reduce(0.0) { $0 + Double($1) } / Double(bytes.count)
        let variance = bytes.reduce(0.0) { $0 + pow(Double($1) - mean, 2) } / Double(bytes.count)
        precondition(variance > 64 && (mean < 128) == (style == .dark), "Empty or wrong appearance")
    }
}
