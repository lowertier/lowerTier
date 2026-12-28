import SwiftUI
import NetworkExtension

#if !SCREENSHOTS
@main
struct LowTierApp: App {
    @StateObject private var model = TunnelModel()
    @Environment(\.scenePhase) private var phase
    @AppStorage("appearance") private var appearance = "System"

    var body: some Scene {
        WindowGroup {
            Dashboard()
                .environmentObject(model)
                .preferredColorScheme(appearance == "System" ? nil : appearance == "Light" ? .light : .dark)
                .task(id: phase) {
                    guard phase == .active else { return }
                    await model.load()
                    while !Task.isCancelled {
                        try? await Task.sleep(nanoseconds: 2_000_000_000)
                        if !Task.isCancelled { model.refresh() }
                    }
                }
                .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in model.refresh() }
                .alert("LowTier", isPresented: Binding(get: { model.problem != nil }, set: { if !$0 { model.problem = nil } })) {
                    Button("OK") { model.problem = nil }
                } message: { Text(model.problem ?? "") }
        }
    }
}
#endif

enum Screen: String, CaseIterable {
    case connect = "Network", machines = "Machines", routes = "Routes", settings = "Settings"
    var symbol: String {
        switch self {
        case .connect: return "power"
        case .machines: return "desktopcomputer"
        case .routes: return "point.3.connected.trianglepath.dotted"
        case .settings: return "gearshape"
        }
    }
}

struct Dashboard: View {
    @State var selection: Screen = .connect
    @State var setup = false
    @EnvironmentObject var model: TunnelModel
    @Environment(\.horizontalSizeClass) var width
    private var tabs: some View {
        TabView(selection: $selection) {
            ForEach(Screen.allCases, id: \.self) { screen in
                NavigationStack {
                    Group {
                        switch screen {
                        case .connect: NetworkView(setup: $setup, tab: $selection)
                        case .machines: MachinesView()
                        case .routes: RoutesView()
                        case .settings: SettingsView(setup: $setup)
                        }
                    }
                    .navigationTitle(screen.rawValue)
                }
                .tabItem { Label(screen.rawValue, systemImage: screen.symbol) }
                .tag(screen)
            }
        }
    }
    var body: some View {
        Group {
            if #available(iOS 18, *), width == .regular {
                tabs.tabViewStyle(.sidebarAdaptable)
            } else { tabs }
        }
        .tint(.blue)
        .sheet(isPresented: $setup) { SetupView() }
    }
}

struct NetworkView: View {
    @EnvironmentObject var model: TunnelModel
    @Binding var setup: Bool
    @Binding var tab: Screen
    private var data: Snapshot { model.snapshot }
    private var transitioning: Bool { model.active && !model.connected }

    var body: some View {
        List {
            Section {
                if let profile = model.profile {
                    Toggle(isOn: Binding(get: { model.active }, set: { enabled in
                        UISelectionFeedbackGenerator().selectionChanged()
                        model.configure(demand: enabled && model.onDemand, start: enabled, stop: !enabled)
                    })) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(profile.name).font(.headline)
                            HStack(spacing: 6) {
                                if transitioning { ProgressView().controlSize(.mini).tint(.orange) }
                                else { Circle().fill(model.connected ? Color.green : .secondary).frame(width: 8, height: 8) }
                                Text(model.state + (model.connected ? " · " + data.interface : ""))
                            }.font(.subheadline).foregroundStyle(.secondary)
                        }
                    }.disabled(model.busy || transitioning)
                    NavigationLink { ExitPicker() } label: {
                        LabeledContent("Exit Node", value: model.exitName)
                    }
                } else {
                    Button(model.ready ? "Set Up Network" : "Retry") {
                        if model.ready { setup = true } else { Task { await model.load() } }
                    }.disabled(model.busy)
                }
            } footer: {
                if model.connected && data.exitStatus == "connecting" {
                    Text("Applying exit settings…")
                } else if model.connected && data.exitStatus == "unavailable" {
                    Label("Exit unavailable. Internet traffic is blocked.", systemImage: "exclamationmark.triangle")
                } else if model.onDemand { Text("Connect On Demand is on. Disconnecting turns it off.") }
            }
            if model.connected {
                Section("This Device") {
                    AddressRow(title: "IPv4", address: data.ipv4)
                    if !data.ipv6.isEmpty { AddressRow(title: "IPv6", address: data.ipv6) }
                    HStack {
                        rate("Download", "arrow.down", data.rxRate)
                        Spacer()
                        rate("Upload", "arrow.up", data.txRate)
                    }.font(.subheadline.monospacedDigit())
                }
                Section {
                    ForEach(data.machines.filter { $0.hops > 0 }.prefix(5)) { machine in
                        NavigationLink { MachineDetail(machine: machine) } label: {
                            HStack {
                                Circle().fill(.green).frame(width: 7, height: 7)
                                Text(machine.name)
                                Spacer()
                                Text(machine.latency).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    HStack {
                        Text("Machines")
                        Spacer()
                        Button("View All") { tab = .machines }.accessibilityLabel("View all machines")
                    }
                }
            }
        }.listStyle(.insetGrouped).navigationBarTitleDisplayMode(.inline)
    }

    private func rate(_ label: String, _ symbol: String, _ value: Int64) -> some View {
        let speed = ByteCountFormatter.string(fromByteCount: value, countStyle: .file) + "/s"
        return Label(speed, systemImage: symbol).accessibilityLabel(label + " " + speed)
    }
}

struct ExitPicker: View {
    @EnvironmentObject var model: TunnelModel
    var body: some View {
        List {
            if model.customExit {
                Section("Custom routing") { Text("Edit this profile’s Internet path to change its gateway or relay layers.") }
            } else {
                Section { choice("None", key: "", detail: "Use this device’s internet connection") }
                if model.connected {
                    Section("Available") {
                        ForEach(model.exits) { peer in
                            choice(peer.name, key: peer.key, detail: peer.latency)
                        }
                        if model.exits.isEmpty { Text("No reachable exits").foregroundStyle(.secondary) }
                    }
                    if !model.exitKey.isEmpty && !model.exits.contains(where: { $0.key == model.exitKey }) {
                        Section("Unavailable") { choice(model.exitName, key: model.exitKey, detail: "Offline").disabled(true) }
                    }
                } else {
                    Section("Last known") {
                        ForEach(model.knownExits.keys.sorted(), id: \.self) { key in
                            choice(model.knownExits[key] ?? "Saved exit", key: key, detail: "Check on connection")
                        }
                        if model.knownExits.isEmpty { Text("Connect to discover available exits.") }
                    }
                }
                Section {
                    Label("While connected, internet traffic stays blocked if your selected exit becomes unavailable.", systemImage: "lock")
                    Text("System DNS uses Quad9 over the tunnel.")
                }.font(.footnote).foregroundStyle(.secondary)
            }
        }.listStyle(.insetGrouped).navigationTitle("Exit Node").navigationBarTitleDisplayMode(.inline)
            .disabled(model.busy || (model.active && !model.connected))
    }
    private func choice(_ name: String, key: String, detail: String) -> some View {
        Button { model.selectExit(key) } label: {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Text(name).foregroundStyle(.primary)
                    Text(detail).font(.footnote).foregroundStyle(.secondary)
                }
                Spacer()
                if key == model.exitKey { Image(systemName: "checkmark").foregroundStyle(.blue) }
            }.contentShape(Rectangle())
        }.buttonStyle(.plain).accessibilityAddTraits(key == model.exitKey ? .isSelected : [])
    }
}

extension View {
    func card() -> some View {
        padding(18).background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 22))
    }
}

struct AddressRow: View {
    let title: String
    let address: String
    @State private var copied = false
    var body: some View {
        Button {
            UIPasteboard.general.string = address
            UINotificationFeedbackGenerator().notificationOccurred(.success)
            copied = true
        } label: {
            HStack(spacing: 12) {
                ViewThatFits(in: .horizontal) {
                    HStack { fields }.fixedSize(horizontal: true, vertical: false)
                    VStack(alignment: .leading) { fields }
                }
                Spacer(minLength: 0)
                Image(systemName: copied ? "checkmark.circle.fill" : "doc.on.doc")
                    .foregroundStyle(copied ? Color.green : .blue)
            }.contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(address.isEmpty)
        .accessibilityLabel(copied ? "Copied" : "Copy \(title) \(address)")
        .task(id: copied) {
            if copied { try? await Task.sleep(nanoseconds: 1_500_000_000); copied = false }
        }
    }
    @ViewBuilder var fields: some View {
        Text(title).foregroundStyle(.secondary).font(.subheadline)
        Text(address.isEmpty ? "Pending" : address).font(.body.monospaced()).fixedSize(horizontal: false, vertical: true)
    }
}

struct EmptyPage: View {
    let title: String, symbol: String, hint: String
    var body: some View {
        if #available(iOS 17, *) {
            ContentUnavailableView(title, systemImage: symbol, description: Text(hint))
        } else {
            VStack(spacing: 12) {
                Image(systemName: symbol).font(.largeTitle)
                Text(title).font(.headline)
                Text(hint).foregroundStyle(.secondary)
            }.multilineTextAlignment(.center).padding()
        }
    }
}

struct MachinesView: View {
    @EnvironmentObject var model: TunnelModel
    @State private var search = ""
    var body: some View {
        let machines = model.snapshot.machines.filter {
            search.isEmpty || $0.name.localizedCaseInsensitiveContains(search) || $0.address.contains(search)
        }
        List {
            if !machines.isEmpty {
                Section("Network members") {
                    ForEach(machines) { machine in
                        NavigationLink { MachineDetail(machine: machine) } label: {
                            MachineRow(machine: machine)
                        }
                    }
                }
            }
        }.listStyle(.insetGrouped)
        .overlay {
            if machines.isEmpty { EmptyPage(title: "No machines", symbol: "desktopcomputer",
                hint: search.isEmpty ? "Connected peers will appear here." : "Try another name or address.") }
        }
        .searchable(text: $search, prompt: "Name or IP address")
    }
}

struct MachineRow: View {
    let machine: Machine
    var route = false
    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: route ? "arrow.triangle.branch" : "desktopcomputer")
                .foregroundStyle(.blue).frame(width: 38, height: 38).background(.blue.opacity(0.10), in: Circle())
            VStack(alignment: .leading, spacing: 5) {
                Text(machine.name).font(.headline)
                if !machine.address.isEmpty { Text(machine.address).font(.subheadline.monospaced()).foregroundStyle(.secondary) }
                HStack(spacing: 5) {
                    Circle().fill(machine.hops == 1 ? Color.green : .secondary).frame(width: 7, height: 7)
                    Text(route && machine.hops > 0 ? "\(machine.hops) \(machine.hops == 1 ? "hop" : "hops")" : machine.path)
                    if !route && !machine.transport.isEmpty { Text("· " + machine.transport) }
                }.font(.footnote).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            Text(machine.latency).font(.footnote.monospacedDigit()).foregroundStyle(.secondary)
                .fixedSize(horizontal: true, vertical: false)
        }.padding(.vertical, 7)
    }
}

struct MachineDetail: View {
    let machine: Machine
    @EnvironmentObject var model: TunnelModel
    var body: some View {
        let current = model.snapshot.machines.first { $0.id == machine.id }
        let machine = current ?? self.machine
        List {
            Section {
                VStack(spacing: 12) {
                    Image(systemName: "desktopcomputer").font(.system(size: 46)).foregroundStyle(.blue)
                    Text(machine.name).font(.title2.bold()).multilineTextAlignment(.center)
                    Text(current == nil ? "Offline" : machine.path).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity).padding(.vertical, 18)
                if !machine.address.isEmpty { AddressRow(title: "IPv4", address: machine.address) }
            }
            Section("Connection") {
                if !machine.transport.isEmpty { LabeledContent("Transport", value: machine.transport) }
                LabeledContent("Round trip", value: machine.latency)
                if !machine.version.isEmpty { LabeledContent("Version", value: machine.version) }
            }
            if current?.authenticated == true {
                Section("Hybrid session") {
                    Label("X25519 + ML-KEM-768", systemImage: "checkmark.shield.fill").foregroundStyle(.tint)
                }
            }
        }.listStyle(.insetGrouped).navigationTitle("Machine").navigationBarTitleDisplayMode(.inline)
    }
}

struct RoutesView: View {
    @EnvironmentObject var model: TunnelModel
    var body: some View {
        List {
            if !model.snapshot.routes.isEmpty {
                Section("Destination and round trip") {
                    ForEach(model.snapshot.routes) { MachineRow(machine: $0, route: true) }
                }
            }
        }.listStyle(.insetGrouped)
        .overlay {
            if model.snapshot.routes.isEmpty {
                EmptyPage(title: "No routes", symbol: "arrow.triangle.branch", hint: "Routes appear when peers are reachable.")
            }
        }
    }
}
