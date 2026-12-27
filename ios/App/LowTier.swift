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
    case connect = "Connect", machines = "Machines", routes = "Routes", settings = "Settings"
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
                        case .connect: ConnectView(setup: $setup, tab: $selection)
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

struct ConnectView: View {
    @EnvironmentObject var model: TunnelModel
    @Binding var setup: Bool
    @Binding var tab: Screen
    @Environment(\.dynamicTypeSize) var type
    private var data: Snapshot { model.snapshot }
    private var color: Color { model.connected ? .blue : .secondary }
    private var label: String {
        if !model.ready { return "Retry" }
        if model.active { return "Disconnect" }
        return model.profile == nil ? "Set Up Network" : "Connect"
    }
    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                VStack(spacing: 10) {
                    ZStack {
                        Circle().fill(color.opacity(0.08))
                        Circle().stroke(color.opacity(0.25), lineWidth: 1).padding(8)
                        Circle().fill(color.gradient).padding(17)
                        Image(systemName: model.connected ? "checkmark.shield.fill" : "power")
                            .font(.system(size: 42, weight: .medium)).foregroundStyle(.white)
                    }.frame(width: 118, height: 118).accessibilityHidden(true)
                    Text(model.state).font(.title.bold())
                    if model.active {
                        Label(model.status == .reasserting ? "Finding a network" : data.interface,
                              systemImage: data.interface.contains("Wi-Fi") ? "wifi" : "antenna.radiowaves.left.and.right")
                            .font(.subheadline.weight(.medium)).foregroundStyle(.secondary)
                    } else {
                        Text(model.profile?.name ?? "Add a private network to get started.")
                            .foregroundStyle(.secondary)
                    }
                    Button {
                        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                        if !model.ready { Task { await model.load() } }
                        else if model.profile == nil { setup = true }
                        else { model.configure(demand: !model.active && model.onDemand, start: !model.active, stop: model.active) }
                    } label: {
                        Text(label).font(.headline).frame(maxWidth: .infinity, minHeight: 32)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large).buttonBorderShape(.capsule)
                    .disabled(model.busy || model.status == .disconnecting).padding(.top, 6)
                }.multilineTextAlignment(.center)
                if model.active {
                    VStack(alignment: .leading, spacing: 14) {
                        Label(model.profile?.name ?? "Network", systemImage: "network").font(.headline)
                        Divider()
                        AddressRow(title: "IPv4", address: data.ipv4)
                        AddressRow(title: "IPv6", address: data.ipv6)
                    }.card()
                    let layout = type.isAccessibilitySize
                        ? AnyLayout(VStackLayout(spacing: 16)) : AnyLayout(HStackLayout(spacing: 16))
                    layout {
                        metric("Received", "arrow.down.circle.fill", data.rx)
                        metric("Sent", "arrow.up.circle.fill", data.tx)
                    }.card()
                    Button { tab = .machines } label: {
                        HStack {
                            Label("Machines", systemImage: "desktopcomputer")
                            Spacer()
                            Text(String(data.machines.count)).foregroundStyle(.secondary)
                            Image(systemName: "chevron.right").font(.footnote.bold())
                        }.card()
                    }.buttonStyle(.plain)
                } else if model.profile != nil {
                    DemandToggle().card()
                }
            }.frame(maxWidth: 520).padding(20).frame(maxWidth: .infinity)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button { tab = .settings } label: { Label("Profile", systemImage: "person.crop.circle") }
            }
        }
    }

    private func metric(_ name: String, _ symbol: String, _ value: Int64) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            Label(name, systemImage: symbol).font(.subheadline).foregroundStyle(.secondary)
            Text(ByteCountFormatter.string(fromByteCount: value, countStyle: .file))
                .font(type.isAccessibilitySize ? .body.bold() : .title3.bold()).monospacedDigit()
        }.frame(maxWidth: .infinity, alignment: .leading)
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
