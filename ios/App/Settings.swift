import SwiftUI
import Network
import UniformTypeIdentifiers

struct DemandToggle: View {
    @EnvironmentObject var model: TunnelModel
    var body: some View {
        Toggle("Connect On Demand", isOn: Binding(get: { model.onDemand }, set: { model.configure(demand: $0) }))
            .disabled(model.busy || model.profile == nil)
    }
}

struct SettingsView: View {
    @EnvironmentObject var model: TunnelModel
    @Binding var setup: Bool
    @AppStorage("appearance") var appearance = "System"
    @State private var remove = false
    private var locked: Bool { model.active || model.busy || model.onDemand || !model.ready }
    var body: some View {
        Form {
            Section {
                if let profile = model.profile { Label(profile.name, systemImage: "network") }
                DemandToggle()
                Button(model.profile == nil ? "Add Network" : "Replace Profile") { setup = true }.disabled(locked)
            } header: { Text("VPN profile") } footer: {
                if model.active { Text("Disconnect to edit your profile. Disconnecting also turns off Connect On Demand.") }
                else if model.onDemand { Text("Turn off Connect On Demand to edit your profile.") }
            }
            Section("Display") {
                Picker("Appearance", selection: $appearance) {
                    ForEach(["System", "Light", "Dark"], id: \.self) { Text($0) }
                }
            }
            Section("Network path") {
                NavigationLink {
                    Form {
                        LabeledContent("Interface", value: model.snapshot.interface)
                        LabeledContent("Status", value: model.snapshot.pathStatus.capitalized)
                        LabeledContent("Expensive", value: model.snapshot.expensive ? "Yes" : "No")
                        LabeledContent("Low Data Mode", value: model.snapshot.constrained ? "On" : "Off")
                        if let change = model.snapshot.changed {
                            LabeledContent("Last change", value: change.formatted())
                        }
                    }.navigationTitle("Network Path")
                } label: {
                    LabeledContent("Interface", value: model.active ? model.snapshot.interface : "Disconnected")
                }.disabled(!model.active)
            }
            Section("Diagnostics") {
                ShareLink(item: model.logs) { Label("Share Connection Log", systemImage: "square.and.arrow.up") }
                LabeledContent("LowTier", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.6")
            }
            if model.profile != nil && !locked {
                Section {
                    Button("Remove Profile", role: .destructive) { remove = true }
                        .disabled(locked)
                        .confirmationDialog("Remove the saved VPN profile?", isPresented: $remove) {
                            Button("Remove Profile", role: .destructive) {
                                model.remove()
                            }
                        }
                }
            }
        }
    }
}

struct SetupView: View {
    @EnvironmentObject var model: TunnelModel
    @Environment(\.dismiss) var dismiss
    @State private var importing = false
    @State private var file = false
    @State private var name = ""
    @State private var secret = ""
    @State private var address = ""
    @State private var peer = ""
    @State private var toml = ""
    @State private var errorText: String?
    @State private var replacing = false

    var body: some View {
        NavigationStack {
            Form {
                Picker("Method", selection: $importing) {
                    Text("Quick Setup").tag(false)
                    Text("Import TOML").tag(true)
                }.pickerStyle(.segmented)
                Section(importing ? "Profile" : "Network") {
                    TextField(importing ? "Profile name" : "Network name", text: $name)
                    if !importing { SecureField("Network secret", text: $secret) }
                }
                if importing {
                    Section("Configuration") {
                        Button { file = true } label: { Label("Choose File", systemImage: "folder") }
                        TextEditor(text: $toml).font(.body.monospaced()).frame(minHeight: 180)
                            .accessibilityLabel("Paste TOML")
                    }
                } else {
                    Section {
                        TextField("10.44.0.2/24", text: $address).keyboardType(.numbersAndPunctuation)
                    } header: { Text("Private IPv4 address") } footer: {
                        Text("Choose a unique address. LowTier assigns a private IPv6 address automatically.")
                    }
                    Section {
                        TextField("quic://192.0.2.10:11012", text: $peer).keyboardType(.URL)
                    } header: { Text("Peer or tracker URL") } footer: {
                        Text("Enter a reachable peer or a BitTorrent tracker to discover other machines.")
                    }
                }
                if let errorText { Text(errorText).foregroundStyle(.red) }
                Section { Label("Stored in the device Keychain", systemImage: "lock").foregroundStyle(.secondary) }
            }
            .autocorrectionDisabled().textInputAutocapitalization(.never)
            .navigationTitle("Add Network").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { if model.profile != nil { replacing = true } else { save() } }
                        .disabled(name.isEmpty || (importing ? toml.isEmpty : secret.isEmpty || address.isEmpty || peer.isEmpty))
                }
            }
            .confirmationDialog("Replace the current network and its saved identity?", isPresented: $replacing) {
                Button("Replace Profile", role: .destructive) { save() }
            }
            .fileImporter(isPresented: $file, allowedContentTypes: [.data]) { result in
                do {
                    let url = try result.get()
                    let granted = url.startAccessingSecurityScopedResource()
                    defer { if granted { url.stopAccessingSecurityScopedResource() } }
                    let handle = try FileHandle(forReadingFrom: url)
                    defer { try? handle.close() }
                    guard let bytes = try handle.read(upToCount: 262145), bytes.count <= 262144,
                          let value = String(data: bytes, encoding: .utf8) else {
                        throw TunnelError.message("Choose a UTF-8 TOML file up to 256 KiB.")
                    }
                    toml = value
                } catch { errorText = error.localizedDescription }
            }
        }
    }

    private func save() {
        do {
            let text = try importing ? toml : quickConfig()
            guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !text.contains("\0"), text.utf8.count <= 262144 else {
                throw TunnelError.message("Check the profile name and configuration size (256 KiB maximum).")
            }
            try model.save(TunnelProfile(id: UUID().uuidString, name: name, config: text))
            dismiss()
        } catch { errorText = error.localizedDescription }
    }

    private func quickConfig() throws -> String {
        let parts = address.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, IPv4Address(String(parts[0])) != nil,
              let length = Int(parts[1]), (1...32).contains(length) else {
            throw TunnelError.message("Enter an IPv4 address with a prefix length.")
        }
        guard let url = URL(string: peer), url.host != nil, let scheme = url.scheme,
              ["quic","h2","wss","udp","http","https","tcp"].contains(scheme) else {
            throw TunnelError.message("Check your peer or tracker URL.")
        }
        func quote(_ value: String) throws -> String {
            String(decoding: try JSONEncoder().encode(value), as: UTF8.self)
                .replacingOccurrences(of: "\\/", with: "/")
        }
        let endpoint = try quote(peer)
        let discovery = ["quic", "h2", "wss"].contains(scheme)
            ? "[[peer]]\nuri = " + endpoint : "[discovery]\ntrackers = [" + endpoint + "]"
        return """
        [node]
        instance_name = "ios"
        hostname = "\(UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")"
        [network]
        name = \(try quote(name))
        secret = \(try quote(secret))
        [address]
        ipv4 = \(try quote(address))
        [transport]
        listen = ["quic://0.0.0.0:0"]
        \(discovery)
        """
    }
}
