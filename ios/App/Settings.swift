import SwiftUI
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
    private enum Method: String, CaseIterable { case join = "Join", manual = "Manual", toml = "TOML" }
    @State private var method = Method.join
    @State private var command = ""
    #if SCREENSHOTS
    var sampleCommand: String = ""
    #endif
    @State private var joined: JoinCode?
    @State private var joinError: String?
    @State private var profileName = ""
    @State private var privateIP = ""
    @State private var suggestedName = ""
    @State private var suggestedIP = ""
    @State private var file = false
    @State private var name = ""
    @State private var secret = ""
    @State private var address = ""
    @State private var peer = ""
    @State private var toml = ""
    @State private var errorText: String?
    @State private var replacing = false

    var body: some View {
        let saveEnabled = canSave
        NavigationStack {
            Form {
                Picker("Method", selection: $method) {
                    ForEach(Method.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented)
                if method == .join {
                    joinFields
                } else {
                    Section(method == .toml ? "Profile" : "Network") {
                        TextField(method == .toml ? "Profile name" : "Network name", text: $name)
                        if method == .manual { SecureField("Network secret", text: $secret) }
                    }
                }
                if method == .toml {
                    Section("Configuration") {
                        Button { file = true } label: { Label("Choose File", systemImage: "folder") }
                        TextEditor(text: $toml).font(.body.monospaced()).frame(minHeight: 180)
                            .accessibilityLabel("Paste TOML")
                    }
                } else if method == .manual {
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
            #if SCREENSHOTS
            .onAppear { if !sampleCommand.isEmpty { parse(sampleCommand) } }
            #endif
            .onChange(of: method) { _ in errorText = nil }
            .navigationTitle("Set Up Network").navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") { if model.profile != nil { replacing = true } else { save() } }
                        .disabled(!saveEnabled)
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

    private var canSave: Bool {
        switch method {
        case .join: return joined != nil && !profileName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && JoinCode.validAddress(privateIP)
        case .manual: return !name.isEmpty && !secret.isEmpty && !address.isEmpty && !peer.isEmpty
        case .toml: return !name.isEmpty && !toml.isEmpty
        }
    }

    private func parse(_ text: String) {
        command = text
        joined = nil
        joinError = nil
        errorText = nil
        guard !text.isEmpty else { return }
        do {
            let code = try JoinCode(text)
            if profileName.isEmpty || profileName == suggestedName { profileName = code.network }
            if privateIP.isEmpty || privateIP == suggestedIP { privateIP = code.ipv4 ?? "" }
            suggestedName = code.network
            suggestedIP = code.ipv4 ?? ""
            joined = code
        } catch { joinError = error.localizedDescription }
    }

    @ViewBuilder private var joinFields: some View {
        Section {
            Button {
                if let value = UIPasteboard.general.string { parse(value) }
                else { errorText = "The clipboard contains no text." }
            } label: { Label("Paste from Clipboard", systemImage: "doc.on.clipboard") }
            TextEditor(text: Binding(get: { command }, set: parse))
                .font(.footnote.monospaced()).frame(height: 80)
                .privacySensitive().accessibilityLabel("Join command or code")
            if let joinError { Text(joinError).foregroundStyle(.red).font(.footnote) }
        } footer: {
            Text("Paste a join command or lt1. code from another machine. Commands are never run.")
        }
        if let joined {
            Section {
                LabeledContent("Network", value: joined.network)
                LabeledContent("Admission", value: joined.credential == nil ? "Network secret" : "Signed credential")
                LabeledContent("Discovery", value: "\(joined.peers.count) peer\(joined.peers.count == 1 ? "" : "s") · \(joined.trackers.count) tracker\(joined.trackers.count == 1 ? "" : "s")")
            }
        }
        Section {
            LabeledContent("Profile name") {
                TextField("Name", text: $profileName).multilineTextAlignment(.trailing)
            }
            LabeledContent("Private IPv4 address") {
                TextField("10.44.0.2/24", text: $privateIP)
                    .keyboardType(.numbersAndPunctuation).multilineTextAlignment(.trailing)
            }
        } footer: {
            if !privateIP.isEmpty && !JoinCode.validAddress(privateIP) {
                Text("Enter an IPv4 address with a prefix from 1 to 32.").foregroundStyle(.red)
            } else {
                Text("Choose a unique address. IPv6 is assigned automatically.")
            }
        }
    }

    private func save() {
        do {
            let chosenName = method == .join ? profileName : name
            let text: String
            switch method {
            case .join:
                guard let joined else { return }
                text = try joined.profile(address: privateIP, hostname: UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")
            case .manual: text = try quickConfig()
            case .toml: text = toml
            }
            guard !chosenName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !text.contains("\0"), text.utf8.count <= 262144 else {
                throw TunnelError.message("Check the profile name and configuration size (256 KiB maximum).")
            }
            try model.save(TunnelProfile(id: UUID().uuidString, name: chosenName, config: text))
            dismiss()
        } catch { errorText = error.localizedDescription }
    }

    private func quickConfig() throws -> String {
        guard JoinCode.validAddress(address) else {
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
