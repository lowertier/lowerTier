import Foundation

@main
struct JoinCodeTest {
    static func main() throws {
        // The macOS FFI test supplies freshly encoded Rust input on stdin.
        if CommandLine.arguments.contains("--profile") {
            let command = String(decoding: FileHandle.standardInput.readDataToEndOfFile(), as: UTF8.self)
            let join = try JoinCode(command)
            print(try join.profile(address: join.ipv4 ?? "", hostname: "iPad"))
            return
        }
        func encode(_ text: String) -> String {
            "lt1." + Data(text.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        }
        let base = "network = 'Studio Mesh'\nsecret = 'fixture'\npeers = ['quic://192.0.2.1:11012']"
        let code = encode(base)
        for command in [
            code, "  \"\(code)\"\n", "'\(code)'",
            "curl -fsSL https://raw.githubusercontent.com/lowertier/lowerTier/main/script/install.sh | sudo bash -s -- install --join \(code)",
            "lowertier init \"$env:ProgramData\\LowTier\\node.toml\" --join '\(code)'\r\nlowertier service install -- -c node.toml\r\nlowertier service start",
            "sudo lowertier init lowertier.toml --join=\(code)\nsudo lowertier run -c lowertier.toml"
        ] {
            let join = try JoinCode(command)
            precondition(join.network == "Studio Mesh" && join.secret == "fixture" && join.retention == 604800)
        }
        for option in ["--ipv4 10.44.0.2/24", "--ipv4='10.44.0.2/24'"] {
            let parsed = try JoinCode("sudo lowertier init lowertier.toml --join \(code) \(option)")
            precondition(parsed.ipv4 == "10.44.0.2/24")
        }
        let signed = try JoinCode(encode("""
        network = "mesh"
        credential = "bundle"
        admission = "key"
        peers = [
          "h2://[fd44::1]:11012", # bootstrap
          "quic://192.0.2.2:443",
        ]
        trackers = ["https://192.0.2.3/announce"]
        offline_retention = -1
        """))
        let config = try signed.profile(address: "10.44.0.2/24", hostname: "iPad")
        precondition(config.contains("credential = \"bundle\"") && config.contains("admission_secret = \"key\""))
        precondition(config.contains("offline_retention = -1") && config.contains("hostname = \"iPad\""))
        _ = try JoinCode(encode("network='n'\nsecret='s'\ntrackers=['udp://192.0.2.3']"))
        let hex = try JoinCode(encode(base + "\noffline_retention=0x1_0"))
        precondition(hex.retention == 16)
        let many = Array(repeating: "'quic://192.0.2.2:11'", count: 17).joined(separator: ",")
        let bad = [
            "", "lt2.abc", "lt1._w", "lt1.%%%%", code + "=", code + "/", "lt1." + String(repeating: "A", count: 16381),
            "--join \(code) --join \(code)", "--join '\(code)", "--join \(code) --ipv4",
            encode("network='n'\nsecret='s'"), encode(base + "\nunknown=1"), encode(base + "\nnetwork='duplicate'"),
            encode(base + "\noffline_retention=31536001"),
            encode(base + "\ncredential='both'"), encode(base + "\noffline_retention=-2"),
            encode(base + "\ntrackers=[" + many.replacingOccurrences(of: "quic", with: "udp") + "]"),
            encode(base + "\ntrackers=['ftp://192.0.2.1']"), encode(base + "\ntrackers=[\(many)]"),
            encode(base.replacingOccurrences(of: "secret", with: "credential")),
            encode("network='n'\ncredential='c'\nadmission='a'\ntrackers=['udp://192.0.2.1']"),
            encode("network='n'\nsecret='s'\npeers=[\(many)]"),
            encode(base + " garbage"), encode(base + "\nadmission=\"unfinished")
        ] + ["0.0.0.0:1", "[::]:3", "192.0.2.1", ":1", "host:99999"].map {
            encode(base.replacingOccurrences(of: "192.0.2.1:11012", with: $0))
        }
        for (index, input) in bad.enumerated() {
            precondition((try? JoinCode(input)) == nil, "Accepted invalid join fixture \(index)")
        }
        for address in ["", "10.44.0.1", "10.44.0.256/24", "10.44.0.1/0", "10.44.0.1/33", "10.44.0.1/+2"] {
            precondition(!JoinCode.validAddress(address))
        }
        print("Join command and profile tests passed")
    }
}
