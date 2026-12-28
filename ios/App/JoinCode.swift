import Foundation
import Network

private struct JoinError: LocalizedError {
    let errorDescription: String?
    init(_ message: String) { errorDescription = message }
}

struct JoinCode {
    let network: String
    let secret, credential, admission, ipv4: String?
    let peers, trackers: [String]
    let retention: Int64

    static func validAddress(_ text: String) -> Bool {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2, let ip = IPv4Address(String(parts[0])), ip.interface == nil,
              parts[0].utf8.allSatisfy({ $0 == 46 || (48...57).contains($0) }),
              parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
              let prefix = Int(parts[1]), (1...32).contains(prefix) else { return false }
        return true
    }

    init(_ paste: String) throws {
        // Only inspect option values. Never interpret a shell or expand variables.
        guard paste.utf8.count <= 65536 else { throw JoinError("Paste a shorter command or just the join code.") }
        let words = paste.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        func unquote(_ word: String) -> String {
            guard word.count >= 2, let first = word.first, first == "'" || first == "\"", word.last == first else { return word }
            return String(word.dropFirst().dropLast())
        }
        func option(_ flag: String) throws -> String? {
            var result: String?
            for (i, word) in words.enumerated() where word == flag || word.hasPrefix(flag + "=") {
                guard result == nil else { throw JoinError("Paste only one \(flag) option.") }
                let value = word == flag ? words.dropFirst(i + 1).first : String(word.dropFirst(flag.count + 1))
                guard let value, !unquote(value).isEmpty else { throw JoinError("Missing value for \(flag).") }
                result = unquote(value)
            }
            return result
        }
        let code = try words.count == 1 && !words[0].hasPrefix("--") ? unquote(words[0]) : option("--join") ?? ""
        guard code.hasPrefix("lt1.") else { throw JoinError("Paste an lt1. code or a command containing --join.") }
        guard code.utf8.count <= 16384 else { throw JoinError("Join codes cannot exceed 16 KiB.") }
        let body = code.dropFirst(4).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let padded = body + String(repeating: "=", count: (4 - body.utf8.count % 4) % 4)
        guard !body.isEmpty, !code.contains("="), !code.contains("+"), !code.contains("/"),
              let data = Data(base64Encoded: padded), data.base64EncodedString() == padded,
              let text = String(data: data, encoding: .utf8) else { throw JoinError("The join code is incomplete or invalid.") }
        var fields = JoinFields(text)
        try fields.read()
        guard let name = fields.strings["network"], !name.isEmpty else { throw JoinError("Missing network name.") }
        network = name
        secret = fields.strings["secret"]
        credential = fields.strings["credential"]
        admission = fields.strings["admission"]
        peers = fields.lists["peers"] ?? []
        trackers = fields.lists["trackers"] ?? []
        retention = fields.retention
        ipv4 = try option("--ipv4")
        guard (secret == nil) != (credential == nil) else { throw JoinError("Expected either a secret or a signed credential.") }
        guard credential == nil || (admission != nil && !peers.isEmpty) else {
            throw JoinError("Credential joins need an admission secret and a bootstrap peer.")
        }
        guard !peers.isEmpty || !trackers.isEmpty else { throw JoinError("No bootstrap peers or trackers.") }
        // url::Url::port() omits a scheme's default port. URLComponents keeps it.
        let defaultPorts = ["http": 80, "ws": 80, "https": 443, "wss": 443, "ftp": 21]
        for peer in peers {
            guard let url = Self.endpoint(peer), let host = url.host, let port = url.port,
                  host != "0.0.0.0", IPv6Address(host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))) != IPv6Address("::"),
                  defaultPorts[url.scheme?.lowercased() ?? ""] != port else { throw JoinError("A peer needs a specific host and a non-default port.") }
        }
        for tracker in trackers {
            guard let scheme = Self.endpoint(tracker)?.scheme?.lowercased(), ["udp","tcp","http","https"].contains(scheme)
            else { throw JoinError("Invalid tracker URL.") }
        }
    }

    private static func endpoint(_ text: String) -> URLComponents? {
        guard !text.contains(where: { $0.isWhitespace }), let url = URLComponents(string: text),
              url.scheme != nil, let host = url.host, !host.isEmpty, (0...65535).contains(url.port ?? 0)
        else { return nil }
        return url
    }

    func profile(address: String, hostname: String) throws -> String {
        guard Self.validAddress(address) else { throw JoinError("Enter a private IPv4 address and prefix length.") }
        func quote(_ value: String) throws -> String {
            let encoder = JSONEncoder()
            encoder.outputFormatting = .withoutEscapingSlashes
            return String(decoding: try encoder.encode(value), as: UTF8.self).replacingOccurrences(of: "\u{7f}", with: "\\u007F")
        }
        var lines = try ["[node]", "instance_name = \"ios\"", "hostname = " + quote(hostname),
                         "offline_retention = \(retention)", "[network]", "name = " + quote(network)]
        if let secret { lines.append("secret = " + (try quote(secret))) }
        if let credential { lines.append("credential = " + (try quote(credential))) }
        if let admission { lines += ["[camouflage]", "admission_secret = " + (try quote(admission))] }
        lines += ["[address]", "ipv4 = " + (try quote(address)), "[transport]", "listen = [\"quic://0.0.0.0:0\"]"]
        if !trackers.isEmpty {
            lines += ["[discovery]", "trackers = [" + (try trackers.map(quote)).joined(separator: ", ") + "]"]
        }
        for uri in peers { lines += ["[[peer]]", "uri = " + (try quote(uri))] }
        return lines.joined(separator: "\n")
    }
}

// The flat TOML schema emitted by JoinCode::encode has only strings, string arrays and one integer.
private struct JoinFields {
    private var input: ArraySlice<Unicode.Scalar>
    private let invalid = JoinError("Malformed join code data.")
    var strings: [String: String] = [:]
    var lists: [String: [String]] = [:]
    var retention: Int64 = 604800

    init(_ text: String) {
        input = Array(text.replacingOccurrences(of: "\r\n", with: "\n").unicodeScalars)[...]
    }

    private mutating func take(_ token: Unicode.Scalar) -> Bool {
        guard input.first == token else { return false }
        input.removeFirst()
        return true
    }

    private mutating func space(lines: Bool = false) throws {
        repeat {
            while take(" ") || take("\t") {}
            if take("#") {
                while let c = input.first, c != "\n" {
                    guard c == "\t" || (c.value >= 32 && c.value != 127) else { throw invalid }
                    input.removeFirst()
                }
            }
        } while lines && take("\n")
    }

    private mutating func string() throws -> String {
        guard let quote = input.popFirst(), quote == "\"" || quote == "'" else { throw invalid }
        let multiline = input.starts(with: [quote, quote])
        if multiline { input.removeFirst(2); _ = take("\n") }
        var value = ""
        while let c = input.popFirst() {
            if c == quote {
                if !multiline { return value }
                if input.starts(with: [quote, quote]) {
                    input.removeFirst(2)
                    for _ in 0..<2 where take(quote) { value.unicodeScalars.append(quote) }
                    return value
                }
            }
            if c == "\\", quote == "\"" {
                guard let escape = input.popFirst() else { throw invalid }
                switch escape {
                case "n": value += "\n"
                case "t": value += "\t"
                case "r": value += "\r"
                case "f": value += "\u{c}"
                case "b": value += "\u{8}"
                case "\\", "\"": value.unicodeScalars.append(escape)
                case "u", "U":
                    let n = escape == "u" ? 4 : 8
                    let digits = input.prefix(n)
                    guard digits.count == n, digits.allSatisfy({ Character($0).isHexDigit }),
                          let number = UInt32(String(String.UnicodeScalarView(digits)), radix: 16),
                          let scalar = Unicode.Scalar(number) else { throw invalid }
                    input.removeFirst(n)
                    value.unicodeScalars.append(scalar)
                case " ", "\t", "\n":
                    guard multiline else { throw invalid }
                    if escape != "\n" {
                        while take(" ") || take("\t") {}
                        guard take("\n") else { throw invalid }
                    }
                    while take(" ") || take("\t") || take("\n") {}
                default: throw invalid
                }
            } else {
                guard c == "\t" || (multiline && c == "\n") || (c.value >= 32 && c.value != 127) else { throw invalid }
                value.unicodeScalars.append(c)
            }
        }
        throw invalid
    }

    mutating func read() throws {
        var keys = Set<String>()
        try space(lines: true)
        while !input.isEmpty {
            let key: String
            if let first = input.first, first == "\"" || first == "'" {
                guard !input.starts(with: Array(repeating: first, count: 3)) else { throw invalid }
                key = try string()
            } else {
                let bare = input.prefix { $0 == "_" || Character($0).isLetter }
                key = String(String.UnicodeScalarView(bare))
                input.removeFirst(bare.count)
            }
            guard keys.insert(key).inserted else { throw JoinError("Duplicate join code field.") }
            try space()
            guard take("=") else { throw invalid }
            try space()
            switch key {
            case "network", "secret", "credential", "admission":
                strings[key] = try string()
            case "offline_retention":
                let token = input.prefix { ![" ", "\n", "\t", "#"].contains($0) }
                let raw = String(String.UnicodeScalarView(token))
                let radix = ["0x": 16, "0o": 8, "0b": 2][String(raw.prefix(2))]
                let digits = radix == nil ? raw : String(raw.dropFirst(2))
                let pattern = radix == nil ? #"^[+-]?(0|[1-9](_?[0-9])*)$"# : #"^[a-fA-F0-9](_?[a-fA-F0-9])*$"#
                guard digits.range(of: pattern, options: .regularExpression) != nil,
                      let n = Int64(digits.replacingOccurrences(of: "_", with: ""), radix: radix ?? 10),
                      (-1...31_536_000).contains(n) else { throw JoinError("Invalid offline retention.") }
                retention = n
                input.removeFirst(token.count)
            case "peers", "trackers":
                guard take("[") else { throw invalid }
                try space(lines: true)
                var values: [String] = []
                while !take("]") {
                    guard values.count < 16 else { throw JoinError("Too many \(key) (maximum 16).") }
                    values.append(try string())
                    try space(lines: true)
                    if take("]") { break }
                    guard take(",") else { throw invalid }
                    try space(lines: true)
                }
                lists[key] = values
            default: throw JoinError("Unrecognized join code field.")
            }
            try space()
            guard input.isEmpty || take("\n") else { throw invalid }
            try space(lines: true)
        }
    }
}
