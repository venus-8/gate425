import Foundation

/// Which KV source a `kv_env` request names: by owner-chosen name (`--source cf-example`)
/// or by generated uid (`--uid kv_7f3a9c`). Exactly one.
enum KVEnvSelector: Sendable, Equatable {
    case source(String)
    case uid(String)

    /// Text for a refusal message and the approval sheet. Not secret.
    var label: String {
        switch self {
        case .source(let name): name
        case .uid(let uid): uid
        }
    }
}

/// Validated `args` of `kv_env`: one selector and 1...100 distinct env var names.
///
/// Lives in Shared because the CLI target compiles it; `KV/` is app-only, so the key-name rule is
/// restated here (`KVCredential.isValidKeyName` is the same rule, pinned equal by a test).
/// Throws `AgentCallError`. No `ttl_hours`: the grant lasts the login TTL from Settings.
struct ValidatedKVEnvArguments: Sendable, Equatable {
    let selector: KVEnvSelector
    let keys: [String]

    static let knownKeys: Set<String> = ["source", "uid", "keys"]
    static let maxKeys = 100
    static let maxKeyLength = 128
    static let maxSelectorCharacters = 100

    /// `^[A-Za-z_][A-Za-z0-9_]{0,127}$`, ASCII only. Same rule as `KVCredential.isValidKeyName`.
    static func isValidKeyName(_ name: String) -> Bool {
        let bytes = Array(name.utf8)
        guard (1...maxKeyLength).contains(bytes.count) else { return false }
        func isHead(_ byte: UInt8) -> Bool {
            (0x41...0x5A).contains(byte) || (0x61...0x7A).contains(byte) || byte == 0x5F
        }
        guard isHead(bytes[0]) else { return false }
        return bytes.dropFirst().allSatisfy { isHead($0) || (0x30...0x39).contains($0) }
    }

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedKVEnvArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; kv_env takes source or uid, and keys.")
        }
        let source = try parseSelectorValue(args["source"], name: "source")
        let uid = try parseSelectorValue(args["uid"], name: "uid")
        let selector: KVEnvSelector
        switch (source, uid) {
        case (let source?, nil): selector = .source(source)
        case (nil, let uid?): selector = .uid(uid)
        default: throw Self.badRequest("Pass exactly one of source or uid.")
        }
        guard case .array(let list)? = args["keys"], !list.isEmpty else {
            throw Self.badRequest("keys must be a non-empty array of environment variable names.")
        }
        guard list.count <= maxKeys else {
            throw Self.badRequest("keys must have at most \(maxKeys) entries.")
        }
        var keys: [String] = []
        keys.reserveCapacity(list.count)
        for element in list {
            guard case .string(let key) = element, isValidKeyName(key) else {
                throw Self.badRequest("keys must be valid environment variable names (letters, digits, underscore).")
            }
            keys.append(key)
        }
        guard Set(keys).count == keys.count else {
            throw Self.badRequest("keys must not repeat a name.")
        }
        return ValidatedKVEnvArguments(selector: selector, keys: keys)
    }

    /// Wire args after validation.
    var wireArgs: [String: AgentJSON] {
        var args: [String: AgentJSON] = ["keys": .array(keys.map { .string($0) })]
        switch selector {
        case .source(let name): args["source"] = .string(name)
        case .uid(let uid): args["uid"] = .string(uid)
        }
        return args
    }

    private static func parseSelectorValue(_ value: AgentJSON?, name: String) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  trimmed.count <= maxSelectorCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("\(name) must be a KV source name or uid.")
            }
            return trimmed
        default:
            throw Self.badRequest("\(name) must be a KV source name or uid.")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}

/// Flag parse for `gate425 kv-env (--source <name> | --uid <uid>) KEY [KEY…]`. No file IO, no stdin.
enum KVEnvCLIParser {
    struct ParseError: Error, Equatable {
        let message: String
    }

    /// `Result`, not `throws`: same SILGen workaround as `InfisicalSecretsCLIFlags.parse`.
    static func parse(_ arguments: [String]) -> Result<ValidatedKVEnvArguments, ParseError> {
        var source: String?
        var uid: String?
        var keys: [String] = []
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            switch argument {
            case "--source", "--uid":
                guard index + 1 < arguments.count else {
                    return .failure(ParseError(message: "\(argument) needs a value."))
                }
                let trimmed = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    return .failure(ParseError(message: "\(argument) needs a value."))
                }
                if argument == "--source" {
                    guard source == nil else { return .failure(ParseError(message: "--source given twice.")) }
                    source = trimmed
                } else {
                    guard uid == nil else { return .failure(ParseError(message: "--uid given twice.")) }
                    uid = trimmed
                }
                index += 2
            default:
                if argument.hasPrefix("-") {
                    return .failure(ParseError(message: "Unknown argument \(argument)."))
                }
                keys.append(argument)
                index += 1
            }
        }
        let selector: KVEnvSelector
        switch (source, uid) {
        case (let source?, nil): selector = .source(source)
        case (nil, let uid?): selector = .uid(uid)
        default: return .failure(ParseError(message: "Pass exactly one of --source or --uid."))
        }
        guard !keys.isEmpty else {
            return .failure(ParseError(message: "Name at least one environment variable."))
        }
        guard keys.count <= ValidatedKVEnvArguments.maxKeys else {
            return .failure(ParseError(message: "At most \(ValidatedKVEnvArguments.maxKeys) variables per call."))
        }
        if let bad = keys.first(where: { !ValidatedKVEnvArguments.isValidKeyName($0) }) {
            return .failure(ParseError(message: "\(bad) is not a valid environment variable name."))
        }
        if let repeated = keys.first(where: { key in keys.filter { $0 == key }.count > 1 }) {
            return .failure(ParseError(message: "\(repeated) is named more than once."))
        }
        return .success(ValidatedKVEnvArguments(selector: selector, keys: keys))
    }
}

/// Pure stdout mapping for `gate425 kv-env`. No socket.
enum KVEnvCLIFormatting {
    enum Outcome: Equatable, Sendable {
        /// Every requested key present; the `export` lines for stdout, in request order.
        case exports(String)
        /// At least one requested key absent from the source; nothing goes to stdout.
        case missing([String])
    }

    /// `export KEY='value'`, one line per key in `keys` order, value in POSIX single quotes
    /// (`'` written as `'\''`). `nil` when a key has no value or is not a valid name, so a
    /// partial result can never reach `eval`.
    static func exportLines(keys: [String], values: [String: String]) -> String? {
        var lines: [String] = []
        lines.reserveCapacity(keys.count)
        for key in keys {
            guard ValidatedKVEnvArguments.isValidKeyName(key), let value = values[key] else { return nil }
            lines.append("export \(key)=\(InfisicalSecretsCLIFormatting.posixSingleQuoted(value))")
        }
        return lines.joined(separator: "\n")
    }

    /// Channel success result → outcome. A key the broker did not return is treated as missing
    /// (the CLI never trusts the reply to be complete). `nil` when the shape is wrong.
    static func process(_ result: AgentJSON, keys: [String]) -> Outcome? {
        guard case .object(let object) = result else { return nil }
        var values: [String: String] = [:]
        if let secrets = object["secrets"] {
            guard case .object(let map) = secrets else { return nil }
            for (name, value) in map {
                guard case .string(let text) = value else { return nil }
                values[name] = text
            }
        }
        var reported: [String] = []
        if let missing = object["missing"] {
            guard case .array(let list) = missing else { return nil }
            for element in list {
                guard case .string(let name) = element else { return nil }
                reported.append(name)
            }
        }
        let absent = keys.filter { values[$0] == nil }
        if !reported.isEmpty || !absent.isEmpty {
            var names = absent
            for name in reported where keys.contains(name) && !names.contains(name) { names.append(name) }
            return .missing(names)
        }
        guard let lines = exportLines(keys: keys, values: values) else { return nil }
        return .exports(lines)
    }
}
