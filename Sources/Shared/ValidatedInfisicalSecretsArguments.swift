import Foundation

/// One validated secret fetch item for `infisical_secrets`.
///
/// Fields match the Ansible role request list after defaults are filled. `secret_path` may be `/`.
/// Keys on the success map are `name`, not `secret_name`.
struct InfisicalSecretRequestItem: Sendable, Equatable {
    let name: String
    let secretName: String
    let projectID: String
    let environment: String
    let secretPath: String

    static let knownKeys: Set<String> = [
        "name", "secret_name", "project_id", "environment", "secret_path",
    ]

    var wireObject: [String: AgentJSON] {
        [
            "name": .string(name),
            "secret_name": .string(secretName),
            "project_id": .string(projectID),
            "environment": .string(environment),
            "secret_path": .string(secretPath),
        ]
    }

    var missingObject: [String: AgentJSON] {
        wireObject
    }
}

/// Validated `args` of `infisical_secrets`: required `identity`, required non-empty `items`.
///
/// Lives in Shared next to `ValidatedInfisicalTokenArguments`. Throws `AgentCallError`. `reason` is
/// the request's top-level field (CLI uses the constant `gate425 infisical-secrets`). No `ttl_hours`.
struct ValidatedInfisicalSecretsArguments: Sendable, Equatable {
    let identity: String
    let items: [InfisicalSecretRequestItem]

    static let knownKeys: Set<String> = ["identity", "items"]
    static let maxIdentityCharacters = ValidatedInfisicalTokenArguments.maxIdentityCharacters
    static let maxFieldCharacters = 512
    static let maxItems = 500

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedInfisicalSecretsArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; infisical_secrets takes identity, items.")
        }
        guard let identity = try parseRequiredIdentity(args["identity"]) else {
            throw Self.badRequest("identity is required; call catalog.")
        }
        let items = try parseItems(args["items"])
        return ValidatedInfisicalSecretsArguments(identity: identity, items: items)
    }

    /// Wire args after validation (no `reason`).
    var wireArgs: [String: AgentJSON] {
        [
            "identity": .string(identity),
            "items": .array(items.map { .object($0.wireObject) }),
        ]
    }

    /// Parse the CLI `--request` JSON array (file contents). Unknown/missing/empty → `AgentCallError`.
    static func parseRequestArray(from data: Data) throws(AgentCallError) -> [InfisicalSecretRequestItem] {
        let json: AgentJSON
        do {
            json = try AgentJSONCoding.decode(AgentJSON.self, from: data)
        } catch {
            throw Self.badRequest("request file must be a JSON array of secret objects.")
        }
        return try parseItems(json)
    }

    private static func parseRequiredIdentity(_ value: AgentJSON?) throws(AgentCallError) -> String? {
        switch value {
        case nil, .null?:
            return nil
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty { return nil }
            guard trimmed.count <= maxIdentityCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("identity must be a catalog id or display name; call catalog.")
            }
            return trimmed
        default:
            throw Self.badRequest("identity must be a catalog id or display name; call catalog.")
        }
    }

    private static func parseItems(_ value: AgentJSON?) throws(AgentCallError) -> [InfisicalSecretRequestItem] {
        guard case .array(let list)? = value else {
            throw Self.badRequest("items must be a non-empty JSON array.")
        }
        guard !list.isEmpty else {
            throw Self.badRequest("items must be a non-empty JSON array.")
        }
        guard list.count <= maxItems else {
            throw Self.badRequest("items must have at most \(maxItems) entries.")
        }
        var items: [InfisicalSecretRequestItem] = []
        items.reserveCapacity(list.count)
        var names = Set<String>()
        for element in list {
            let item = try parseItem(element)
            guard names.insert(item.name).inserted else {
                throw Self.badRequest("items must have unique output names.")
            }
            items.append(item)
        }
        return items
    }

    private static func parseItem(_ value: AgentJSON) throws(AgentCallError) -> InfisicalSecretRequestItem {
        guard case .object(let object) = value else {
            throw Self.badRequest(
                "each item needs name, secret_name, project_id, environment, secret_path."
            )
        }
        if object.keys.contains(where: { !InfisicalSecretRequestItem.knownKeys.contains($0) }) {
            throw Self.badRequest(
                "each item needs exactly name, secret_name, project_id, environment, secret_path."
            )
        }
        return InfisicalSecretRequestItem(
            name: try requiredField("name", in: object),
            secretName: try requiredField("secret_name", in: object),
            projectID: try requiredField("project_id", in: object),
            environment: try requiredField("environment", in: object),
            secretPath: try requiredField("secret_path", in: object)
        )
    }

    private static func requiredField(_ key: String, in object: [String: AgentJSON]) throws(AgentCallError) -> String {
        guard case .string(let raw)? = object[key] else {
            throw Self.badRequest(
                "each item needs name, secret_name, project_id, environment, secret_path."
            )
        }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= maxFieldCharacters,
              trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
        else {
            throw Self.badRequest(
                "each item needs name, secret_name, project_id, environment, secret_path."
            )
        }
        return trimmed
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}

/// Pure stdout mapping for `gate425 infisical-secrets`. No socket. CLI maps `.missing` to
/// `GateExit.failure` and `.secrets` to `GateExit.success`.
enum InfisicalSecretsCLIOutcome: Equatable, Sendable {
    /// All items present; stdout is the `secrets` JSON object.
    case secrets(stdout: String)
    /// At least one miss; stdout is the `missing` JSON object (no secret values).
    case missing(stdout: String)
}

/// Flag parse for `gate425 infisical-secrets`. No file IO.
struct InfisicalSecretsCLIFlags: Equatable, Sendable {
    var identity: String
    /// `-` means the JSON array is on stdin. Any other value is a filesystem path.
    var requestPath: String
    /// Print `export NAME='value'` lines instead of the secrets JSON.
    var shell: Bool

    /// `Result`, not `throws`: a `catch` of this error inside `throws(InfisicalCLIUsageError)`
    /// crashes swift-frontend SILGen (seen 2026-12-07 on `parseInfisicalSecretsCLI`).
    static func parse(_ arguments: [String]) -> Result<InfisicalSecretsCLIFlags, InfisicalSecretsCLIParseError> {
        var identity: String?
        var requestPath: String?
        var shell = false
        var index = 0
        while index < arguments.count {
            let flag = arguments[index]
            switch flag {
            case "--identity":
                guard index + 1 < arguments.count else {
                    return .failure(InfisicalSecretsCLIParseError(message: "--identity needs a value."))
                }
                let trimmed = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    return .failure(InfisicalSecretsCLIParseError(message: "--identity needs a value."))
                }
                identity = trimmed
                index += 2
            case "--request":
                guard index + 1 < arguments.count else {
                    return .failure(InfisicalSecretsCLIParseError(message: "--request needs a JSON file path."))
                }
                let trimmed = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else {
                    return .failure(InfisicalSecretsCLIParseError(message: "--request needs a JSON file path."))
                }
                requestPath = trimmed
                index += 2
            case "--sh":
                shell = true
                index += 1
            default:
                return .failure(InfisicalSecretsCLIParseError(message: "Unknown argument \(flag)."))
            }
        }
        guard let identity else {
            return .failure(InfisicalSecretsCLIParseError(message: "--identity is required."))
        }
        guard let requestPath else {
            return .failure(InfisicalSecretsCLIParseError(message: "--request is required."))
        }
        return .success(InfisicalSecretsCLIFlags(identity: identity, requestPath: requestPath, shell: shell))
    }
}

struct InfisicalSecretsCLIParseError: Error, Equatable {
    let message: String
}

enum InfisicalSecretsCLIFormatting {
    /// `name` must be an ASCII shell identifier, safe as the left-hand side of `export`.
    static func isShellIdentifier(_ name: String) -> Bool {
        guard let first = name.utf8.first else { return false }
        func isHead(_ byte: UInt8) -> Bool {
            byte == 0x5F || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
        }
        guard isHead(first) else { return false }
        return name.utf8.dropFirst().allSatisfy { byte in
            isHead(byte) || (byte >= 0x30 && byte <= 0x39)
        }
    }

    /// POSIX single quotes. A value `a'b` becomes `'a'\''b'`, which `eval` reads back as `a'b`.
    static func posixSingleQuoted(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// One `export` line per secret, names sorted. `nil` when a name is not a shell identifier
    /// or a value is not a string — the caller prints nothing from the map in that case.
    static func shellExports(secretsObject: [String: AgentJSON]) -> String? {
        var values: [String: String] = [:]
        values.reserveCapacity(secretsObject.count)
        for (name, value) in secretsObject {
            guard isShellIdentifier(name), case .string(let secret) = value else { return nil }
            values[name] = secret
        }
        return values.keys.sorted().map { name in
            "export \(name)=\(posixSingleQuoted(values[name]!))"
        }.joined(separator: "\n")
    }

    /// Channel success result → stdout JSON. `nil` when the shape is wrong.
    static func processResult(_ result: AgentJSON) -> InfisicalSecretsCLIOutcome? {
        guard case .object(let object) = result else { return nil }
        if object.keys.contains("missing") {
            guard case .array = object["missing"], object["secrets"] == nil else { return nil }
            guard let data = try? AgentJSONCoding.encode(result) else { return nil }
            return .missing(stdout: String(decoding: data, as: UTF8.self))
        }
        if object.keys.contains("secrets") {
            guard case .object = object["secrets"], object["missing"] == nil else { return nil }
            guard let data = try? AgentJSONCoding.encode(result) else { return nil }
            return .secrets(stdout: String(decoding: data, as: UTF8.self))
        }
        return nil
    }
}
