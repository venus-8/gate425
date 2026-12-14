import Foundation

/// The validated `args` of `aws_credential`: `profile?` or `uid?`, never both. No
/// `ttl_hours` / minutes flag — the Settings integer is the only window. Lives in Shared so the
/// CLI can refuse before the channel. Throws `AgentCallError`. With neither the broker resolves
/// the single imported profile; the CLI and the MCP tool still require one selector.
struct ValidatedAwsCredentialArguments: Sendable, Equatable {
    /// Trimmed profile alias or record id, or nil when omitted or blank.
    let profile: String?
    /// Trimmed profile uid (`aws_7f3a9c`), or nil when omitted or blank.
    let uid: String?

    static let knownKeys: Set<String> = ["profile", "uid"]
    static let maxProfileCharacters = 512

    init(profile: String? = nil, uid: String? = nil) {
        self.profile = profile
        self.uid = uid
    }

    static func parse(_ args: [String: AgentJSON]?) throws(AgentCallError) -> ValidatedAwsCredentialArguments {
        let args = args ?? [:]
        if args.keys.contains(where: { !knownKeys.contains($0) }) {
            throw Self.badRequest("Unknown argument; aws_credential takes profile or uid.")
        }
        let profile = try parseSelector(args["profile"], name: "profile")
        let uid = try parseSelector(args["uid"], name: "uid")
        if profile != nil, uid != nil {
            throw Self.badRequest("Pass exactly one of profile or uid.")
        }
        return ValidatedAwsCredentialArguments(profile: profile, uid: uid)
    }

    var wireArgs: [String: AgentJSON] {
        var object: [String: AgentJSON] = [:]
        if let profile { object["profile"] = .string(profile) }
        if let uid { object["uid"] = .string(uid) }
        return object
    }

    /// Text for a refusal message. Not secret.
    var label: String { uid ?? profile ?? "" }

    private static func parseSelector(_ value: AgentJSON?, name: String) throws(AgentCallError) -> String? {
        switch value {
        case .string(let raw)?:
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            guard trimmed.count <= maxProfileCharacters,
                  trimmed.unicodeScalars.allSatisfy({ $0.value >= 0x20 && $0.value != 0x7F })
            else {
                throw Self.badRequest("\(name) must be a catalog alias, id or uid; call catalog.")
            }
            return trimmed
        case nil, .null?:
            return nil
        default:
            throw Self.badRequest("\(name) must be a catalog alias, id or uid; call catalog.")
        }
    }

    private static func badRequest(_ message: String) -> AgentCallError {
        AgentCallError(AgentWireError(code: .badRequest, message: message))
    }
}

/// Flag parse for `gate425 aws-credential` and `gate425 aws-env`:
/// `(--profile <name> | --uid <uid>)`. No file IO, no stdin.
enum AwsCredentialCLIParser {
    struct ParseError: Error, Equatable {
        let message: String
    }

    /// `Result`, not `throws`: same SILGen workaround as `KVEnvCLIParser.parse`.
    static func parse(_ arguments: [String]) -> Result<ValidatedAwsCredentialArguments, ParseError> {
        var profile: String?
        var uid: String?
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            guard argument == "--profile" || argument == "--uid" else {
                return .failure(ParseError(message: "Unknown argument \(argument)."))
            }
            guard index + 1 < arguments.count else {
                return .failure(ParseError(message: "\(argument) needs a value."))
            }
            let trimmed = arguments[index + 1].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                return .failure(ParseError(message: "\(argument) needs a value."))
            }
            if argument == "--profile" {
                guard profile == nil else { return .failure(ParseError(message: "--profile given twice.")) }
                profile = trimmed
            } else {
                guard uid == nil else { return .failure(ParseError(message: "--uid given twice.")) }
                uid = trimmed
            }
            index += 2
        }
        switch (profile, uid) {
        case (let profile?, nil):
            return .success(ValidatedAwsCredentialArguments(profile: profile))
        case (nil, let uid?):
            return .success(ValidatedAwsCredentialArguments(uid: uid))
        default:
            return .failure(ParseError(message: "Pass exactly one of --profile or --uid."))
        }
    }
}

/// Pure mapping of the `aws_credential` channel result. The wire object is the
/// credential_process JSON plus `Profile` and `Uid`; the CLI and MCP views are cut from it.
enum AwsCredentialWire {
    static let credentialProcessKeys: Set<String> = [
        "Version", "AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration",
    ]

    /// The credential_process object alone (what `aws-credential` prints): the wire object
    /// without `Profile` / `Uid`. `nil` when the shape is wrong.
    static func credentialProcessObject(from result: AgentJSON) -> AgentJSON? {
        guard case .object(let object) = result,
              case .string? = object["AccessKeyId"], case .string? = object["SecretAccessKey"]
        else { return nil }
        return .object(object.filter { credentialProcessKeys.contains($0.key) })
    }

    /// `export AWS_ACCESS_KEY_ID='…'`, `export AWS_SECRET_ACCESS_KEY='…'` and either export or
    /// unset `AWS_SESSION_TOKEN`; values in POSIX single quotes. `nil` when the shape is wrong.
    static func exportLines(from result: AgentJSON) -> String? {
        guard case .object(let object) = result,
              case .string(let keyID)? = object["AccessKeyId"],
              case .string(let secret)? = object["SecretAccessKey"]
        else { return nil }
        var lines = [
            "export AWS_ACCESS_KEY_ID=\(InfisicalSecretsCLIFormatting.posixSingleQuoted(keyID))",
            "export AWS_SECRET_ACCESS_KEY=\(InfisicalSecretsCLIFormatting.posixSingleQuoted(secret))",
        ]
        switch object["SessionToken"] {
        case .string(let token)?:
            lines.append("export AWS_SESSION_TOKEN=\(InfisicalSecretsCLIFormatting.posixSingleQuoted(token))")
        case nil, .null?:
            lines.append("unset AWS_SESSION_TOKEN")
        default:
            return nil
        }
        return lines.joined(separator: "\n")
    }

    /// MCP `aws_credential` reply: `{access_key_id, secret_access_key, session_token?,
    /// expiration, profile, uid}`. `nil` when the shape is wrong.
    static func mcpReply(from result: AgentJSON) -> AgentJSON? {
        guard case .object(let object) = result,
              case .string(let keyID)? = object["AccessKeyId"],
              case .string(let secret)? = object["SecretAccessKey"],
              case .string(let expiration)? = object["Expiration"]
        else { return nil }
        var reply: [String: AgentJSON] = [
            "access_key_id": .string(keyID),
            "secret_access_key": .string(secret),
            "expiration": .string(expiration),
        ]
        if case .string(let token)? = object["SessionToken"] { reply["session_token"] = .string(token) }
        if case .string(let profile)? = object["Profile"] { reply["profile"] = .string(profile) }
        if case .string(let uid)? = object["Uid"] { reply["uid"] = .string(uid) }
        return .object(reply)
    }
}
