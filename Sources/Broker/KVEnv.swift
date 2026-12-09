import Foundation

/// Channel result of `kv_env`. Either every requested value, or only the missing names:
/// a call is all or nothing, so `secrets` is empty whenever `missing` is not. Values never appear
/// in `description` or in `servedSummary`.
struct KVEnvReply: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    let sourceName: String
    let uid: String
    /// Requested key → value. Empty when `missing` is not.
    let secrets: [String: String]
    /// Requested keys the source does not hold, in request order.
    let missing: [String]

    var json: AgentJSON {
        .object([
            "source": .string(sourceName),
            "uid": .string(uid),
            "secrets": .object(secrets.mapValues { AgentJSON.string($0) }),
            "missing": .array(missing.map { .string($0) }),
        ])
    }

    /// Recent-row target: source name plus counts; never values.
    var servedSummary: String {
        "\(sourceName) keys=\(secrets.count) missing=\(missing.count)"
    }

    var description: String {
        "KVEnvReply(source: \(sourceName), uid: \(uid), values: <redacted>, hits: \(secrets.count), missing: \(missing.count))"
    }

    var debugDescription: String { description }
}

/// What a KV grant holds for its life: the loaded credential, the way an Infisical grant
/// holds its minter's credential, and the `updatedAt` of the source record it was loaded for.
/// `endGrant` drops the credential. The fields are plain `String`s, so dropping releases them;
/// it cannot zero them (`KVCredential`).
final class KVGrantHold: @unchecked Sendable {
    let sourceID: UUID
    /// `KVSourceRecord.updatedAt` read just before the keychain load. A record that now carries a
    /// different `updatedAt` (fields replaced, renamed) ends this grant on the next request.
    let updatedAt: Date

    private let lock = NSLock()
    private var held: KVCredential?

    init(sourceID: UUID, updatedAt: Date, credential: KVCredential) {
        self.sourceID = sourceID
        self.updatedAt = updatedAt
        self.held = credential
    }

    /// The credential while the grant lives; nil after `endGrant`.
    func credential() -> KVCredential? {
        lock.withLock { held }
    }

    var isLive: Bool { lock.withLock { held != nil } }

    func endGrant() {
        lock.withLock { held = nil }
    }
}
