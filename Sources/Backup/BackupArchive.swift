import Foundation

/// The kind of one backed-up source.
enum BackupSourceKind: String, CaseIterable, Sendable {
    case github
    case infisical
    case kubernetes
    case aws
    case kv

    var label: String {
        switch self {
        case .github: String(localized: "GitHub")
        case .infisical: String(localized: "Infisical")
        case .kubernetes: String(localized: "Kubernetes")
        case .aws: String(localized: "AWS")
        case .kv: String(localized: "KV")
        }
    }
}

/// The display record of one source, as its store holds it. Not secret.
enum BackupRecord: Sendable, Equatable {
    case github(GitHubAppRecord)
    case infisical(InfisicalIdentityRecord)
    case kubernetes(KubernetesClusterRecord)
    case aws(R2ProfileRecord)
    case kv(KVSourceRecord)

    var kind: BackupSourceKind {
        switch self {
        case .github: .github
        case .infisical: .infisical
        case .kubernetes: .kubernetes
        case .aws: .aws
        case .kv: .kv
        }
    }

    var id: UUID {
        switch self {
        case .github(let record): record.id
        case .infisical(let record): record.id
        case .kubernetes(let record): record.id
        case .aws(let record): record.id
        case .kv(let record): record.id
        }
    }

    var name: String {
        switch self {
        case .github(let record): record.displayName
        case .infisical(let record): record.displayName
        case .kubernetes(let record): record.displayName
        case .aws(let record): record.displayName
        case .kv(let record): record.name
        }
    }

    var atRestMode: VaultAtRestMode {
        switch self {
        case .github(let record): record.atRestMode
        case .infisical(let record): record.atRestMode
        case .kubernetes(let record): record.atRestMode
        case .aws(let record): record.atRestMode
        case .kv(let record): record.atRestMode
        }
    }

    /// A source approved with the password. Never exported: a restore would put it back behind
    /// biometry, on a Mac that may have none.
    var isPasswordApproved: Bool { atRestMode == .password }

    var keychainAccount: String {
        switch self {
        case .github(let record): record.keychainAccount
        case .infisical(let record): record.keychainAccount
        case .kubernetes(let record): record.keychainAccount
        case .aws(let record): record.keychainAccount
        case .kv(let record): record.keychainAccount
        }
    }

    /// Whether `other`, a different record of the same kind, answers to a name or uid an agent
    /// would use for this one.
    func collides(with other: BackupRecord) -> Bool {
        func same(_ lhs: String, _ rhs: String) -> Bool { lhs.lowercased() == rhs.lowercased() }
        switch (self, other) {
        case (.github(let mine), .github(let theirs)):
            return theirs.matches(selector: mine.appID) || (mine.alias.map(theirs.matches(selector:)) ?? false)
        case (.infisical(let mine), .infisical(let theirs)):
            return same(mine.displayName, theirs.displayName)
        case (.kubernetes(let mine), .kubernetes(let theirs)):
            return same(mine.alias, theirs.alias)
        case (.aws(let mine), .aws(let theirs)):
            return R2ProfileStore.isNameTaken(mine.alias, excluding: mine.id, in: [theirs])
                || R2ProfileStore.isNameTaken(mine.uid, excluding: mine.id, in: [theirs])
        case (.kv(let mine), .kv(let theirs)):
            return KVSourceStore.isNameTaken(mine.name, excluding: mine.id, in: [theirs])
                || KVSourceStore.isNameTaken(mine.uid, excluding: mine.id, in: [theirs])
        default:
            return false
        }
    }

    /// Refuses a secret blob the code that mints from it could not read.
    func validate(secret: SecretBytes) throws {
        switch self {
        case .github:
            try PrivateKeyPEM.validatePKCS1(secret)
            try VaultKey(pkcs1DER: secret).drop()
        case .infisical:
            try InfisicalCredential.deserialize(secret).wipeSecret()
        case .kubernetes:
            try KubernetesCredential.deserialize(secret).wipeSecret()
        case .aws:
            try R2Credential.deserialize(secret).wipeSecret()
        case .kv:
            _ = try KVCredential.deserialize(secret)
        }
    }
}

/// One source with its secret: the exact bytes of its keychain item (PKCS#1 DER for a GitHub
/// App, the credential JSON blob for every other kind).
struct BackupEntry: Sendable {
    let record: BackupRecord
    let highRisk: Bool
    let secret: SecretBytes
}

/// The decrypted contents of one backup file.
struct BackupContents: Sendable {
    let createdAt: Date
    let entries: [BackupEntry]
    /// Source labels, members limited to the sources in the file.
    let groups: [SourceGroup]

    func wipe() {
        entries.forEach { $0.secret.wipe() }
    }
}

/// The plaintext inside the cipher: `manifest length (4 bytes, big-endian) ‖ manifest JSON ‖
/// secret 1 ‖ secret 2 ‖ …`. The manifest holds no secret, so no secret ever passes through a
/// JSON encoder or a `String` here.
enum BackupArchive {
    private struct Manifest: Codable {
        var createdAt: Date
        var items: [Item]
        var groups: [SourceGroup]
    }

    /// Exactly one record field is set.
    private struct Item: Codable {
        var highRisk: Bool
        var secretLength: Int
        var github: GitHubAppRecord?
        var infisical: InfisicalIdentityRecord?
        var kubernetes: KubernetesClusterRecord?
        var aws: R2ProfileRecord?
        var kv: KVSourceRecord?

        init(_ entry: BackupEntry) {
            highRisk = entry.highRisk
            secretLength = entry.secret.count
            switch entry.record {
            case .github(let record): github = record
            case .infisical(let record): infisical = record
            case .kubernetes(let record): kubernetes = record
            case .aws(let record): aws = record
            case .kv(let record): kv = record
            }
        }

        var record: BackupRecord? {
            let records: [BackupRecord?] = [
                github.map(BackupRecord.github),
                infisical.map(BackupRecord.infisical),
                kubernetes.map(BackupRecord.kubernetes),
                aws.map(BackupRecord.aws),
                kv.map(BackupRecord.kv),
            ]
            let present = records.compactMap { $0 }
            return present.count == 1 ? present[0] : nil
        }
    }

    private static let lengthBytes = 4

    static func encode(_ contents: BackupContents) throws -> SecretBytes {
        let manifest = try JSONEncoder().encode(Manifest(
            createdAt: contents.createdAt,
            items: contents.entries.map(Item.init),
            groups: contents.groups
        ))
        let total = lengthBytes + manifest.count + contents.entries.reduce(0) { $0 + $1.secret.count }
        let out = SecretBytes(count: total)
        out.withUnsafeMutableBytes { buffer in
            var offset = 0
            func append(_ source: UnsafeRawBufferPointer) {
                UnsafeMutableRawBufferPointer(rebasing: buffer[offset..<(offset + source.count)]).copyMemory(from: source)
                offset += source.count
            }
            withUnsafeBytes(of: UInt32(manifest.count).bigEndian) { append($0) }
            manifest.withUnsafeBytes { append($0) }
            for entry in contents.entries {
                entry.secret.withUnsafeBytes { append($0) }
            }
        }
        return out
    }

    /// `damagedContents` for any length that does not add up, a record that does not decode, or
    /// two records sharing an id or a keychain account.
    static func decode(_ plaintext: SecretBytes) throws -> BackupContents {
        try plaintext.withUnsafeBytes { raw in
            guard raw.count >= lengthBytes else { throw BackupError.damagedContents }
            let manifestLength = raw.prefix(lengthBytes).reduce(0) { ($0 << 8) | Int($1) }
            guard manifestLength > 0, manifestLength <= raw.count - lengthBytes else { throw BackupError.damagedContents }
            var offset = lengthBytes + manifestLength
            let manifestData = Data(raw[lengthBytes..<offset])
            guard let manifest = try? JSONDecoder().decode(Manifest.self, from: manifestData) else {
                throw BackupError.damagedContents
            }
            var entries: [BackupEntry] = []
            var ids = Set<UUID>()
            var accounts = Set<String>()
            for item in manifest.items {
                guard let record = item.record,
                      item.secretLength > 0, item.secretLength <= raw.count - offset,
                      ids.insert(record.id).inserted,
                      accounts.insert(record.keychainAccount).inserted
                else { throw BackupError.damagedContents }
                let secret = SecretBytes(copying: UnsafeRawBufferPointer(rebasing: raw[offset..<(offset + item.secretLength)]))
                offset += item.secretLength
                entries.append(BackupEntry(record: record, highRisk: item.highRisk, secret: secret))
            }
            guard offset == raw.count else { throw BackupError.damagedContents }
            return BackupContents(createdAt: manifest.createdAt, entries: entries, groups: manifest.groups)
        }
    }
}

/// Why an export or a restore did not run.
enum BackupError: Error, Equatable, Sendable {
    case nothingToExport
    case noBiometry
    /// Touch ID was refused or cancelled.
    case cancelled
    case notABackup
    case unsupportedVersion(Int)
    /// The recovery key is not this file's, or the file was changed. GCM cannot tell which.
    case wrongKeyOrDamaged
    case damagedContents
}
