import Foundation
import Security

/// One source named in an export or restore. Names only, never a value.
struct BackupItem: Sendable, Equatable, Identifiable {
    let id: UUID
    let kind: BackupSourceKind
    let name: String

    init(_ record: BackupRecord) {
        id = record.id
        kind = record.kind
        name = record.name
    }
}

/// A source the export could not include, so the owner is not left thinking it is in the file.
struct BackupOmission: Sendable, Equatable {
    enum Reason: Sendable, Equatable {
        /// Listed, but its keychain item does not exist.
        case noKey
        /// The stored item cannot be parsed.
        case damaged
        /// A password-approved source: left out by design.
        case passwordApproved
    }

    let item: BackupItem
    let reason: Reason
}

struct BackupExport: Sendable {
    /// The encrypted file, ready to be written.
    let file: Data
    /// Shown once; never stored by the app.
    let recoveryKey: String
    let included: [BackupItem]
    let omitted: [BackupOmission]
}

enum BackupSkipReason: Sendable, Equatable {
    /// Listed here and its keychain item exists.
    case alreadyHere
    /// Another source here answers to the same name or uid.
    case nameTaken
    /// An unlisted keychain item under this account holds something else.
    case otherKeyInKeychain
    /// A keychain item is there but cannot be read or checked. It is left alone.
    case unreadableKey
}

/// What a restore does with one entry of the file.
enum BackupPlan: Sendable, Equatable {
    case add
    /// Listed here, but the keychain item is absent (a Mac set up from another one's files).
    case restoreKey
    /// Not listed, but a keychain item is there: listed again when it holds these exact bytes.
    case relist
    case skip(BackupSkipReason)
}

struct BackupPreviewRow: Sendable, Equatable, Identifiable {
    let item: BackupItem
    let plan: BackupPlan
    var id: UUID { item.id }
}

struct BackupRestoreReport: Sendable {
    struct Skipped: Sendable, Equatable {
        let item: BackupItem
        let reason: BackupSkipReason
    }

    struct Failure: Sendable {
        let item: BackupItem
        let error: any Error
    }

    struct SkippedGroup: Sendable, Equatable {
        enum Reason: Sendable, Equatable {
            /// A label with this id or name is here; it is not changed.
            case alreadyHere
            case overMemberLimit(members: Int, limit: Int)
            /// The label store refused it (a source in it now has another risk level).
            case conflict
        }

        let label: String
        let reason: Reason
    }

    var restored: [BackupItem] = []
    var skipped: [Skipped] = []
    /// The first write that failed. Nothing after it was attempted.
    var failure: Failure?
    var notAttempted: [BackupItem] = []
    var restoredGroups: [String] = []
    var skippedGroups: [SkippedGroup] = []
    /// Labels are written only after every source was.
    var groupsNotAttempted: [String] = []
}

/// An export stopped by a keychain item that exists and cannot be read: no partial file.
struct BackupUnreadableSource: Error, Sendable {
    let item: BackupItem
    let underlying: any Error
}

/// Owner-made encrypted backup and restore of every source. Reachable from Settings only: there
/// is no CLI command, MCP tool or agent-channel op for it.
///
/// An export reads each keychain item with one freshly evaluated Touch ID context. A restore
/// writes through the same `KeyStore` insert an import uses, so every item gets this Mac's ACL,
/// and never replaces or deletes a keychain item that was already there.
@MainActor
struct BackupService {
    let keyStore: any KeyStore
    let vault: Vault
    let identityStore: InfisicalIdentityStore
    let clusterStore: KubernetesClusterStore
    let profileStore: R2ProfileStore
    let kvStore: KVSourceStore
    let groupStore: SourceGroupSettingsStore
    let highRiskIDs: () async -> Set<UUID>
    let markHighRisk: (UUID) async -> Void
    let biometryAvailable: () -> Bool
    /// A fresh biometrics-only context evaluated with this reason; `nil` when refused.
    let confirmWithBiometry: (String) async -> VaultAuthorization?
    /// Called after a restore that added a GitHub App, as after an import.
    let endGitHubGrants: () async -> Void
    var audit: (String) -> Void = BackupAudit.record
    var now: () -> Date = Date.init

    static var exportConfirmationTitle: String {
        String(localized: "Export every source key into an encrypted backup")
    }

    static var restoreConfirmationTitle: String {
        String(localized: "Restore sources from a backup into gate425")
    }

    // MARK: - Export

    /// One Touch ID sheet, then every item is read with that context. Nothing is written
    /// anywhere: the caller saves `file`.
    func export() async throws -> BackupExport {
        guard await localRecords().contains(where: { !$0.isPasswordApproved }) else {
            throw BackupError.nothingToExport
        }
        guard biometryAvailable() else { throw BackupError.noBiometry }
        guard let authorization = await confirmWithBiometry(Self.exportConfirmationTitle) else {
            throw BackupError.cancelled
        }
        defer { authorization.invalidate() }

        // Read the lists after the sheet: they may have changed while it was up.
        let records = await localRecords()
        let marks = await highRiskIDs()
        var entries: [BackupEntry] = []
        var omitted: [BackupOmission] = []
        defer { entries.forEach { $0.secret.wipe() } }
        for record in records {
            // A password source is never read for a backup and never stops the export of the rest.
            if record.isPasswordApproved {
                omitted.append(BackupOmission(item: BackupItem(record), reason: .passwordApproved))
                continue
            }
            let secret: SecretBytes
            do {
                secret = try keyStore.load(account: record.keychainAccount, authorization: authorization)
            } catch VaultError.notConfigured {
                omitted.append(BackupOmission(item: BackupItem(record), reason: .noKey))
                continue
            } catch {
                throw BackupUnreadableSource(item: BackupItem(record), underlying: error)
            }
            do {
                try record.validate(secret: secret)
                entries.append(BackupEntry(record: record, highRisk: marks.contains(record.id), secret: secret))
            } catch {
                secret.wipe()
                omitted.append(BackupOmission(item: BackupItem(record), reason: .damaged))
            }
        }
        guard !entries.isEmpty else { throw BackupError.nothingToExport }

        let exported = Set(entries.map(\.record.id))
        let groups: [SourceGroup] = groupStore.groups.compactMap { group in
            var group = group
            group.sourceIDs.formIntersection(exported)
            return group.sourceIDs.isEmpty ? nil : group
        }
        let recoveryKey = try RecoveryKey.generate()
        defer { recoveryKey.bytes.wipe() }
        let plaintext = try BackupArchive.encode(BackupContents(createdAt: now(), entries: entries, groups: groups))
        defer { plaintext.wipe() }
        let file = try BackupCrypto.seal(plaintext, with: recoveryKey)
        let included = entries.map { BackupItem($0.record) }
        audit(BackupAudit.exportLine(included: included, omitted: omitted.map(\.item)))
        return BackupExport(file: file, recoveryKey: recoveryKey.text, included: included, omitted: omitted)
    }

    // MARK: - Restore

    /// Decrypts and checks every entry. Writes nothing and needs no Touch ID; the caller wipes
    /// the contents. Throws `RecoveryKey.ParseError` or `BackupError`.
    func open(file: Data, recoveryKey text: String) throws -> BackupContents {
        let recoveryKey = try RecoveryKey.parse(text)
        defer { recoveryKey.bytes.wipe() }
        let plaintext = try BackupCrypto.open(file, with: recoveryKey)
        defer { plaintext.wipe() }
        let contents = try BackupArchive.decode(plaintext)
        do {
            for entry in contents.entries {
                try entry.record.validate(secret: entry.secret)
            }
        } catch {
            contents.wipe()
            throw BackupError.damagedContents
        }
        return contents
    }

    /// What `restore` would do now. Reads keychain attributes only.
    func preview(_ contents: BackupContents) async -> [BackupPreviewRow] {
        let local = await localRecords()
        return contents.entries.map {
            BackupPreviewRow(item: BackupItem($0.record), plan: plan(for: $0, in: contents, local: local))
        }
    }

    /// One Touch ID, then entry by entry. Throws only before the first write (`noBiometry`,
    /// `cancelled`); afterwards the report says what was and was not restored.
    func restore(_ contents: BackupContents) async throws -> BackupRestoreReport {
        guard biometryAvailable() else { throw BackupError.noBiometry }
        guard let authorization = await confirmWithBiometry(Self.restoreConfirmationTitle) else {
            throw BackupError.cancelled
        }
        defer { authorization.invalidate() }

        let local = await localRecords()
        var report = BackupRestoreReport()
        for (index, entry) in contents.entries.enumerated() {
            let item = BackupItem(entry.record)
            let plan = plan(for: entry, in: contents, local: local)
            if case .skip(let reason) = plan {
                report.skipped.append(.init(item: item, reason: reason))
                continue
            }
            do {
                if let reason = try await write(entry, plan: plan, authorization: authorization) {
                    report.skipped.append(.init(item: item, reason: reason))
                } else {
                    report.restored.append(item)
                }
            } catch {
                report.failure = .init(item: item, error: error)
                report.notAttempted = contents.entries.dropFirst(index + 1).map { BackupItem($0.record) }
                break
            }
        }
        if report.failure == nil {
            await restoreGroups(contents.groups, into: &report)
        } else {
            report.groupsNotAttempted = contents.groups.map(\.label)
        }
        if report.restored.contains(where: { $0.kind == .github }) {
            await endGitHubGrants()
        }
        audit(BackupAudit.restoreLine(report))
        return report
    }

    // MARK: - Private

    private func localRecords() async -> [BackupRecord] {
        var records = await vault.apps().map(BackupRecord.github)
        records += identityStore.identities().map(BackupRecord.infisical)
        records += clusterStore.clusters().map(BackupRecord.kubernetes)
        records += profileStore.profiles().map(BackupRecord.aws)
        records += kvStore.sources().map(BackupRecord.kv)
        return records
    }

    private func plan(for entry: BackupEntry, in contents: BackupContents, local: [BackupRecord]) -> BackupPlan {
        let record = entry.record
        let sameKind = local.filter { $0.kind == record.kind }
        // A local source that is itself in the file under the same name is not a clash: the Mac
        // the file came from held both.
        let others = sameKind.filter { other in
            other.id != record.id
                && !contents.entries.contains { $0.record.id == other.id && $0.record.name == other.name }
        }
        let clashes = others.contains { record.collides(with: $0) }
        do {
            if let mine = sameKind.first(where: { $0.id == record.id }) {
                if try keyStore.exists(account: mine.keychainAccount) { return .skip(.alreadyHere) }
                return clashes ? .skip(.nameTaken) : .restoreKey
            }
            if clashes { return .skip(.nameTaken) }
            // The vault picks a free account for a GitHub App key.
            if record.kind == .github { return .add }
            return try keyStore.exists(account: record.keychainAccount) ? .relist : .add
        } catch {
            return .skip(.unreadableKey)
        }
    }

    /// `nil` when restored, else why it was left out.
    private func write(
        _ entry: BackupEntry,
        plan: BackupPlan,
        authorization: VaultAuthorization
    ) async throws -> BackupSkipReason? {
        let account = entry.record.keychainAccount
        if plan == .relist {
            let existing: SecretBytes
            do {
                existing = try keyStore.load(account: account, authorization: authorization)
            } catch {
                return .unreadableKey
            }
            defer { existing.wipe() }
            guard existing.hasSameBytes(as: entry.secret) else { return .otherKeyInKeychain }
        }
        // Marked before the source can be listed, so it is never usable unmarked.
        if entry.highRisk { await markHighRisk(entry.record.id) }

        if case .github(let app) = entry.record {
            try await vault.restoreApp(app, pkcs1DER: entry.secret, authorization: authorization)
            return nil
        }
        if plan != .relist {
            // An insert: an item that appeared meanwhile makes it fail and stays as it is.
            try keyStore.store(pkcs1DER: entry.secret, account: account, authorization: nil)
            do {
                let readBack = try keyStore.load(account: account, authorization: authorization)
                defer { readBack.wipe() }
                guard readBack.hasSameBytes(as: entry.secret) else { throw VaultError.keychain(errSecInternalError) }
            } catch {
                // The item inserted just above, nothing older.
                try? keyStore.delete(account: account)
                throw error
            }
        }
        // A restored item is behind biometry, whatever the file's record says.
        switch entry.record {
        case .github: break
        case .infisical(var record):
            record.atRestMode = .biometric
            identityStore.upsert(record)
        case .kubernetes(var record):
            record.atRestMode = .biometric
            clusterStore.upsert(record)
        case .aws(var record):
            record.atRestMode = .biometric
            profileStore.upsert(record)
        case .kv(var record):
            record.atRestMode = .biometric
            kvStore.upsert(record)
        }
        return nil
    }

    private func restoreGroups(_ groups: [SourceGroup], into report: inout BackupRestoreReport) async {
        guard !groups.isEmpty else { return }
        let present = Set(await localRecords().map(\.id))
        var current = groupStore.groups
        for group in groups {
            var group = group
            group.sourceIDs.formIntersection(present)
            if current.contains(where: { $0.id == group.id || $0.label.lowercased() == group.label.lowercased() }) {
                report.skippedGroups.append(.init(label: group.label, reason: .alreadyHere))
                continue
            }
            if group.sourceIDs.isEmpty { continue }
            let limit = groupStore.memberLimit
            if group.sourceIDs.count > limit {
                report.skippedGroups.append(.init(
                    label: group.label, reason: .overMemberLimit(members: group.sourceIDs.count, limit: limit)
                ))
                continue
            }
            if groupStore.save(current + [group]) {
                current.append(group)
                report.restoredGroups.append(group.label)
            } else {
                report.skippedGroups.append(.init(label: group.label, reason: .conflict))
            }
        }
    }
}
