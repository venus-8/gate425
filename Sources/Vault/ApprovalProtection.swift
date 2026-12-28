import Foundation

/// The password-approval rules (D13), once, for every secret type: what this Mac offers now and
/// whether the owner allows the password. A value, so a caller reads the Mac once and decides.
///
/// A new secret type gets the rules without restating them:
/// 1. its record stores a `VaultAtRestMode` (`ProtectedRecord`; absent in stored JSON = biometric)
///    and its secret source writes with `KeyStore.write(_:account:protection:authorization:)`;
/// 2. its Settings actions confirm through `SettingsConfirmation`;
/// 3. its grant request carries `factor(for: [record.atRestMode])`, and the issue reads the item
///    only when `opens(record.atRestMode, with: authorization.factor)`;
/// 4. its backup record reports the mode (`BackupRecord.atRestMode`), which keeps password items
///    out of backups.
struct ApprovalProtection: Sendable, Equatable {
    let biometry: Bool
    /// The "Allow password approval" switch.
    let passwordApproval: Bool

    static let system: @Sendable () -> ApprovalProtection = {
        ApprovalProtection(biometry: Biometry.system(), passwordApproval: PasswordApprovalSetting.load())
    }

    /// The mode a new item is stored with: biometric wherever biometry is available, else
    /// `password` with the switch on. Without both it is refused.
    func newItemMode() throws -> VaultAtRestMode {
        if biometry { return .biometric }
        // Without enrolled biometry only the owner's explicit switch allows the weaker ACL.
        guard passwordApproval else { throw VaultError.noBiometry }
        return .password
    }

    /// The confirmation asked for when the items of `modes` could serve a request. `password` only
    /// without biometry and with the switch on. `nil`: the switch is off and only password items
    /// could serve, so nothing can approve it.
    func factor(for modes: [VaultAtRestMode]) -> VaultAtRestMode? {
        let passwordCount = modes.filter { $0 == .password }.count
        guard passwordCount > 0 else { return .biometric }
        if biometry { return passwordCount == modes.count && !passwordApproval ? nil : .biometric }
        return passwordApproval ? .password : nil
    }

    /// Whether a confirmation of `factor` may read an item stored with `mode`: a password one reads
    /// only password items, and nothing reads those while the switch is off. A password one stops
    /// counting once biometry is there, even when it was asked for before (D13).
    func opens(_ mode: VaultAtRestMode, with factor: VaultAtRestMode) -> Bool {
        switch mode {
        case .biometric: factor == .biometric
        case .password: passwordApproval && (factor == .biometric || !biometry)
        }
    }

    /// Whether the text around an item of `mode` (`nil`: a new one) says "password".
    func asksPassword(for mode: VaultAtRestMode? = nil) -> Bool {
        !biometry && (mode.map { $0 == .password } ?? passwordApproval)
    }
}

/// A source record with its own keychain item and the mode that item was added with. The record
/// lives in UserDefaults; the proof is the item's ACL.
protocol ProtectedRecord: Sendable {
    var keychainAccount: String { get }
    var atRestMode: VaultAtRestMode { get }
}

/// The confirmation a Settings action (import, replace, rename, reveal, check, edit) asks for.
@MainActor
struct SettingsConfirmation {
    let protection: ApprovalProtection
    /// The Touch ID sheet and the password sheet; `nil` when cancelled or failed.
    let confirmWithBiometry: () async -> VaultAuthorization?
    let confirmWithPassword: () async -> VaultAuthorization?

    /// Before reading or rewriting an item stored with `mode`. Throws `noBiometry` when nothing
    /// can approve it, `cancelled` when the owner refused.
    func forItem(_ mode: VaultAtRestMode) async throws -> VaultAuthorization {
        guard let factor = protection.factor(for: [mode]), factor == .password || protection.biometry else {
            throw VaultError.noBiometry
        }
        return try await ask(factor)
    }

    /// Before an import. A new item gets this Mac's mode; a replace keeps the mode of the item it
    /// rewrites, so a biometric record never becomes a password one.
    func forImport(
        replacing previous: VaultAtRestMode?
    ) async throws -> (mode: VaultAtRestMode, authorization: VaultAuthorization) {
        if let previous { return (previous, try await forItem(previous)) }
        let mode = try protection.newItemMode()
        return (mode, try await ask(mode))
    }

    private func ask(_ factor: VaultAtRestMode) async throws -> VaultAuthorization {
        let confirm = factor == .password ? confirmWithPassword : confirmWithBiometry
        guard let authorization = await confirm() else { throw VaultError.cancelled }
        return authorization
    }

    /// Writes a new record's item. A password one is read back with the confirmation that will
    /// open it and removed again when that fails, so a failure stores nothing.
    func storeNew(
        _ mode: VaultAtRestMode,
        store: () throws -> Void,
        readBack: () throws -> Void,
        remove: () throws -> Void
    ) throws {
        try store()
        guard mode == .password else { return }
        do {
            try readBack()
        } catch {
            try? remove()
            throw error
        }
    }
}
