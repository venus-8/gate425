import Foundation
import LocalAuthentication
import Security

/// The owner's confirmation (biometry, or the password on a Mac without it) as an evaluated `LAContext`, handed to the vault by the
/// code that obtained it (the `Authorizer`). The vault never evaluates a policy itself
/// consumes the authorization: every vault call that takes one invalidates it on return, so an
/// evaluated context cannot open the key a second time.
///
/// `@unchecked Sendable`: `LAContext` is not `Sendable`; the context is read by one keychain
/// call at a time and `invalidate()` is thread-safe.
final class VaultAuthorization: @unchecked Sendable {
    let context: LAContext
    /// The policy the context was evaluated with. A `password` confirmation opens only
    /// `password` Apps.
    let factor: VaultAtRestMode
    private let lock = NSLock()
    private var invalidated = false

    init(context: LAContext, factor: VaultAtRestMode = .biometric) {
        self.context = context
        self.factor = factor
    }

    var isInvalidated: Bool {
        lock.withLock { invalidated }
    }

    func invalidate() {
        lock.withLock { invalidated = true }
        context.invalidate()
    }
}

/// Whether this Mac can evaluate biometrics right now.
typealias BiometryProbe = @Sendable () -> Bool

enum Biometry {
    /// `canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics)` on a fresh context: `false`
    /// with no sensor, no enrolled finger, or biometry locked out.
    static let system: BiometryProbe = {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }
}

/// The GitHub App keys, one per App in the list: import, load into memory with an
/// authorization, sign app JWTs per App, drop.
///
/// No method returns, exports or logs a key or its bytes; `appJWT(for:)` returns only a signed
/// JWT, and the key metadata it keeps is public (size, public-key fingerprint). No CLI or wire op
/// reaches an import. The one export is the owner-made encrypted backup (`BackupService`), which
/// reads the keychain items itself; `restoreApp` is its way back.
///
/// Each App has its own keychain item behind Touch ID, or behind the password for a `password`
/// App (`store`). One confirmation context loads every App it may open (one sheet, not one per
/// App). "Configured" means a record whose item exists.
actor Vault: AppJWTSource {
    private let store: any KeyStore
    private let configStore: VaultConfigStore
    private let biometryAvailable: BiometryProbe
    private let passwordApproval: @Sendable () -> Bool
    private let clock: @Sendable () -> Date
    /// The keys in memory, by App record id.
    private var keys: [GitHubAppRecord.ID: VaultKey] = [:]
    /// The keychain account of each key in memory that the keychain opened to a `password`
    /// confirmation: the only keys a password-approved grant signs with. The proof is the item's
    /// ACL, not the record's mode, which lives in UserDefaults.
    private var passwordOpened: [GitHubAppRecord.ID: String] = [:]

    init(
        store: any KeyStore = KeychainKeyStore(),
        configStore: VaultConfigStore = VaultConfigStore(),
        biometryAvailable: @escaping BiometryProbe = Biometry.system,
        passwordApproval: @escaping @Sendable () -> Bool = { PasswordApprovalSetting.load() },
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        // Once, before anything reads the list: the single App of before becomes App #1.
        configStore.migrateLegacyIfNeeded()
        self.store = store
        self.configStore = configStore
        self.biometryAvailable = biometryAvailable
        self.passwordApproval = passwordApproval
        self.clock = clock
    }

    // MARK: - App list

    /// Every App in list order (the order owner → App resolution tries them), configured or not.
    func apps() -> [GitHubAppRecord] {
        configStore.apps()
    }

    /// Sets or clears an App's alias (`VaultConfig.normalizedAlias`). Touches no key.
    @discardableResult
    func renameApp(id: GitHubAppRecord.ID, alias: String?) throws -> GitHubAppRecord {
        let alias = try VaultConfig.normalizedAlias(alias)
        var list = configStore.apps()
        guard let index = list.firstIndex(where: { $0.id == id }) else { throw GitHubAppListError.unknownApp }
        let previous = list[index]
        try Self.checkAppSelectors(appID: previous.appID, alias: alias, previous: previous, apps: list)
        list[index].alias = alias
        configStore.saveApps(list)
        return list[index]
    }

    /// Deletes the App's keychain item, drops its key from memory and removes its record. The item
    /// goes first: a failed delete keeps the record, so no item is left without one. The caller
    /// ends the grants (one may have resolved its owner to this App).
    @discardableResult
    func removeApp(id: GitHubAppRecord.ID) throws -> GitHubAppRecord {
        guard let app = configStore.apps().first(where: { $0.id == id }) else { throw GitHubAppListError.unknownApp }
        try deleteItem(of: app)
        keys.removeValue(forKey: id)?.drop()
        passwordOpened[id] = nil
        configStore.saveApps(configStore.apps().filter { $0.id != id })
        return app
    }

    // MARK: - Import

    /// The checks an import would refuse on, run before the owner is asked to confirm: App ID and
    /// alias, and the target (`importKey`). Reads no key and stores nothing; the import repeats
    /// every check.
    func checkImportTarget(appID: String, alias: String?, replacing: GitHubAppRecord.ID?) throws {
        let config = try VaultConfig(appID: appID, alias: alias)
        let target = try importTarget(config: config, replacing: replacing)
        try refuseProtectionDowngrade(of: target.previous, to: try importMode())
    }

    /// Imports a PEM (PKCS#1 or PKCS#8 RSA) for one App, stored behind Touch ID; on a Mac without
    /// biometry with password approval on, behind the password (`password` record). A biometric
    /// App is never replaced by a password one (`noBiometry`).
    ///
    /// Target: `replacing` names an App whose key this replaces (its App ID may change, not to
    /// another App's); without it an App with this App ID gets the new key (a rotation), else a new
    /// App is appended. The caller has already confirmed the import through the `Authorizer` and
    /// passes that authorization; it is used to read the stored item back (proving the owner's
    /// current biometry opens it) and is invalidated on return. `pem` is zeroed on return, success
    /// or not; so is every intermediate buffer. Order: biometry check, App ID/alias and target
    /// check, parse and validate the key (nothing stored yet), drop every loaded key, store, read
    /// back, delete the replaced item, save the record. A failed read-back deletes the item just
    /// written.
    @discardableResult
    func importKey(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID? = nil,
        authorization: VaultAuthorization
    ) throws -> GitHubAppRecord {
        defer {
            pem.wipe()
            authorization.invalidate()
        }
        let mode = try importMode()
        guard authorization.factor == .biometric || mode == .password else { throw VaultError.authorizationRequired }
        let config = try VaultConfig(appID: appID, alias: alias)
        let target = try importTarget(config: config, replacing: replacing)
        try refuseProtectionDowngrade(of: target.previous, to: mode)

        let der = try PrivateKeyPEM.pkcs1DER(fromPEM: pem)
        defer { der.wipe() }
        pem.wipe()
        let metadata = try Self.metadata(of: der)

        dropAll()
        // Never overwrite the active item before verifying its replacement. A rotation
        // gets a fresh account and ACL while preserving the record id and list position.
        let account = GitHubAppRecord.keychainAccount(for: target.previous == nil ? target.id : UUID())
        try store.store(pkcs1DER: der, account: account, protection: mode)
        do {
            let readBack = try store.load(account: account, authorization: authorization)
            defer { readBack.wipe() }
            guard readBack.hasSameBytes(as: der) else { throw VaultError.keychain(errSecInternalError) }
            if let previous = target.previous { try deleteItem(of: previous) }
        } catch {
            try? store.delete(account: account)
            throw error
        }
        let record = GitHubAppRecord(
            id: target.id, appID: config.appID, alias: config.alias, atRestMode: mode, keychainAccount: account,
            keyFingerprintSHA256: metadata.fingerprint, keyBits: metadata.bits, keyImportedAt: clock()
        )
        configStore.upsert(record)
        return record
    }

    // MARK: - Restore

    /// Puts one App of an owner-made backup back under its record id, stored behind Touch ID like
    /// an import. Only for an App that is not listed, or is listed without its keychain item: an
    /// existing item is never replaced or deleted. `authorization` reads the new item back and is
    /// left valid for the caller's next entry.
    func restoreApp(_ backup: GitHubAppRecord, pkcs1DER der: SecretBytes, authorization: VaultAuthorization) throws {
        guard biometryAvailable() else { throw VaultError.noBiometry }
        let list = configStore.apps()
        if let listed = list.first(where: { $0.id == backup.id }), try store.exists(account: listed.keychainAccount) {
            throw GitHubAppListError.duplicateAppID
        }
        let clashes = list.contains { app in
            app.id != backup.id
                && (app.matches(selector: backup.appID) || (backup.alias.map(app.matches(selector:)) ?? false))
        }
        guard !clashes else { throw GitHubAppListError.ambiguousSelector }
        try PrivateKeyPEM.validatePKCS1(der)
        let metadata = try Self.metadata(of: der)

        var account = GitHubAppRecord.keychainAccount(for: backup.id)
        if try store.exists(account: account) { account = GitHubAppRecord.keychainAccount(for: UUID()) }
        try store.store(pkcs1DER: der, account: account, authorization: nil)
        do {
            let readBack = try store.load(account: account, authorization: authorization)
            defer { readBack.wipe() }
            guard readBack.hasSameBytes(as: der) else { throw VaultError.keychain(errSecInternalError) }
        } catch {
            try? store.delete(account: account)
            throw error
        }
        configStore.upsert(GitHubAppRecord(
            id: backup.id, appID: backup.appID, alias: backup.alias, atRestMode: .biometric,
            keychainAccount: account, keyFingerprintSHA256: metadata.fingerprint, keyBits: metadata.bits,
            keyImportedAt: backup.keyImportedAt
        ))
    }

    // MARK: - Unlock

    /// Which confirmation a GitHub grant for `appID` (`nil`: any App) asks for. `password` only on
    /// a Mac without biometry, with the setting on, when a `password` App can serve the request.
    /// `nil`: the setting is off and the App is a `password` one, so nothing can approve it.
    func approvalFactor(appID: String?) -> VaultAtRestMode? {
        let candidates = configuredApps().filter { appID == nil || $0.appID == appID }
        return protection.factor(for: candidates.map(\.atRestMode))
    }

    private var protection: ApprovalProtection {
        ApprovalProtection(biometry: biometryAvailable(), passwordApproval: passwordApproval())
    }

    /// Loads every configured App's key the authorization may open (the Broker calls this
    /// after the `Authorizer` verified a grant): one sheet, then each App's item is read with the
    /// same evaluated context, no further sheet. A `password` confirmation reads only `password`
    /// Apps; a biometric one reads those too while the setting is on. All or nothing. Replaces keys
    /// already loaded. The authorization is invalidated on return; each DER read from the keychain
    /// is zeroed once its `SecKey` exists.
    func load(authorization: VaultAuthorization) throws {
        defer { authorization.invalidate() }
        let configured = configuredApps()
        guard !configured.isEmpty else { throw VaultError.notConfigured }
        let openable = openableApps(configured, by: authorization.factor)
        guard !openable.isEmpty else { throw VaultError.authorizationRequired }
        var loaded: [GitHubAppRecord.ID: VaultKey] = [:]
        do {
            for app in openable {
                let der = try store.load(account: app.keychainAccount, authorization: authorization)
                defer { der.wipe() }
                loaded[app.id] = try VaultKey(pkcs1DER: der)
            }
        } catch {
            loaded.values.forEach { $0.drop() }
            throw error
        }
        install(loaded)
        for app in openable {
            if authorization.factor == .password {
                passwordOpened[app.id] = app.keychainAccount
            } else if passwordOpened[app.id] != app.keychainAccount {
                passwordOpened[app.id] = nil
            }
        }
    }

    /// Releases every in-memory `SecKey` (the last grant ended, or the owner ended all).
    func drop() {
        dropAll()
    }

    /// Every App a biometric confirmation opens is in memory (and there is at least one). The
    /// Broker skips a biometric unlock when this holds and asks for one when it does not.
    var isKeyLoaded: Bool {
        let configured = openableApps(configuredApps(), by: .biometric)
        return !configured.isEmpty && configured.allSatisfy { keys[$0.id]?.isLoaded == true }
    }

    /// At least one App has a record and a stored item. Reads no key bytes and shows no UI.
    func isConfigured() -> Bool {
        !configuredApps().isEmpty
    }

    // MARK: - AppJWTSource

    /// The record ids a biometric grant may use, in list order: the configured Apps, `password`
    /// ones only while the setting is on.
    func appsInOrder() -> [GitHubAppRecord.ID] {
        openableApps(configuredApps(), by: .biometric).map(\.id)
    }

    /// The record ids a password-approved grant may use (`PasswordAppJWTSource`).
    func passwordAppsInOrder() -> [GitHubAppRecord.ID] {
        configuredApps().filter { passwordOpened[$0.id] == $0.keychainAccount }.map(\.id)
    }

    /// `appJWT(for:)` for a password-approved grant: `keyNotLoaded` for a key the keychain did not
    /// open to a password.
    func passwordAppJWT(for app: GitHubAppRecord.ID) throws -> String {
        guard passwordAppsInOrder().contains(app) else { throw VaultError.keyNotLoaded }
        return try appJWT(for: app)
    }

    /// A fresh RS256 app JWT signed with `app`'s key, `iss` its App ID. `notConfigured` for an App
    /// not in the list; `keyNotLoaded` before its unlock or after `drop()`.
    func appJWT(for app: GitHubAppRecord.ID) throws -> String {
        let (record, key) = try loadedApp(for: app)
        return try AppJWTSigner(appID: record.appID, clock: clock).sign(with: key)
    }

    /// The JWT and its actual signing-key fingerprint are captured in the same actor turn.
    func checkJWT(for app: GitHubAppRecord.ID) throws -> (jwt: String, signingKey: GitHubAppSigningKey) {
        let (record, key) = try loadedApp(for: app)
        let fingerprint = try key.publicKeyFingerprintSHA256()
        let jwt = try AppJWTSigner(appID: record.appID, clock: clock).sign(with: key)
        return (jwt, GitHubAppSigningKey(app: record, fingerprint: fingerprint))
    }

    // MARK: - Private

    private func loadedApp(for app: GitHubAppRecord.ID) throws -> (GitHubAppRecord, VaultKey) {
        guard let record = configStore.apps().first(where: { $0.id == app }) else { throw VaultError.notConfigured }
        guard let key = keys[app], key.isLoaded else { throw VaultError.keyNotLoaded }
        return (record, key)
    }

    /// Records whose keychain item exists, in list order. Reads attributes only, no key bytes.
    private func configuredApps() -> [GitHubAppRecord] {
        configStore.apps().filter { app in
            (try? store.exists(account: app.keychainAccount)) ?? false
        }
    }

    private func deleteItem(of app: GitHubAppRecord) throws {
        try store.delete(account: app.keychainAccount)
    }

    private func dropAll() {
        keys.values.forEach { $0.drop() }
        keys.removeAll()
        passwordOpened.removeAll()
    }

    private func openableApps(_ apps: [GitHubAppRecord], by factor: VaultAtRestMode) -> [GitHubAppRecord] {
        let protection = self.protection
        return apps.filter { protection.opens($0.atRestMode, with: factor) }
    }

    private func importMode() throws -> VaultAtRestMode {
        try protection.newItemMode()
    }

    private func refuseProtectionDowngrade(of previous: GitHubAppRecord?, to mode: VaultAtRestMode) throws {
        guard mode == .password, let previous, previous.atRestMode == .biometric,
              try store.exists(account: previous.keychainAccount)
        else { return }
        throw VaultError.noBiometry
    }

    /// Puts freshly loaded keys in place (replacing those of the same Apps) and fills the size and
    /// fingerprint of any App that has none yet (a key migrated from).
    private func install(_ loaded: [GitHubAppRecord.ID: VaultKey]) {
        for (id, key) in loaded {
            keys[id]?.drop()
            keys[id] = key
        }
        var list = configStore.apps()
        var changed = false
        for index in list.indices where list[index].keyFingerprintSHA256 == nil || list[index].keyBits == nil {
            guard let key = loaded[list[index].id], let fingerprint = try? key.publicKeyFingerprintSHA256() else { continue }
            list[index].keyFingerprintSHA256 = fingerprint
            list[index].keyBits = key.bits
            changed = true
        }
        if changed { configStore.saveApps(list) }
    }

    /// The record id and the record an import writes to (see `importKey`).
    private func importTarget(
        config: VaultConfig,
        replacing: GitHubAppRecord.ID?
    ) throws -> (id: GitHubAppRecord.ID, previous: GitHubAppRecord?) {
        let list = configStore.apps()
        let previous: GitHubAppRecord?
        if let replacing {
            guard let existing = list.first(where: { $0.id == replacing }) else { throw GitHubAppListError.unknownApp }
            guard !list.contains(where: { $0.appID == config.appID && $0.id != replacing }) else {
                throw GitHubAppListError.duplicateAppID
            }
            previous = existing
        } else {
            previous = list.first(where: { $0.appID == config.appID })
        }
        try Self.checkAppSelectors(appID: config.appID, alias: config.alias, previous: previous, apps: list)
        return (previous?.id ?? UUID(), previous)
    }

    /// Validate newly introduced selectors. Existing conflicts remain visible and repairable.
    private static func checkAppSelectors(
        appID: String, alias: String?, previous: GitHubAppRecord?, apps: [GitHubAppRecord]
    ) throws {
        let introduced = [appID, alias].compactMap { $0 }.filter { previous?.matches(selector: $0) != true }
        for app in apps where app.id != previous?.id {
            if introduced.contains(where: app.matches(selector:)) {
                throw GitHubAppListError.ambiguousSelector
            }
        }
    }

    /// Validates the DER as a usable key and reads its public metadata; the probe key is dropped.
    private static func metadata(of der: SecretBytes) throws -> (fingerprint: String, bits: Int) {
        let probe = try VaultKey(pkcs1DER: der)
        defer { probe.drop() }
        return (try probe.publicKeyFingerprintSHA256(), probe.bits)
    }
}

/// What a password-approved grant mints with: only the Apps whose keys the keychain opened to a
/// password, never a biometric key another grant left in memory.
struct PasswordAppJWTSource: AppJWTSource {
    let vault: Vault

    func appsInOrder() async -> [GitHubAppRecord.ID] {
        await vault.passwordAppsInOrder()
    }

    func appJWT(for app: GitHubAppRecord.ID) async throws -> String {
        try await vault.passwordAppJWT(for: app)
    }
}
