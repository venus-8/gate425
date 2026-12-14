import Foundation
import LocalAuthentication
import Security

/// The owner's biometric confirmation as an evaluated `LAContext`, handed to the vault by the
/// code that obtained it (the `Authorizer`). The vault never evaluates a policy itself
/// consumes the authorization: every vault call that takes one invalidates it on return, so an
/// evaluated context cannot open the key a second time.
///
/// `@unchecked Sendable`: `LAContext` is not `Sendable`; the context is read by one keychain
/// call at a time and `invalidate()` is thread-safe.
final class VaultAuthorization: @unchecked Sendable {
    let context: LAContext
    private let lock = NSLock()
    private var invalidated = false

    init(context: LAContext) {
        self.context = context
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
/// reaches an import.
///
/// Each App has its own keychain item, in the at-rest mode chosen at its import: biometric
/// (`store`, Touch ID ACL) or phone-sealed (`sealedStore` holds AES-GCM(K, DER); K is released by
/// the paired iPhone). An unlock opens every App of its own kind and never reaches an
/// item of the other kind: one Touch ID context loads every biometric App (one sheet, not one per
/// App), one K loads the phone-sealed App. "Configured" means a record whose item exists.
actor Vault: AppJWTSource {
    private let store: any KeyStore
    private let sealedStore: any SealedKeyStore
    private let configStore: VaultConfigStore
    private let biometryAvailable: BiometryProbe
    private let clock: @Sendable () -> Date
    /// The keys in memory, by App record id.
    private var keys: [GitHubAppRecord.ID: VaultKey] = [:]

    init(
        store: any KeyStore = KeychainKeyStore(),
        sealedStore: any SealedKeyStore = KeychainSealedKeyStore(),
        configStore: VaultConfigStore = VaultConfigStore(),
        biometryAvailable: @escaping BiometryProbe = Biometry.system,
        clock: @escaping @Sendable () -> Date = { Date() }
    ) {
        // Once, before anything reads the list: the single App of before becomes App #1.
        configStore.migrateLegacyIfNeeded()
        self.store = store
        self.sealedStore = sealedStore
        self.configStore = configStore
        self.biometryAvailable = biometryAvailable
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
    /// ends the grants (one may have resolved its owner to this App) and, for a phone-sealed App,
    /// the phone's records of K.
    @discardableResult
    func removeApp(id: GitHubAppRecord.ID) throws -> GitHubAppRecord {
        guard let app = configStore.apps().first(where: { $0.id == id }) else { throw GitHubAppListError.unknownApp }
        try deleteItem(of: app)
        keys.removeValue(forKey: id)?.drop()
        configStore.saveApps(configStore.apps().filter { $0.id != id })
        return app
    }

    /// Whether any App in the list is phone-sealed (its K's records on the phone are still needed).
    var hasPhoneSealedApp: Bool {
        configStore.apps().contains { $0.atRestMode == .phoneSealed }
    }

    // MARK: - Import

    /// The checks an import of `mode` would refuse on, run before the owner is asked to confirm:
    /// App ID and alias, the target (`importKey`), and the one-seal rule for a phone-sealed one.
    /// Reads no key and stores nothing; the import repeats every check.
    func checkImportTarget(appID: String, alias: String?, replacing: GitHubAppRecord.ID?, mode: VaultAtRestMode) throws {
        let config = try VaultConfig(appID: appID, alias: alias)
        let target = try importTarget(config: config, replacing: replacing)
        if mode == .phoneSealed {
            try checkOneSeal(target: target.id)
        }
    }

    /// Imports a PEM (PKCS#1 or PKCS#8 RSA) for one App, stored behind Touch ID.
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
        // Alpha rule: without enrolled biometry the item would have no ACL worth the name.
        guard biometryAvailable() else { throw VaultError.noBiometry }
        let config = try VaultConfig(appID: appID, alias: alias)
        let target = try importTarget(config: config, replacing: replacing)

        let der = try PrivateKeyPEM.pkcs1DER(fromPEM: pem)
        defer { der.wipe() }
        pem.wipe()
        let metadata = try Self.metadata(of: der)

        dropAll()
        // Never overwrite the active item before verifying its replacement. A rotation
        // gets a fresh account and ACL while preserving the record id and list position.
        let account = GitHubAppRecord.keychainAccount(for: target.previous == nil ? target.id : UUID(), mode: .biometric)
        try store.store(pkcs1DER: der, account: account, authorization: nil)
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
            id: target.id, appID: config.appID, alias: config.alias, atRestMode: .biometric, keychainAccount: account,
            keyFingerprintSHA256: metadata.fingerprint, keyBits: metadata.bits, keyImportedAt: clock()
        )
        configStore.upsert(record)
        return record
    }

    /// Step 1 of a phone-sealed import (a Mac without biometry). The caller has already confirmed
    /// the import with the owner on the phone. Validates App ID / alias, the target (as
    /// `importKey`) and the key fully, generates K, seals the PKCS#1 DER under K, and stores
    /// nothing. `pem` and the DER are zeroed on return, success or not. The caller enrolls `key`
    /// with the phone, then calls `commitPhoneSealedImport`, or `discard()`s the result.
    ///
    /// At most one App is phone-sealed (`GitHubAppListError.phoneSealedAppExists`): the phone holds
    /// one K for this Mac.
    func preparePhoneSealedImport(
        pem: SecretBytes,
        appID: String,
        alias: String?,
        replacing: GitHubAppRecord.ID? = nil
    ) throws -> PhoneSealedImport {
        defer { pem.wipe() }
        let config = try VaultConfig(appID: appID, alias: alias)
        let target = try importTarget(config: config, replacing: replacing)
        try checkOneSeal(target: target.id)
        let der = try PrivateKeyPEM.pkcs1DER(fromPEM: pem)
        defer { der.wipe() }
        pem.wipe()
        let metadata = try Self.metadata(of: der)
        let record = GitHubAppRecord(
            id: target.id, appID: config.appID, alias: config.alias, atRestMode: .phoneSealed,
            keychainAccount: GitHubAppRecord.keychainAccount(for: target.id, mode: .phoneSealed),
            keyFingerprintSHA256: metadata.fingerprint, keyBits: metadata.bits, keyImportedAt: clock()
        )
        let key = try PhoneSealedKey.generateKey()
        do {
            let sealed = try PhoneSealedKey.seal(der, key: key)
            return PhoneSealedImport(key: key, sealed: sealed, record: record, previous: target.previous)
        } catch {
            key.wipe()
            throw error
        }
    }

    /// Step 2: K is enrolled with the phone. Drops every loaded key, stores the sealed box under
    /// the App's account, reads it back and opens it with K (proving the stored box and K belong
    /// together), then deletes the replaced item and saves the record. K is zeroed on return,
    /// success or not. A failed read-back deletes the box just written and saves nothing.
    @discardableResult
    func commitPhoneSealedImport(_ prepared: PhoneSealedImport) throws -> GitHubAppRecord {
        defer { prepared.discard() }
        let record = prepared.record
        dropAll()
        try sealedStore.store(sealed: prepared.sealed, account: record.keychainAccount)
        do {
            let readBack = try sealedStore.load(account: record.keychainAccount)
            guard readBack == prepared.sealed else { throw VaultError.keychain(errSecInternalError) }
            let der = try PhoneSealedKey.open(readBack, key: prepared.key)
            defer { der.wipe() }
            let probe = try VaultKey(pkcs1DER: der)
            probe.drop()
        } catch {
            try? sealedStore.delete(account: record.keychainAccount)
            throw error
        }
        if let previous = prepared.previous, previous.keychainAccount != record.keychainAccount {
            try? deleteItem(of: previous)
        }
        configStore.upsert(record)
        return record
    }

    // MARK: - Unlock

    /// Loads every configured phone-sealed App's key with K released by the paired phone (by the
    /// one-seal rule there is one such App). All or nothing: a box K does not open leaves nothing
    /// new loaded. `phoneKey` is zeroed on return, success or not; so is each opened DER once its
    /// `SecKey` exists. No phone-sealed App → `unlockMismatch`.
    func load(phoneKey: SecretBytes) throws {
        defer { phoneKey.wipe() }
        let configured = configuredApps()
        guard !configured.isEmpty else { throw VaultError.notConfigured }
        let sealedApps = configured.filter { $0.atRestMode == .phoneSealed }
        guard !sealedApps.isEmpty else { throw VaultError.unlockMismatch }
        var loaded: [GitHubAppRecord.ID: VaultKey] = [:]
        do {
            for app in sealedApps {
                let sealed = try sealedStore.load(account: app.keychainAccount)
                let der = try PhoneSealedKey.open(sealed, key: phoneKey)
                defer { der.wipe() }
                loaded[app.id] = try VaultKey(pkcs1DER: der)
            }
        } catch {
            loaded.values.forEach { $0.drop() }
            throw error
        }
        install(loaded)
    }

    /// Loads every configured biometric App's key with one authorization (the Broker calls this
    /// after the `Authorizer` verified a grant): one Touch ID sheet, then each App's item is read
    /// with the same evaluated context, no further sheet. All or nothing. Replaces keys already
    /// loaded. The authorization is invalidated on return; each DER read from the keychain is
    /// zeroed once its `SecKey` exists. No biometric App → `unlockMismatch`.
    func load(authorization: VaultAuthorization) throws {
        defer { authorization.invalidate() }
        let configured = configuredApps()
        guard !configured.isEmpty else { throw VaultError.notConfigured }
        let biometricApps = configured.filter { $0.atRestMode == .biometric }
        guard !biometricApps.isEmpty else { throw VaultError.unlockMismatch }
        var loaded: [GitHubAppRecord.ID: VaultKey] = [:]
        do {
            for app in biometricApps {
                let der = try store.load(account: app.keychainAccount, authorization: authorization)
                defer { der.wipe() }
                loaded[app.id] = try VaultKey(pkcs1DER: der)
            }
        } catch {
            loaded.values.forEach { $0.drop() }
            throw error
        }
        install(loaded)
    }

    /// Releases every in-memory `SecKey` (the last grant ended, or the owner ended all).
    func drop() {
        dropAll()
    }

    /// Every configured App's key is in memory (and there is at least one). The Broker skips the
    /// unlock when this holds and asks for one when it does not.
    var isKeyLoaded: Bool {
        let configured = configuredApps()
        return !configured.isEmpty && configured.allSatisfy { keys[$0.id]?.isLoaded == true }
    }

    /// At least one App has a record and a stored item. Reads no key bytes and shows no UI.
    func isConfigured() -> Bool {
        !configuredApps().isEmpty
    }

    /// What it takes to have every App's key in memory now. A missing phone-sealed key wins over a
    /// missing biometric one: the phone leg can open only the former. No UI.
    func keyState() -> VaultKeyState {
        let configured = configuredApps()
        guard !configured.isEmpty else { return .notConfigured }
        let missing = configured.filter { keys[$0.id]?.isLoaded != true }
        if missing.isEmpty { return .loaded }
        return missing.contains { $0.atRestMode == .phoneSealed } ? .phoneSealedLocked : .biometricLocked
    }

    // MARK: - AppJWTSource

    /// The configured Apps' record ids in list order.
    func appsInOrder() -> [GitHubAppRecord.ID] {
        configuredApps().map(\.id)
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
            switch app.atRestMode {
            case .biometric: (try? store.exists(account: app.keychainAccount)) ?? false
            case .phoneSealed: (try? sealedStore.exists(account: app.keychainAccount)) ?? false
            }
        }
    }

    private func deleteItem(of app: GitHubAppRecord) throws {
        switch app.atRestMode {
        case .biometric: try store.delete(account: app.keychainAccount)
        case .phoneSealed: try sealedStore.delete(account: app.keychainAccount)
        }
    }

    private func dropAll() {
        keys.values.forEach { $0.drop() }
        keys.removeAll()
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

    /// The phone holds one K for this Mac: no App but `target` may be phone-sealed.
    private func checkOneSeal(target: GitHubAppRecord.ID) throws {
        guard !configStore.apps().contains(where: { $0.atRestMode == .phoneSealed && $0.id != target }) else {
            throw GitHubAppListError.phoneSealedAppExists
        }
    }

    /// Validates the DER as a usable key and reads its public metadata; the probe key is dropped.
    private static func metadata(of der: SecretBytes) throws -> (fingerprint: String, bits: Int) {
        let probe = try VaultKey(pkcs1DER: der)
        defer { probe.drop() }
        return (try probe.publicKeyFingerprintSHA256(), probe.bits)
    }
}
