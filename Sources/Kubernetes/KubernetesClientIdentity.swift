import Darwin
import Foundation
import os
import Security

/// Installs a client certificate so URLSession can present a `SecIdentity`.
///
/// `URLSession` answers `NSURLAuthenticationMethodClientCertificate` only with a `SecIdentity`.
/// On macOS that object is a keychain pairing: `SecIdentityCreateWithCertificate` looks the
/// private key up in a keychain, and there is no in-memory constructor. The live store adds
/// the certificate and the key to the data-protection keychain (the same store as the
/// credential blob: `kSecUseDataProtectionKeychain`, not synchronizable).
///
/// A temporary `SecKeychain` is the older alternative and is deprecated; a file it left behind
/// would outlive the process. These items are `WhenUnlockedThisDeviceOnly` and carry no
/// biometric ACL. The master blob already required Touch ID to load; a second ACL here would
/// prompt again on every TokenRequest. The access group is this binary's keychain entitlement,
/// so an unsigned test build cannot install them — tests use a stand-in for this protocol.
///
/// The key's `kSecAttrApplicationLabel` is the certificate public key's application label
/// (`klbl` ↔ cert `pkhh`), which is how the data-protection keychain forms a `SecIdentity`.
/// Items are added via import-then-`kSecValueRef` (not raw `kSecValueData`) so those attributes
/// are correct. `kSecAttrApplicationTag` and the certificate's `kSecAttrLabel` are
/// `gate425.kubernetes.<record id>`, which is how release, `sweepStale`, and identity lookup
/// find the items again. Lifetime and sharing are `KubernetesIdentityPool`: two grants for one
/// record share one identity, and the last release deletes it.
protocol KubernetesClientIdentityInstalling: Sendable {
    /// Adds the key and certificate. `errSecDuplicateItem` means this record's identity is
    /// already present (another grant, or a process that died after `SecItemAdd`); the caller
    /// reuses it and must not delete it.
    func install(label: String, certificateDER: Data, key: KubernetesPrivateKey) throws
    func remove(label: String) throws
    /// Nil when this installer is a test stand-in, or when `label` was not installed.
    func identity(label: String) -> KubernetesClientIdentityHandle?
    /// Labels currently stored, including ones no live grant owns. Used by `sweepStale`.
    func labels() -> [String]
    /// URLProtocol stand-in for a prepared client identity; not a production SecIdentity.
    func stubPrepared(label: String) -> Bool
}

extension KubernetesClientIdentityInstalling {
    func stubPrepared(label: String) -> Bool { false }
}

struct KubernetesClientIdentityHandle: @unchecked Sendable {
    let identity: SecIdentity
    let certificate: SecCertificate
}

/// Anchors a server trust to the kubeconfig CA and nothing else.
enum KubernetesServerTrust {
    /// `SecTrustSetAnchorCertificates` + `SecTrustSetAnchorCertificatesOnly(true)`. System roots
    /// are not anchors. An empty anchor list fails closed. Network fetch (OCSP, AIA) is off:
    /// the decision is the imported CA, not a network lookup, and a test must not dial out.
    ///
    /// The policy is basic X.509, not `SecPolicyCreateSSL`. URLSession's SSL policy applies the
    /// public-web validity cap and returns `errSecCertificateValidityPeriodTooLong` (-67901)
    /// before it checks the hostname, so a kubeadm leaf of several years is cancelled as
    /// `URLError.cancelled`. The basic policy still requires this anchor and a currently valid
    /// date. `host` must match a SAN DNS name or IP, or the subject summary when the leaf has
    /// no SAN.
    static func evaluate(_ trust: SecTrust, anchors: [SecCertificate], host: String) -> Bool {
        guard !anchors.isEmpty, !host.isEmpty else { return false }
        guard SecTrustSetAnchorCertificates(trust, anchors as CFArray) == errSecSuccess else { return false }
        guard SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else { return false }
        SecTrustSetNetworkFetchAllowed(trust, false)
        guard SecTrustSetPolicies(trust, SecPolicyCreateBasicX509()) == errSecSuccess else { return false }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else { return false }
        return leafMatches(host, trust: trust)
    }

    /// Leaf SAN, or the subject summary when the certificate has no DNS name and no IP.
    static func leafMatches(_ host: String, trust: SecTrust) -> Bool {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first
        else { return false }
        let alt = subjectAltNames(leaf)
        if alt.hasNames {
            if alt.dns.contains(where: { $0.caseInsensitiveCompare(host) == .orderedSame }) {
                return true
            }
            return alt.ips.contains { ipMatches($0, host) }
        }
        guard let summary = SecCertificateCopySubjectSummary(leaf) as String? else { return false }
        return summary.caseInsensitiveCompare(host) == .orderedSame
    }

    private static func subjectAltNames(_ certificate: SecCertificate) -> (dns: [String], ips: [String], hasNames: Bool) {
        let keys = [kSecOIDSubjectAltName] as CFArray
        var error: Unmanaged<CFError>?
        guard let values = SecCertificateCopyValues(certificate, keys, &error) as? [String: Any],
              let section = values[kSecOIDSubjectAltName as String] as? [String: Any],
              let entries = section[kSecPropertyKeyValue as String] as? [[String: Any]]
        else { return ([], [], false) }
        var dns: [String] = []
        var ips: [String] = []
        for entry in entries {
            guard let label = entry[kSecPropertyKeyLabel as String] as? String,
                  let value = entry[kSecPropertyKeyValue as String] as? String
            else { continue }
            if label == "DNS Name" { dns.append(value) }
            if label == "IP Address" { ips.append(value) }
        }
        return (dns, ips, !dns.isEmpty || !ips.isEmpty)
    }

    private static func ipMatches(_ san: String, _ host: String) -> Bool {
        let left = san.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let right = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if left.caseInsensitiveCompare(right) == .orderedSame { return true }
        return addressesEqual(left, right, family: AF_INET) || addressesEqual(left, right, family: AF_INET6)
    }

    private static func addressesEqual(_ left: String, _ right: String, family: Int32) -> Bool {
        var a = [UInt8](repeating: 0, count: 16)
        var b = [UInt8](repeating: 0, count: 16)
        let size = family == AF_INET ? 4 : 16
        let leftOK = a.withUnsafeMutableBytes { raw in
            left.withCString { inet_pton(family, $0, raw.baseAddress) == 1 }
        }
        let rightOK = b.withUnsafeMutableBytes { raw in
            right.withCString { inet_pton(family, $0, raw.baseAddress) == 1 }
        }
        guard leftOK, rightOK else { return false }
        return a.prefix(size).elementsEqual(b.prefix(size))
    }
}

struct KeychainKubernetesClientIdentity: KubernetesClientIdentityInstalling {
    func install(label: String, certificateDER: Data, key: KubernetesPrivateKey) throws {
        let group = try accessGroup()
        let certificateLabel = try KubernetesCertificatePEM.applicationLabel(certificateDER: certificateDER)
        let keyLabel = try key.applicationLabel()
        guard certificateLabel == keyLabel else { throw KubernetesKeyError.malformed }
        // Already paired (another grant for this record). Do not delete first.
        if identity(label: label) != nil { return }
        do {
            try addPair(label: label, certificateDER: certificateDER, key: key, group: group)
        } catch let error as KubernetesProviderError {
            // Orphan key/cert from a prior failed pairing: no identity, but SecItemAdd
            // returns duplicate. Drop and retry once.
            guard case .clientIdentity(let status) = error, status == errSecDuplicateItem else { throw error }
            guard identity(label: label) == nil else { return }
            try? remove(label: label)
            try addPair(label: label, certificateDER: certificateDER, key: key, group: group)
        }
    }

    /// Certificate first, then private key with `kSecAttrApplicationLabel` = the stored
    /// certificate's `kSecAttrPublicKeyHash` (`pkhh`). Security forms a `SecIdentity` by
    /// matching those two attributes (Apple SecItem "Digital Identities Aren't Real").
    private func addPair(
        label: String,
        certificateDER: Data,
        key: KubernetesPrivateKey,
        group: String
    ) throws {
        try addCertificate(certificateDER, label: label, group: group)
        let pairingLabel: Data
        do {
            pairingLabel = try publicKeyHash(label: label, group: group)
        } catch {
            try? remove(label: label)
            throw error
        }
        do {
            try addKey(key: key, label: label, applicationLabel: pairingLabel, group: group)
        } catch {
            try? remove(label: label)
            throw error
        }
        guard identity(label: label) != nil else {
            try? remove(label: label)
            throw KubernetesProviderError.clientIdentity(errSecItemNotFound)
        }
    }

    func labels() -> [String] {
        guard let group = KeychainKeyStore.entitledAccessGroup() else { return [] }
        let keys = attributeLabels(class: kSecClassKey, group: group)
        let certificates = attributeLabels(class: kSecClassCertificate, group: group)
        return Array(Set(keys + certificates))
    }

    func remove(label: String) throws {
        guard let group = KeychainKeyStore.entitledAccessGroup() else { return }
        try delete(
            class: kSecClassKey,
            extra: [kSecAttrApplicationTag as String: Data(label.utf8)],
            group: group
        )
        try delete(
            class: kSecClassCertificate,
            extra: [kSecAttrLabel as String: label],
            group: group
        )
    }

    func identity(label: String) -> KubernetesClientIdentityHandle? {
        guard let group = KeychainKeyStore.entitledAccessGroup() else { return nil }
        // Identities are not stored items; kSecAttrLabel on kSecClassIdentity is unreliable
        // Prefer the key's applicationTag (set to our label), then certificate +
        // SecIdentityCreateWithCertificate.
        if let handle = identityByApplicationTag(label: label, group: group) {
            return handle
        }
        return identityFromCertificate(label: label, group: group)
    }

    /// Query shape for `kSecClassIdentity` via the private key's `kSecAttrApplicationTag`.
    /// Pure so unsigned tests assert it without a keychain.
    static func identityByApplicationTagQuery(label: String, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassIdentity,
            kSecAttrApplicationTag as String: Data(label.utf8),
            kSecReturnRef as String: true,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
    }

    /// Query shape for the certificate half by our `kSecAttrLabel`.
    static func certificateByLabelQuery(label: String, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: label,
            kSecReturnRef as String: true,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
    }

    /// Attributes query for the stored certificate's `kSecAttrPublicKeyHash`.
    static func certificateAttributesByLabelQuery(label: String, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: label,
            kSecReturnAttributes as String: true,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
    }

    private func identityByApplicationTag(label: String, group: String) -> KubernetesClientIdentityHandle? {
        let query = Self.identityByApplicationTagQuery(label: label, group: group)
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        guard CFGetTypeID(item) == SecIdentityGetTypeID() else { return nil }
        let identity = item as! SecIdentity
        var certificate: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess,
              let certificate
        else { return nil }
        return KubernetesClientIdentityHandle(identity: identity, certificate: certificate)
    }

    private func identityFromCertificate(label: String, group: String) -> KubernetesClientIdentityHandle? {
        let query = Self.certificateByLabelQuery(label: label, group: group)
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        guard CFGetTypeID(item) == SecCertificateGetTypeID() else { return nil }
        let certificate = item as! SecCertificate
        var identity: SecIdentity?
        // nil search list: Security looks up the matching private key (klbl ↔ pkhh).
        guard SecIdentityCreateWithCertificate(nil, certificate, &identity) == errSecSuccess,
              let identity
        else { return nil }
        return KubernetesClientIdentityHandle(identity: identity, certificate: certificate)
    }

    private func accessGroup() throws -> String {
        guard let group = KeychainKeyStore.entitledAccessGroup() else {
            throw KubernetesProviderError.missingEntitlement
        }
        return group
    }

    /// `kSecAttrPublicKeyHash` of the certificate already stored under `label`.
    private func publicKeyHash(label: String, group: String) throws -> Data {
        let query = Self.certificateAttributesByLabelQuery(label: label, group: group)
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess,
              let attrs = item as? [String: Any],
              let hash = attrs[kSecAttrPublicKeyHash as String] as? Data,
              !hash.isEmpty
        else {
            throw KubernetesProviderError.clientIdentity(
                status == errSecSuccess ? errSecItemNotFound : status
            )
        }
        return hash
    }

    /// Import via `SecKeyCreateWithData`, then `SecItemAdd` with `kSecValueRef` so the
    /// keychain stores a correct `kSecAttrApplicationLabel` for identity pairing (
    /// Apple SecItem "Import, Then Add").
    private func addKey(
        key: KubernetesPrivateKey,
        label: String,
        applicationLabel: Data,
        group: String
    ) throws {
        let secKey = try key.secKey()
        let query: [String: Any] = [
            kSecValueRef as String: secKey,
            kSecAttrApplicationLabel as String: applicationLabel,
            kSecAttrApplicationTag as String: Data(label.utf8),
            kSecAttrLabel as String: label,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
        try add(query)
    }

    /// Import via `SecCertificateCreateWithData`, then `kSecValueRef`.
    private func addCertificate(_ der: Data, label: String, group: String) throws {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw KubernetesKeyError.malformed
        }
        let query: [String: Any] = [
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: label,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
        try add(query)
    }

    private func add(_ query: [String: Any]) throws {
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KubernetesProviderError.clientIdentity(status) }
    }

    private func attributeLabels(class itemClass: CFString, group: String) -> [String] {
        let query: [String: Any] = [
            kSecClass as String: itemClass,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let rows = item as? [[String: Any]]
        else { return [] }
        var labels: [String] = []
        for row in rows {
            if let label = row[kSecAttrLabel as String] as? String,
               label.hasPrefix(KubernetesIdentityPool.labelPrefix) {
                labels.append(label)
            }
            if let tag = row[kSecAttrApplicationTag as String] as? Data,
               let label = String(data: tag, encoding: .utf8),
               label.hasPrefix(KubernetesIdentityPool.labelPrefix) {
                labels.append(label)
            }
        }
        return labels
    }

    private func delete(class itemClass: CFString, extra: [String: Any], group: String) throws {
        var query: [String: Any] = [
            kSecClass as String: itemClass,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessGroup as String: group,
        ]
        for (key, value) in extra { query[key] = value }
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KubernetesProviderError.clientIdentity(status)
        }
    }
}

/// Reference count of client identities, keyed by cluster record id.
///
/// Two grants for the same cluster (a local mint and a relay mint) share one keychain
/// identity. The last `release` removes it. `errSecDuplicateItem` adopts the item already
/// stored for that record instead of failing or replacing it. `sweepStale` deletes every
/// `gate425.kubernetes.*` item whose count is zero: a dead process cannot run `deinit`,
/// so the next process start must not leave its keys behind.
///
/// `process` is the app-wide pool on the data-protection keychain. Part B's app delegate
/// calls `KubernetesIdentityPool.process.sweepStale()` at launch. `KubernetesTokenMinter.init`
/// also sweeps the pool it was given, so a mint before that call still clears orphans and
/// a second grant does not delete an identity the first grant still holds.
final class KubernetesIdentityPool: @unchecked Sendable {
    static let labelPrefix = "gate425.kubernetes."

    /// One pool for the process. Tests pass their own pool over a stand-in installer.
    static let process = KubernetesIdentityPool(installer: KeychainKubernetesClientIdentity())

    static func label(for recordID: UUID) -> String {
        labelPrefix + recordID.uuidString.lowercased()
    }

    private let installer: any KubernetesClientIdentityInstalling
    private let lock = NSLock()
    private var refcounts: [String: Int] = [:]
    /// Records whose `install` is in flight. `sweepStale` must not delete them: the count
    /// is published only after `SecItemAdd` returns, and a sweep in that window is a crash
    /// orphan from the sweep's point of view.
    private var installing: Set<String> = []

    init(installer: any KubernetesClientIdentityInstalling) {
        self.installer = installer
    }

    func retain(label: String, certificateDER: Data, key: KubernetesPrivateKey) throws {
        let joined = lock.withLock { () -> Bool in
            if let count = refcounts[label], count > 0 {
                refcounts[label] = count + 1
                return true
            }
            installing.insert(label)
            return false
        }
        if joined { return }
        defer { _ = lock.withLock { installing.remove(label) } }
        do {
            try installer.install(label: label, certificateDER: certificateDER, key: key)
        } catch let error as KubernetesProviderError {
            guard case .clientIdentity(let status) = error, status == errSecDuplicateItem else {
                throw error
            }
        }
        lock.withLock {
            refcounts[label] = (refcounts[label] ?? 0) + 1
        }
    }

    func release(label: String) {
        let shouldRemove = lock.withLock { () -> Bool in
            guard let count = refcounts[label], count > 0 else { return false }
            if count == 1 {
                refcounts[label] = nil
                return true
            }
            refcounts[label] = count - 1
            return false
        }
        guard shouldRemove else { return }
        try? installer.remove(label: label)
    }

    func identity(label: String) -> KubernetesClientIdentityHandle? {
        installer.identity(label: label)
    }

    func stubPrepared(label: String) -> Bool {
        installer.stubPrepared(label: label)
    }

    /// Deletes `gate425.kubernetes.*` items no live grant has retained.
    func sweepStale() {
        let stale = lock.withLock {
            installer.labels().filter { label in
                label.hasPrefix(Self.labelPrefix) && refcounts[label] == nil && !installing.contains(label)
            }
        }
        for label in stale {
            let stillStale = lock.withLock { refcounts[label] == nil && !installing.contains(label) }
            if stillStale { try? installer.remove(label: label) }
        }
    }
}

/// Per-client TLS state: CA anchors, and this grant's hold on the record's client identity.
/// `endAccess` is terminal — a late `prepare` does not install again. `deinit` releases the
/// hold if `endAccess` never ran (the normal path is `endAccess`; this covers a dropped client).
final class KubernetesTLSContext: @unchecked Sendable {
    private let lock = NSLock()
    private let pool: KubernetesIdentityPool
    let label: String
    private var anchors: [SecCertificate] = []
    private var identity: SecIdentity?
    /// File-keychain copy of the client identity. Live HTTP does not use it: that path is
    /// `KubernetesGoTransport`. The data-protection `identity` still satisfies `prepare` for
    /// the URLSession stub path.
    private var imported: KubernetesImportedIdentity?
    private var held = false
    private var ended = false
    /// Set when this client's server-trust challenge was rejected. `perform` turns the
    /// resulting `URLError.cancelled` into `serverCertificateUntrusted`.
    private var serverTrustRejected = false

    init(pool: KubernetesIdentityPool, recordID: UUID) {
        self.pool = pool
        self.label = KubernetesIdentityPool.label(for: recordID)
    }

    func prepare(anchors: [SecCertificate], material: ClientCertificateMaterial?) throws {
        // Retain only on the first hold. Every TokenRequest calls prepare; retaining again
        // would leave the pool refcount above 1 after teardown and keep the keychain item
        // past the grant.
        let needRetain: Bool = try lock.withLock {
            if ended { throw KubernetesProviderError.grantEnded }
            self.anchors = anchors
            if material == nil { return false }
            if held { return false }
            return true
        }
        guard let material else { return }
        if needRetain {
            // Retain is outside the lock (SecItem). endGrant may land during it and see
            // `held == false`, so it does not release. If the grant ended, release here.
            try pool.retain(label: label, certificateDER: material.certificateDER, key: material.key)
        }
        // Material means the API server will ask for a client certificate. Proceeding with
        // `identity == nil` cancels that challenge and surfaces as an opaque URLError.
        enum PrepareEnd {
            case ok
            case grantEnded
            case missingIdentity
        }
        let end: PrepareEnd = lock.withLock {
            if ended { return .grantEnded }
            if let handle = pool.identity(label: label) {
                identity = handle.identity
                held = true
                return .ok
            }
            // URLProtocol stand-in: no SecIdentity; test installer may report prepared without a handle.
            if pool.stubPrepared(label: label) {
                held = true
                return .ok
            }
            // A prior prepare already holds a SecIdentity; a flaky lookup must not drop it.
            if held, identity != nil { return .ok }
            return .missingIdentity
        }
        switch end {
        case .ok:
            attachImportedIdentity(material)
            return
        case .grantEnded:
            if needRetain { pool.release(label: label) }
            throw KubernetesProviderError.grantEnded
        case .missingIdentity:
            if needRetain { pool.release(label: label) }
            throw KubernetesProviderError.clientIdentity(errSecItemNotFound)
        }
    }

    /// Best-effort. A failure leaves the data-protection identity in place.
    private func attachImportedIdentity(_ material: ClientCertificateMaterial?) {
        guard let material else { return }
        if lock.withLock({ imported != nil }) { return }
        guard let made = KubernetesImportedIdentity(certificateDER: material.certificateDER, key: material.key) else {
            return
        }
        let spare: KubernetesImportedIdentity? = lock.withLock {
            if imported != nil { return made }
            imported = made
            return nil
        }
        spare?.close()
    }

    func teardown() {
        let outcome: (release: Bool, drop: KubernetesImportedIdentity?) = lock.withLock {
            if ended { return (false, nil) }
            ended = true
            identity = nil
            let release = held
            held = false
            let drop = imported
            imported = nil
            return (release, drop)
        }
        outcome.drop?.close()
        guard outcome.release else { return }
        pool.release(label: label)
    }

    deinit {
        teardown()
    }

    func sweepStale() {
        pool.sweepStale()
    }

    func markServerTrustRejected() {
        lock.withLock { serverTrustRejected = true }
    }

    /// Imported file-keychain identity when `prepare` made one, otherwise the data-protection
    /// identity. Live HTTP does not call this.
    func signingIdentity() -> SecIdentity? {
        lock.withLock { imported?.identity ?? identity }
    }

    /// One-shot. The caller maps a cancelled request that followed a trust rejection.
    func takeServerTrustRejected() -> Bool {
        lock.withLock {
            let rejected = serverTrustRejected
            serverTrustRejected = false
            return rejected
        }
    }

    func handle(
        _ challenge: URLAuthenticationChallenge,
        completion: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let method = challenge.protectionSpace.authenticationMethod
        if method == NSURLAuthenticationMethodServerTrust {
            guard let trust = challenge.protectionSpace.serverTrust else {
                completion(.cancelAuthenticationChallenge, nil)
                return
            }
            let anchors = lock.withLock { self.anchors }
            if KubernetesServerTrust.evaluate(trust, anchors: anchors, host: challenge.protectionSpace.host) {
                completion(.useCredential, URLCredential(trust: trust))
            } else {
                markServerTrustRejected()
                completion(.cancelAuthenticationChallenge, nil)
            }
            return
        }
        if method == NSURLAuthenticationMethodClientCertificate {
            let presented: (identity: SecIdentity, leaf: SecCertificate?)? = lock.withLock {
                if let imported { return (imported.identity, imported.leaf) }
                if let identity { return (identity, nil) }
                return nil
            }
            if let presented {
                // The leaf has to be in `certificates`. An empty array traps in
                // URLCredential (array index out of range) for an imported identity, and
                // the handshake never sends the client certificate. `.none` so URLSession
                // does not write the credential into a keychain of its own.
                // Prefer the SecItemImport identity. The data-protection one pairs, then
                // Network.framework fails the handshake with -1200.
                let certificate: SecCertificate?
                if let leaf = presented.leaf {
                    certificate = leaf
                } else {
                    var copied: SecCertificate?
                    guard SecIdentityCopyCertificate(presented.identity, &copied) == errSecSuccess else {
                        completion(.cancelAuthenticationChallenge, nil)
                        return
                    }
                    certificate = copied
                }
                guard let certificate else {
                    completion(.cancelAuthenticationChallenge, nil)
                    return
                }
                let credential = URLCredential(
                    identity: presented.identity,
                    certificates: [certificate],
                    persistence: .none
                )
                completion(.useCredential, credential)
            } else {
                // No identity (bearer, or the test stand-in). Cancelling avoids the system
                // certificate picker. A bearer cluster does not send a CertificateRequest.
                completion(.cancelAuthenticationChallenge, nil)
            }
            return
        }
        // Anything else (basic, negotiate) would prompt or read another keychain item.
        completion(.cancelAuthenticationChallenge, nil)
    }
}

/// Client identity Network.framework signs with.
///
/// A sandboxed `URLSession` accepts server trust and then never delivers the
/// client-certificate challenge, so the handshake dies with -1200. `SecItemImport` of the
/// PEM into a private keychain file produces an identity
/// `sec_protocol_options_set_local_identity` can present. The file is not put on the user
/// keychain search list (`SecKeychainSetSearchList` would replace that list). `close`
/// deletes it. A crash leftover is removed at the next launch.
final class KubernetesImportedIdentity: @unchecked Sendable {
    private static let logger = Logger(subsystem: "app.gate425", category: "kubernetes")
    private static let directoryPrefix = "gate425-k8s-"

    let identity: SecIdentity
    let leaf: SecCertificate
    private let directory: URL
    private var keychain: SecKeychain?
    private var closed = false

    /// Nil when the key is not RSA PKCS#1 or the import fails. The caller keeps the
    /// data-protection identity in that case.
    init?(certificateDER: Data, key: KubernetesPrivateKey) {
        guard let certificatePEM = Self.pemBlock("CERTIFICATE", der: certificateDER),
              let keyPEM = Self.privateKeyPEM(key)
        else { return nil }
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(Self.directoryPrefix + UUID().uuidString, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
        } catch {
            Self.logger.error("kubernetes session identity directory failed")
            return nil
        }
        let path = directory.appendingPathComponent("id.keychain-db").path
        var passwordBytes = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, passwordBytes.count, &passwordBytes) == errSecSuccess else {
            try? FileManager.default.removeItem(at: directory)
            return nil
        }
        let password = passwordBytes.map { String(format: "%02x", $0) }.joined()
        var createdKeychain: SecKeychain?
        let created = SecKeychainCreate(path, UInt32(password.utf8.count), password, false, nil, &createdKeychain)
        guard created == errSecSuccess, let createdKeychain else {
            Self.logger.error("kubernetes session identity keychain create status=\(created, privacy: .public)")
            try? FileManager.default.removeItem(at: directory)
            return nil
        }
        func discard() {
            _ = SecKeychainDelete(createdKeychain)
            try? FileManager.default.removeItem(at: directory)
        }
        let unlocked = password.withCString { pointer in
            SecKeychainUnlock(createdKeychain, UInt32(password.utf8.count), pointer, true)
        }
        guard unlocked == errSecSuccess else {
            Self.logger.error("kubernetes session identity keychain unlock status=\(unlocked, privacy: .public)")
            discard()
            return nil
        }
        var joined = Data()
        joined.append(certificatePEM)
        joined.append(Data("\n".utf8))
        joined.append(keyPEM)
        defer { SecretBytes.wipe(&joined) }
        var interaction = DarwinBoolean(true)
        _ = SecKeychainGetUserInteractionAllowed(&interaction)
        _ = SecKeychainSetUserInteractionAllowed(false)
        defer { _ = SecKeychainSetUserInteractionAllowed(interaction.boolValue) }
        var items: CFArray?
        let imported = SecItemImport(
            joined as CFData,
            "client.pem" as CFString,
            nil,
            nil,
            [],
            nil,
            createdKeychain,
            &items
        )
        guard imported == errSecSuccess else {
            Self.logger.error("kubernetes session identity import status=\(imported, privacy: .public)")
            discard()
            return nil
        }
        var found = Self.identity(in: items, keychain: createdKeychain, certificateDER: certificateDER)
        if found == nil, let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) {
            var made: SecIdentity?
            let status = SecIdentityCreateWithCertificate(createdKeychain, certificate, &made)
            if status == errSecSuccess { found = made }
            else {
                Self.logger.error("kubernetes session identity create status=\(status, privacy: .public)")
            }
        }
        guard let found else {
            discard()
            return nil
        }
        var copied: SecCertificate?
        guard SecIdentityCopyCertificate(found, &copied) == errSecSuccess, let copied else {
            discard()
            return nil
        }
        self.identity = found
        self.leaf = copied
        self.directory = directory
        self.keychain = createdKeychain
    }

    func close() {
        if closed { return }
        closed = true
        if let keychain {
            _ = SecKeychainDelete(keychain)
            self.keychain = nil
        }
        try? FileManager.default.removeItem(at: directory)
    }

    deinit {
        close()
    }

    /// Deletes `gate425-k8s-*` left in the temporary directory by a crashed process.
    /// A live client deletes its own directory in `close`. Call only at process start.
    static func sweepAbandonedFiles() {
        let root = FileManager.default.temporaryDirectory
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: root.path) else { return }
        for name in names where name.hasPrefix(directoryPrefix) {
            try? FileManager.default.removeItem(at: root.appendingPathComponent(name))
        }
    }

    private static func identity(
        in items: CFArray?,
        keychain: SecKeychain,
        certificateDER: Data
    ) -> SecIdentity? {
        let list = (items as? [CFTypeRef]) ?? []
        for item in list where CFGetTypeID(item) == SecIdentityGetTypeID() {
            return (item as! SecIdentity)
        }
        guard let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData) else { return nil }
        var made: SecIdentity?
        guard SecIdentityCreateWithCertificate(keychain, certificate, &made) == errSecSuccess else { return nil }
        return made
    }

    private static func privateKeyPEM(_ key: KubernetesPrivateKey) -> Data? {
        switch key {
        case .rsaPKCS1(let secret):
            return secret.withUnsafeBytes { raw in pemBlock("RSA PRIVATE KEY", der: Data(raw)) }
        case .ellipticCurve:
            // The live admin key is RSA. An EC key stays on the data-protection identity.
            return nil
        }
    }

    private static func pemBlock(_ label: String, der: Data) -> Data? {
        guard !der.isEmpty else { return nil }
        let encoded = der.base64EncodedString()
        var lines: [String] = []
        var index = encoded.startIndex
        while index < encoded.endIndex {
            let end = encoded.index(index, offsetBy: 64, limitedBy: encoded.endIndex) ?? encoded.endIndex
            lines.append(String(encoded[index..<end]))
            index = end
        }
        return Data("-----BEGIN \(label)-----\n\(lines.joined(separator: "\n"))\n-----END \(label)-----\n".utf8)
    }
}

struct ClientCertificateMaterial: Sendable {
    let certificateDER: Data
    let key: KubernetesPrivateKey
}
