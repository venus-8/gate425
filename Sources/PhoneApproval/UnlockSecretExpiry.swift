import Foundation
import os

/// Diagnostics for unlock-secret expiry (ids only, never secrets).
enum UnlockSecretExpiryLog {
    static let logger = Logger(subsystem: "app.gate425", category: "unlock-expiry")
}

/// Result of rewriting or dropping a stored unlock secret after the sealed material changes.
enum UnlockSecretDisposition: Equatable, Sendable {
    /// Nothing was stored for this secret id.
    case absent
    /// The stored value is now the new secret.
    case replaced
    /// A stored value was removed because it could not be rewritten.
    case removed
}

/// Lifetime rule for a phone-unlock enrollment record: deleted
/// `lifetime` without a successful unlock through it. Each use restarts the clock.
enum UnlockSecretExpiry {
    static let lifetime: TimeInterval = 7 * 24 * 60 * 60

    /// `true` once `lifetime` has passed since `lastUsed`. A `lastUsed` in the future (the clock
    /// moved backwards) counts as expired.
    static func isExpired(lastUsed: Date, now: Date) -> Bool {
        let elapsed = now.timeIntervalSince(lastUsed)
        return elapsed < 0 || elapsed >= lifetime
    }

    /// Secrets whose records never lapse. In the companion app the record is a
    /// convenience copy of a master password the owner can still type, so a lapse costs one typed
    /// unlock. The GitHub-key seal K has no other copy: a lapsed record would make the sealed key
    /// unopenable and force a re-import of a PEM that should no longer exist on disk. The lapse
    /// counts from `createdAt`, re-stamped only by a successful release, so a Mac whose key stays
    /// loaded (approval-only grants) or that sits unused for 7 days would lose it. Records are
    /// still deleted when their phone is removed, and replaced by the next import.
    static let permanentSecretIDs: Set<String> = [PhoneSealedSecret.id]

    /// `isExpired(lastUsed:now:)`, except that a permanent secret's record never expires.
    static func isExpired(databaseID: String, lastUsed: Date, now: Date) -> Bool {
        guard !permanentSecretIDs.contains(databaseID) else { return false }
        return isExpired(lastUsed: lastUsed, now: now)
    }

    /// The "this secret's unlock lapsed" marker; cleared by the next successful enrolment.
    static func lapsedKey(databaseID: String) -> String { "lapsed." + databaseID }
}

/// Small non-secret timestamps kept outside the protected items.
protocol UnlockSecretUsageStoring: Sendable {
    func date(forKey key: String) -> Date?
    func set(_ date: Date, forKey key: String)
    func remove(forKey key: String)
    func keys(withPrefix prefix: String) -> [String]
}

struct UserDefaultsUnlockSecretUsageStore: UnlockSecretUsageStoring, @unchecked Sendable {
    private static let namespace = "unlockSecretUsage."
    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    func date(forKey key: String) -> Date? {
        defaults.object(forKey: Self.namespace + key) as? Date
    }

    func set(_ date: Date, forKey key: String) {
        defaults.set(date, forKey: Self.namespace + key)
    }

    func remove(forKey key: String) {
        defaults.removeObject(forKey: Self.namespace + key)
    }

    func keys(withPrefix prefix: String) -> [String] {
        defaults.dictionaryRepresentation().keys
            .filter { $0.hasPrefix(Self.namespace + prefix) }
            .map { String($0.dropFirst(Self.namespace.count)) }
    }
}

final class InMemoryUnlockSecretUsageStore: UnlockSecretUsageStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: Date] = [:]

    init() {}

    func date(forKey key: String) -> Date? { lock.withLock { values[key] } }
    func set(_ date: Date, forKey key: String) { lock.withLock { values[key] = date } }
    func remove(forKey key: String) { lock.withLock { _ = values.removeValue(forKey: key) } }
    func keys(withPrefix prefix: String) -> [String] {
        lock.withLock { values.keys.filter { $0.hasPrefix(prefix) }.sorted() }
    }
}
