import Foundation

/// R2 profile list in UserDefaults under `vault.r2Profiles` (JSON). Display data only; the
/// credential blob lives in the keychain (`R2SecretSource`). Pattern: `InfisicalIdentityStore`.
struct R2ProfileStore: @unchecked Sendable {
    static let profilesKey = "vault.r2Profiles"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    /// Outcome of `resolve(_:)`: profile selector → one record, or why none.
    enum ResolveResult: Equatable, Sendable {
        case found(R2ProfileRecord)
        case notConfigured
        case ambiguous
        case unknown
    }

    /// Profiles in list order. A record that does not decode is left out; the first of a
    /// repeated id or keychain account wins.
    func profiles() -> [R2ProfileRecord] {
        guard let data = defaults.data(forKey: Self.profilesKey),
              let decoded = try? JSONDecoder().decode([LenientRecord].self, from: data)
        else { return [] }
        var ids = Set<UUID>()
        var accounts = Set<String>()
        return decoded.compactMap(\.record).filter { record in
            guard !ids.contains(record.id), !accounts.contains(record.keychainAccount) else {
                return false
            }
            ids.insert(record.id)
            accounts.insert(record.keychainAccount)
            return true
        }
    }

    func save(_ profiles: [R2ProfileRecord]) {
        guard let data = try? JSONEncoder().encode(profiles) else { return }
        defaults.set(data, forKey: Self.profilesKey)
    }

    /// Replaces the record with the same id in place, or appends it.
    func upsert(_ record: R2ProfileRecord) {
        var list = profiles()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        save(list)
    }

    func remove(id: UUID) {
        save(profiles().filter { $0.id != id })
    }

    /// `selector` is a record id string or `alias`, case-insensitive. `nil`/empty with exactly one
    /// profile → that one; with zero → `notConfigured`; with several → `ambiguous`. Unknown
    /// selector → `unknown`.
    func resolve(_ selector: String?) -> ResolveResult {
        Self.resolve(selector, in: profiles())
    }

    /// Same rules as `resolve(_:)` against a list the caller already loaded.
    static func resolve(_ selector: String?, in list: [R2ProfileRecord]) -> ResolveResult {
        guard let raw = selector?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            switch list.count {
            case 0: return .notConfigured
            case 1: return .found(list[0])
            default: return .ambiguous
            }
        }
        let needle = raw.lowercased()
        if let byID = list.first(where: { $0.id.uuidString.lowercased() == needle }) {
            return .found(byID)
        }
        let byName = list.filter { $0.alias.lowercased() == needle }
        switch byName.count {
        case 0: return .unknown
        case 1: return .found(byName[0])
        default: return .ambiguous
        }
    }

    /// Selector of an `aws_credential` request: a profile name/id (`resolve`) or a uid.
    static func resolve(
        _ arguments: ValidatedAwsCredentialArguments,
        in list: [R2ProfileRecord]
    ) -> ResolveResult {
        guard let uid = arguments.uid else { return resolve(arguments.profile, in: list) }
        return lookup(uid: uid, in: list)
    }

    /// Exact, case-sensitive match on `uid` (`--uid aws_7f3a9c`). More than one match is
    /// `ambiguous` (import prevents it; a damaged list can have it), never the first hit; no
    /// match is `unknown`.
    static func lookup(uid: String, in list: [R2ProfileRecord]) -> ResolveResult {
        let matches = list.filter { $0.uid == uid }
        switch matches.count {
        case 0: return .unknown
        case 1: return .found(matches[0])
        default: return .ambiguous
        }
    }

    /// Whether `alias` equals the alias, uid or id of any profile other than `excluding`,
    /// case-insensitive.
    static func isNameTaken(_ alias: String, excluding id: UUID? = nil, in list: [R2ProfileRecord]) -> Bool {
        let needle = alias.lowercased()
        return list.contains {
            $0.id != id
                && ($0.alias.lowercased() == needle || $0.uid == needle
                    || $0.id.uuidString.lowercased() == needle)
        }
    }

    private struct LenientRecord: Decodable {
        let record: R2ProfileRecord?

        init(from decoder: Decoder) throws {
            record = try? R2ProfileRecord(from: decoder)
        }
    }
}
