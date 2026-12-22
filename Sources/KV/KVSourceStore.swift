import Foundation

/// KV source list in UserDefaults under `vault.kvSources` (JSON). Display data only; the
/// fields live in the keychain (`KVSecretSource`). Same pattern as `InfisicalIdentityStore`.
struct KVSourceStore: @unchecked Sendable {
    static let sourcesKey = "vault.kvSources"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = AppDefaults.standard) {
        self.defaults = defaults
    }

    /// Outcome of a lookup by name or uid.
    enum LookupResult: Equatable, Sendable {
        case found(KVSourceRecord)
        /// No source has that name or uid.
        case notFound
        /// More than one source has it (a hand-edited or damaged list; import prevents it).
        /// Never resolved to the first hit.
        case ambiguous
    }

    /// Sources in list order. A record that does not decode strictly is left out; the first of a
    /// repeated id or keychain account wins.
    func sources() -> [KVSourceRecord] {
        guard let data = defaults.data(forKey: Self.sourcesKey),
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

    func save(_ sources: [KVSourceRecord]) {
        guard let data = try? JSONEncoder().encode(sources) else { return }
        defaults.set(data, forKey: Self.sourcesKey)
    }

    /// Replaces the record with the same id in place, or appends it.
    func upsert(_ record: KVSourceRecord) {
        var list = sources()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        save(list)
    }

    func remove(id: UUID) {
        save(sources().filter { $0.id != id })
    }

    /// Whether `name` (already normalized) equals the name, uid or id of any source other than
    /// `excluding`, case-insensitive.
    func isNameTaken(_ name: String, excluding id: UUID? = nil) -> Bool {
        Self.isNameTaken(name, excluding: id, in: sources())
    }

    static func isNameTaken(_ name: String, excluding id: UUID? = nil, in list: [KVSourceRecord]) -> Bool {
        let needle = name.lowercased()
        return list.contains {
            $0.id != id && ($0.name.lowercased() == needle || $0.uid == needle || $0.idText == needle)
        }
    }

    /// Lookup by name (`gate425 kv-env --source <name>`): exact, case-sensitive match on `name`.
    func lookup(name: String) -> LookupResult {
        Self.lookup(name: name, in: sources())
    }

    /// Lookup by uid (`--uid kv_7f3a9c`): exact, case-sensitive match on `uid`.
    func lookup(uid: String) -> LookupResult {
        Self.lookup(uid: uid, in: sources())
    }

    static func lookup(name: String, in list: [KVSourceRecord]) -> LookupResult {
        result(list.filter { $0.name == name })
    }

    static func lookup(uid: String, in list: [KVSourceRecord]) -> LookupResult {
        result(list.filter { $0.uid == uid })
    }

    private static func result(_ matches: [KVSourceRecord]) -> LookupResult {
        switch matches.count {
        case 0: .notFound
        case 1: .found(matches[0])
        default: .ambiguous
        }
    }

    private struct LenientRecord: Decodable {
        let record: KVSourceRecord?

        init(from decoder: Decoder) throws {
            record = try? KVSourceRecord(from: decoder)
        }
    }
}
