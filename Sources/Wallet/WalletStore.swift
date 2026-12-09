import Foundation

/// Wallet list in UserDefaults under `vault.wallets` (JSON). Display data only.
struct WalletStore: @unchecked Sendable {
    static let walletsKey = "vault.wallets"

    private let defaults: UserDefaults

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    enum ResolveResult: Equatable, Sendable {
        case found(WalletRecord)
        case notConfigured
        case ambiguous
        case unknown
    }

    func wallets() -> [WalletRecord] {
        guard let data = defaults.data(forKey: Self.walletsKey),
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

    func save(_ wallets: [WalletRecord]) {
        guard let data = try? JSONEncoder().encode(wallets) else { return }
        defaults.set(data, forKey: Self.walletsKey)
    }

    func upsert(_ record: WalletRecord) {
        var list = wallets()
        if let index = list.firstIndex(where: { $0.id == record.id }) {
            list[index] = record
        } else {
            list.append(record)
        }
        save(list)
    }

    func remove(id: UUID) {
        save(wallets().filter { $0.id != id })
    }

    func resolve(_ selector: String?) -> ResolveResult {
        Self.resolve(selector, in: wallets())
    }

    static func resolve(_ selector: String?, in list: [WalletRecord]) -> ResolveResult {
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

    private struct LenientRecord: Decodable {
        let record: WalletRecord?

        init(from decoder: Decoder) throws {
            record = try? WalletRecord(from: decoder)
        }
    }
}
