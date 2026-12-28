import CryptoKit
import Foundation

struct BackupExportMetadata: Codable, Equatable {
    let date: Date
    let sha256: String

    init(file: Data, date: Date = Date()) {
        self.date = date
        self.sha256 = SHA256.hash(data: file).map { String(format: "%02x", $0) }.joined()
    }

    var displayChecksum: String { "sha256:\(sha256.prefix(12))" }

    private static let key = "backup.lastExportMetadata"

    static func load(defaults: UserDefaults = AppDefaults.standard) -> Self? {
        guard let data = defaults.data(forKey: key) else { return nil }
        return try? JSONDecoder().decode(Self.self, from: data)
    }

    func save(defaults: UserDefaults = AppDefaults.standard) {
        guard let data = try? JSONEncoder().encode(self) else { return }
        defaults.set(data, forKey: Self.key)
    }
}
