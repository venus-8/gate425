import Foundation

/// Loads the signed-bundle `policy.json`. Any missing file or decode error yields
/// `PolicyDocument.denyAll` — no policy means no grant can be issued (zero TTLs).
enum PolicyLoader {
    static let resourceName = "policy"
    static let resourceExtension = "json"

    /// Decode from raw bytes. Malformed or incomplete JSON → deny-all.
    static func load(data: Data) -> PolicyDocument {
        do {
            return try JSONDecoder().decode(PolicyDocument.self, from: data)
        } catch {
            return .denyAll
        }
    }

    /// Read `policy.json` from the app bundle. Missing resource or decode error → deny-all.
    static func load(from bundle: Bundle) -> PolicyDocument {
        guard let url = bundle.url(forResource: resourceName, withExtension: resourceExtension) else {
            return .denyAll
        }
        guard let data = try? Data(contentsOf: url) else {
            return .denyAll
        }
        return load(data: data)
    }
}
