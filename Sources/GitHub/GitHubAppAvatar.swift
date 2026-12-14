import Foundation

/// Optional GitHub App icon, fetched when the owner asks on the import sheet.
///
/// GitHub serves an App icon at `https://avatars.githubusercontent.com/in/<App ID>` with no
/// credential. The App might have none, and the host might be unreachable: both are a miss.
/// A miss never blocks Seal & Import. The bytes are not secret; they live under Application
/// Support, next to the history file, keyed by the record id.
enum GitHubAppAvatar {
    static let host = "avatars.githubusercontent.com"
    /// A 128 px App icon is a few kilobytes. Anything larger is not an icon we asked for.
    static let maxBytes = 256 * 1024

    enum Outcome: Equatable, Sendable {
        case image(Data)
        case missing
    }

    /// `nil` when `appID` is not 1–20 ASCII digits. Whitespace around the field is ignored.
    static func url(appID: String) -> URL? {
        let trimmed = appID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard VaultConfig.isValidAppID(trimmed) else { return nil }
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.path = "/in/\(trimmed)"
        components.queryItems = [URLQueryItem(name: "s", value: "128")]
        return components.url
    }

    /// Downloads the icon. `missing` covers a bad id, a non-image, an oversized body, a
    /// redirect off GitHub's avatar hosts, and any transport error.
    static func fetch(appID: String, session: URLSession, maxBytes: Int = maxBytes) async -> Outcome {
        guard let url = url(appID: appID) else { return .missing }
        var request = URLRequest(url: url)
        request.setValue(GitHubAPIClient.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("image/*", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { return .missing }
            guard let responseHost = http.url?.host?.lowercased(), isAvatarHost(responseHost) else { return .missing }
            guard (200..<300).contains(http.statusCode) else { return .missing }
            guard data.count > 0, data.count <= maxBytes else { return .missing }
            guard isAcceptableImage(data, contentType: http.value(forHTTPHeaderField: "Content-Type")) else {
                return .missing
            }
            return .image(data)
        } catch {
            return .missing
        }
    }

    /// Reads an image the owner picked. `missing` for an unreadable, oversized or non-image file.
    static func load(file url: URL, maxBytes: Int = maxBytes) -> Outcome {
        guard let data = try? Data(contentsOf: url), data.count > 0, data.count <= maxBytes,
              isAcceptableImage(data, contentType: nil) else { return .missing }
        return .image(data)
    }

    private static func isAvatarHost(_ host: String) -> Bool {
        host == Self.host || host == "private-avatars.githubusercontent.com"
    }

    /// Content-Type, when GitHub sends one, must be an image. The body must also look like
    /// PNG, JPEG, GIF or WebP, so an HTML error page with a wrong type does not get stored.
    static func isAcceptableImage(_ data: Data, contentType: String?) -> Bool {
        if let contentType {
            let type = contentType.split(separator: ";").first?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased() ?? ""
            guard type.hasPrefix("image/") else { return false }
        }
        return hasImageMagic(data)
    }

    private static func hasImageMagic(_ data: Data) -> Bool {
        let bytes = [UInt8](data.prefix(12))
        if bytes.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return true }
        if bytes.starts(with: [0xFF, 0xD8, 0xFF]) { return true }
        if bytes.count >= 6 {
            let gif = String(bytes: bytes.prefix(6), encoding: .ascii)
            if gif == "GIF87a" || gif == "GIF89a" { return true }
        }
        if bytes.count >= 12,
           String(bytes: bytes.prefix(4), encoding: .ascii) == "RIFF",
           String(bytes: bytes.dropFirst(8).prefix(4), encoding: .ascii) == "WEBP" {
            return true
        }
        return false
    }
}

/// One file per GitHub App record. Not secret. Removed with the App.
struct GitHubAppAvatarStore: Sendable {
    static let didChange = Notification.Name("Gate425.gitHubAppAvatarDidChange")

    let directory: URL

    /// Application Support/`gate425`/`github-app-avatars` (the sandbox container when the app is sandboxed).
    static func applicationSupportDirectory(fileManager: FileManager = .default) throws -> URL {
        let support = try fileManager.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let directory = support
            .appendingPathComponent("gate425", isDirectory: true)
            .appendingPathComponent("github-app-avatars", isDirectory: true)
        try fileManager.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    func fileURL(for id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString.lowercased() + ".avatar", isDirectory: false)
    }

    func load(_ id: UUID) -> Data? {
        guard let data = try? Data(contentsOf: fileURL(for: id)), !data.isEmpty else { return nil }
        return data
    }

    func save(_ data: Data, for id: UUID) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try data.write(to: fileURL(for: id), options: .atomic)
        NotificationCenter.default.post(name: Self.didChange, object: nil)
    }

    /// Stores `data`, or removes the file when `data` is `nil`.
    func replace(_ data: Data?, for id: UUID) throws {
        if let data { try save(data, for: id) } else { remove(id) }
    }

    func remove(_ id: UUID) {
        try? FileManager.default.removeItem(at: fileURL(for: id))
        NotificationCenter.default.post(name: Self.didChange, object: nil)
    }
}
