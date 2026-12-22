import Foundation

/// The bookmark calls behind `TokenFolderStore`. Tests inject their own.
struct TokenFolderBookmarks: Sendable {
    var create: @Sendable (URL) throws -> Data
    var resolve: @Sendable (Data) throws -> (url: URL, isStale: Bool)
    var startAccess: @Sendable (URL) -> Bool
    var stopAccess: @Sendable (URL) -> Void

    /// App-scoped security-scoped bookmarks: the folder the person picked stays reachable
    /// from the sandboxed app across launches.
    static let securityScoped = TokenFolderBookmarks(
        create: {
            try $0.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
        },
        resolve: { data in
            var isStale = false
            let url = try URL(
                resolvingBookmarkData: data,
                options: [.withSecurityScope, .withoutUI],
                relativeTo: nil,
                bookmarkDataIsStale: &isStale
            )
            return (url, isStale)
        },
        startAccess: { $0.startAccessingSecurityScopedResource() },
        stopAccess: { $0.stopAccessingSecurityScopedResource() }
    )
}

enum TokenFolderError: Error, Equatable {
    case notChosen
    /// Non-secret reason the chosen folder cannot be used.
    case unavailable(String)
}

/// What Settings shows.
enum TokenFolderState: Equatable {
    case notChosen
    case chosen(path: String)
    case unavailable
}

/// The folder the person chose for `delivery=file`, kept as a bookmark in defaults. Token files
/// go into its `gate425-tokens` subfolder.
struct TokenFolderStore: @unchecked Sendable {
    static let bookmarkKey = "tokenFolderBookmark"
    static let subfolderName = "gate425-tokens"

    private let defaults: UserDefaults
    private let bookmarks: TokenFolderBookmarks

    init(
        defaults: UserDefaults = AppDefaults.standard,
        bookmarks: TokenFolderBookmarks = .securityScoped
    ) {
        self.defaults = defaults
        self.bookmarks = bookmarks
    }

    /// Open access to the chosen folder. The caller calls `end()` when done.
    struct Access {
        let folder: URL
        let end: () -> Void

        var root: URL {
            folder.appendingPathComponent(TokenFolderStore.subfolderName, isDirectory: true)
        }
    }

    /// Access for writing. A folder in the Trash is refused: a bookmark follows a moved folder
    /// there, and no new token may go into it.
    func open() throws(TokenFolderError) -> Access {
        let access = try reach()
        guard !access.folder.pathComponents.contains(where: { $0 == ".Trash" || $0 == ".Trashes" }) else {
            access.end()
            throw .unavailable("the chosen folder is in the Trash")
        }
        return access
    }

    /// Resolves the bookmark, rewrites it when stale, and starts security-scoped access. Used
    /// directly for deletion only, which a trashed folder still needs.
    private func reach() throws(TokenFolderError) -> Access {
        guard let data = defaults.data(forKey: Self.bookmarkKey) else { throw .notChosen }
        let resolved: (url: URL, isStale: Bool)
        do {
            resolved = try bookmarks.resolve(data)
        } catch {
            throw .unavailable("the chosen folder could not be found")
        }
        let url = resolved.url
        let started = bookmarks.startAccess(url)
        let stop = bookmarks.stopAccess
        let end = { if started { stop(url) } }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory), isDirectory.boolValue
        else {
            end()
            throw .unavailable("the chosen folder could not be found")
        }
        if resolved.isStale, let fresh = try? bookmarks.create(url) {
            defaults.set(fresh, forKey: Self.bookmarkKey)
        }
        return Access(folder: url, end: end)
    }

    /// Keeps `folder`. gate425's token files in the folder it replaces are removed: the app
    /// could not purge them after the bookmark is gone.
    func choose(_ folder: URL) throws {
        let data = try bookmarks.create(folder)
        if let previous = try? reach() {
            if previous.folder.resolvingSymlinksInPath().path != folder.resolvingSymlinksInPath().path {
                MCPTokenFileDelivery(root: previous.root).removeAll()
            }
            previous.end()
        }
        defaults.set(data, forKey: Self.bookmarkKey)
    }

    func state() -> TokenFolderState {
        do {
            let access = try open()
            defer { access.end() }
            return .chosen(path: access.folder.path)
        } catch {
            return error == .notChosen ? .notChosen : .unavailable
        }
    }

    /// No folder, or an unusable one, is a no-op.
    func purgeExpired(now: Date) {
        guard let access = try? reach() else { return }
        defer { access.end() }
        MCPTokenFileDelivery(root: access.root).purgeExpired(now: now)
    }
}
