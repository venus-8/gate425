import Foundation

/// What the owner chose for a GitHub App's avatar on the import and avatar sheets.
enum AvatarPick: Equatable {
    case skipped
    case loading
    case ready(Data)
    case unavailable

    var data: Data? {
        if case .ready(let data) = self { return data }
        return nil
    }
}

/// Form state of the Add / Replace GitHub App sheet.
///
/// Picking the key file only remembers it. Nothing touches the vault (and so no Touch ID) until
/// `submit()`, which the primary button calls, so the avatar and the other fields can be set
/// after the key is chosen.
@MainActor
final class GitHubAppImportModel: ObservableObject {
    typealias Importer = (_ keyFile: URL, _ appID: String, _ alias: String, _ replacing: GitHubAppRecord.ID?) async throws -> GitHubAppRecord

    @Published var appID: String
    @Published var alias: String
    @Published var avatarPick: AvatarPick = .skipped
    @Published private(set) var keyFile: URL?
    @Published private(set) var isImporting = false
    @Published var errorMessage: String?

    let replacing: GitHubAppRecord?
    private let importer: Importer
    private var keyFileScoped = false

    init(replacing: GitHubAppRecord?, importer: @escaping Importer) {
        self.replacing = replacing
        self.importer = importer
        appID = replacing?.appID ?? ""
        alias = replacing?.alias ?? ""
    }

    var trimmedAppID: String { appID.trimmingCharacters(in: .whitespacesAndNewlines) }

    /// The App needs a name of the owner's, so it can be told apart from another Mac's.
    var canSubmit: Bool {
        !isImporting && !trimmedAppID.isEmpty && keyFile != nil
            && !alias.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Remembers the chosen file. Does not read it and does not import.
    func pickKey(_ url: URL) {
        releaseKeyFile()
        keyFile = url
        keyFileScoped = url.startAccessingSecurityScopedResource()
        errorMessage = nil
    }

    func releaseKeyFile() {
        if keyFileScoped { keyFile?.stopAccessingSecurityScopedResource() }
        keyFileScoped = false
    }

    /// Runs the import. Returns the record and the avatar bytes to store, or `nil` after setting
    /// `errorMessage`.
    func submit(describe: (Error) -> String) async -> (record: GitHubAppRecord, avatar: Data?)? {
        guard canSubmit, let keyFile else { return nil }
        isImporting = true
        defer { isImporting = false }
        do {
            let record = try await importer(keyFile, appID, alias, replacing?.id)
            releaseKeyFile()
            return (record, avatarPick.data)
        } catch {
            errorMessage = describe(error)
            return nil
        }
    }
}
