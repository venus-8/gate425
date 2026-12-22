import Foundation

/// Purge of expired token files: once at launch, then on a timer while the app runs.
/// Cancel on terminate.
enum TokenPurgeLoop {
    static let interval: Duration = .seconds(5 * 60)

    static func start(folders: TokenFolderStore) -> Task<Void, Never> {
        Task {
            while !Task.isCancelled {
                folders.purgeExpired(now: Date())
                do {
                    try await Task.sleep(for: interval)
                } catch {
                    return
                }
            }
        }
    }
}
