import AppKit

/// The one folder picker for `delivery=file`: Settings › MCP and the first-launch window.
@MainActor
enum TokenFolderPicker {
    enum Outcome: Equatable {
        case cancelled
        case chosen
        /// Access to the picked folder could not be kept.
        case failed
    }

    /// Runs the open panel and keeps the picked folder. A nil `directory` leaves the panel where
    /// the system puts it.
    static func run(_ store: TokenFolderStore, startingAt directory: URL? = nil) -> Outcome {
        let panel = NSOpenPanel()
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        panel.message = String(localized: "Choose a folder your AI agent can read.")
        panel.prompt = String(localized: "Choose")
        if let directory { panel.directoryURL = directory }
        guard panel.runModal() == .OK, let url = panel.url else { return .cancelled }
        do {
            try store.choose(url)
            return .chosen
        } catch {
            return .failed
        }
    }

    /// The account's home folder. The sandbox points `NSHomeDirectory()` at the app container;
    /// the open panel runs outside the sandbox and can start in the real one.
    static var userHomeDirectory: URL? {
        guard let directory = getpwuid(getuid())?.pointee.pw_dir else { return nil }
        return URL(fileURLWithPath: String(cString: directory), isDirectory: true)
    }
}
