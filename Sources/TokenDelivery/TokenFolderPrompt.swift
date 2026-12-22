import Foundation

/// Whether the first-launch token folder window is shown (#552). Once per installation: the flag
/// is set however the window is closed, and a chosen folder (usable or not) never shows it.
enum TokenFolderPrompt {
    static let shownKey = "tokenFolderPromptShown"

    static func shouldShow(folder: TokenFolderState, defaults: UserDefaults) -> Bool {
        folder == .notChosen && !defaults.bool(forKey: shownKey)
    }

    static func markShown(_ defaults: UserDefaults) {
        defaults.set(true, forKey: shownKey)
    }
}
