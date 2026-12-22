import AppKit
import SwiftUI

/// Owns the first-launch token folder window (#552). A plain, non-modal window: agent requests
/// and approval sheets are served while it is open.
@MainActor
final class TokenFolderPromptWindow: NSObject, NSWindowDelegate {
    static let windowIdentifier = NSUserInterfaceItemIdentifier("tokenFolderPrompt")

    private let folders: TokenFolderStore
    private let defaults: UserDefaults
    private let front: @MainActor (NSWindow) -> Void
    private(set) var window: NSWindow?

    init(
        folders: TokenFolderStore,
        defaults: UserDefaults = AppDefaults.standard,
        front: @escaping @MainActor (NSWindow) -> Void = TokenFolderPromptWindow.bringToFront
    ) {
        self.folders = folders
        self.defaults = defaults
        self.front = front
    }

    func showIfNeeded() {
        guard window == nil, TokenFolderPrompt.shouldShow(folder: folders.state(), defaults: defaults)
        else { return }
        let content = NSHostingController(rootView: TokenFolderPromptView(
            choose: { [weak self] in self?.choose() ?? .cancelled },
            later: { [weak self] in self?.window?.close() }
        ))
        let window = NSWindow(contentViewController: content)
        window.styleMask = [.titled, .closable]
        window.title = String(localized: "Token Folder")
        window.identifier = Self.windowIdentifier
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.setContentSize(content.view.fittingSize)
        window.center()
        self.window = window
        front(window)
    }

    /// Quitting with the window open closes it too, without a `windowWillClose`.
    func applicationWillTerminate() {
        if window != nil { TokenFolderPrompt.markShown(defaults) }
    }

    func windowWillClose(_ notification: Notification) {
        TokenFolderPrompt.markShown(defaults)
        window = nil
    }

    private func choose() -> TokenFolderPicker.Outcome {
        let outcome = TokenFolderPicker.run(folders, startingAt: TokenFolderPicker.userHomeDirectory)
        if outcome == .chosen { window?.close() }
        return outcome
    }

    /// Above the main window that opens at the same launch, also when the system declines the
    /// activation (see `MainWindowPresenter.show`).
    private static func bringToFront(_ window: NSWindow) {
        NSApp.activate()
        if !NSApp.isActive {
            let configuration = NSWorkspace.OpenConfiguration()
            configuration.activates = true
            NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration)
        }
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
    }
}
