import AppKit
import Foundation
import SwiftUI
import Testing
@testable import Gate425

/// The first-launch token folder window (#552): when it shows, and that any close ends it for good.
@MainActor
struct TokenFolderPromptTests {
    /// A throwaway defaults suite with a folder store whose bookmarks are plain paths.
    @MainActor
    private final class Sandbox {
        let suite = "test.gate425.tokenFolderPrompt.\(UUID().uuidString)"
        let defaults: UserDefaults
        let folders: TokenFolderStore
        private(set) var fronted = 0

        init() {
            defaults = UserDefaults(suiteName: suite)!
            folders = TokenFolderStore(
                defaults: defaults,
                bookmarks: TokenFolderBookmarks(
                    create: { Data($0.path.utf8) },
                    resolve: { (URL(fileURLWithPath: String(decoding: $0, as: UTF8.self)), false) },
                    startAccess: { _ in true },
                    stopAccess: { _ in }
                )
            )
        }

        func prompt() -> TokenFolderPromptWindow {
            TokenFolderPromptWindow(folders: folders, defaults: defaults) { [weak self] _ in self?.fronted += 1 }
        }

        func remove() { defaults.removePersistentDomain(forName: suite) }
    }

    @Test func showsOnlyWithoutAFolderAndOnlyOnce() {
        let sandbox = Sandbox()
        defer { sandbox.remove() }

        #expect(TokenFolderPrompt.shouldShow(folder: .notChosen, defaults: sandbox.defaults))
        #expect(!TokenFolderPrompt.shouldShow(folder: .chosen(path: "/tmp"), defaults: sandbox.defaults))
        #expect(!TokenFolderPrompt.shouldShow(folder: .unavailable, defaults: sandbox.defaults))

        TokenFolderPrompt.markShown(sandbox.defaults)
        #expect(!TokenFolderPrompt.shouldShow(folder: .notChosen, defaults: sandbox.defaults))
    }

    @Test func aChosenFolderOpensNoWindow() throws {
        let sandbox = Sandbox()
        defer { sandbox.remove() }
        try sandbox.folders.choose(FileManager.default.temporaryDirectory)

        let prompt = sandbox.prompt()
        prompt.showIfNeeded()

        #expect(prompt.window == nil)
        #expect(sandbox.fronted == 0)
    }

    @Test func closingTheWindowEndsItForTheInstallation() {
        let sandbox = Sandbox()
        defer { sandbox.remove() }

        let prompt = sandbox.prompt()
        prompt.showIfNeeded()
        prompt.showIfNeeded()
        #expect(prompt.window?.identifier == TokenFolderPromptWindow.windowIdentifier)
        #expect(sandbox.fronted == 1)
        #expect(!sandbox.defaults.bool(forKey: TokenFolderPrompt.shownKey))

        prompt.window?.close()
        #expect(prompt.window == nil)
        #expect(sandbox.defaults.bool(forKey: TokenFolderPrompt.shownKey))

        let nextLaunch = sandbox.prompt()
        nextLaunch.showIfNeeded()
        #expect(nextLaunch.window == nil)
    }

    @Test func quittingWithTheWindowOpenCountsAsClosed() {
        let sandbox = Sandbox()
        defer { sandbox.remove() }

        let unopened = sandbox.prompt()
        unopened.applicationWillTerminate()
        #expect(!sandbox.defaults.bool(forKey: TokenFolderPrompt.shownKey))

        let prompt = sandbox.prompt()
        prompt.showIfNeeded()
        prompt.applicationWillTerminate()
        #expect(sandbox.defaults.bool(forKey: TokenFolderPrompt.shownKey))
        prompt.window?.close()
    }

    @Test func rendersInLightAndDark() {
        for scheme in [ColorScheme.light, .dark] {
            let view = TokenFolderPromptView(choose: { .cancelled }, later: {})
                .environment(\.colorScheme, scheme)
            #expect(ImageRenderer(content: view).nsImage != nil)
        }
    }
}
