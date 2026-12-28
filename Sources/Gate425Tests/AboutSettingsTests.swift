import AppKit
import BuildInfo
import SwiftUI
import Testing
@testable import Gate425

/// Settings › About: the tab tag, build copy payload and light/dark PNG renders.
/// Files under NSTemporaryDirectory.
@MainActor
struct AboutSettingsTests {
    @Test func aboutTabResolves() {
        #expect(SettingsTab.resolvedRawValue("about") == SettingsTab.about.rawValue)
        #expect(SettingsTab.visibleTabs(mode: .gate).last == .about)
        #expect(SettingsTab.visibleTabs(mode: .relay).last == .about)
    }

    @Test func linksThePublicRepository() {
        #expect(AboutSettingsView.repositoryURL == URL(string: "https://github.com/venus-8/gate425"))
        let info = BuildInfo(
            appName: "Gate425", marketingVersion: "1.2.3", buildNumber: "45", gitRevision: "abc1234")
        let displayed = AboutSettingsView.buildString(for: info)
        let pasteboard = NSPasteboard(name: NSPasteboard.Name("gate425-about-build-test"))
        pasteboard.clearContents()

        #expect(VersionClipboard.copy(displayed, to: pasteboard))
        #expect(pasteboard.string(forType: .string) == displayed)
        #expect(AboutSettingsView.keySealingDescription(biometryAvailable: true) == "Secure Enclave with Touch ID")
        #expect(AboutSettingsView.keySealingDescription(biometryAvailable: false) == "macOS password")
    }

    @Test func rendersAboutPaneLightAndDark() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-about-531", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let info = BuildInfo(
            appName: "Gate425", marketingVersion: "1.2.3", buildNumber: "45", gitRevision: "abc1234")

        for (name, scheme) in [("light", ColorScheme.light), ("dark", ColorScheme.dark)] {
            let url = dir.appendingPathComponent("settings-about-\(name).png")
            try SettingsRender.write(
                AboutSettingsView(info: info).content
                    .frame(width: Theme.Layout.settingsWindowMinWidth, height: Theme.Layout.settingsWindowMinHeight, alignment: .top),
                scheme: scheme,
                to: url
            )
            print("gate425-about-531 png: \(url.path)")
        }
    }
}
