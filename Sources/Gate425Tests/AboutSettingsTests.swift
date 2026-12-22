import AppKit
import BuildInfo
import SwiftUI
import Testing
@testable import Gate425

/// Settings › About (#531): the tab tag, the repository link and light/dark PNG renders.
/// Files under NSTemporaryDirectory.
@MainActor
struct AboutSettingsTests {
    @Test func aboutTabResolves() {
        #expect(SettingsTab.resolvedRawValue("about") == SettingsTab.about.rawValue)
        #expect(SettingsTab.visibleTabs(mode: .gate).last == .about)
        #expect(SettingsTab.visibleTabs(mode: .relay).last == .about)
    }

    @Test func linksThePublicRepository() {
        let link = AboutSettingsView.repositoryLink
        #expect(String(link.characters) == "https://github.com/venus-8/gate425")
        #expect(link.runs.map(\.link) == [URL(string: "https://github.com/venus-8/gate425")])
    }

    @Test func rendersAboutPaneLightAndDark() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-about-531", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let info = BuildInfo(
            appName: "Gate425", marketingVersion: "1.2.3", buildNumber: "45", gitRevision: "abc1234")

        for (name, scheme) in [("light", ColorScheme.light), ("dark", ColorScheme.dark)] {
            let view = AboutSettingsView(info: info)
                .frame(
                    width: Theme.Layout.settingsWindowMinWidth,
                    height: Theme.Layout.settingsWindowMinHeight
                )
                .environment(\.colorScheme, scheme)
            let renderer = ImageRenderer(content: view)
            renderer.scale = 2
            // Dynamic Theme colors follow the drawing appearance, not only the environment.
            let appearance = try #require(NSAppearance(named: scheme == .dark ? .darkAqua : .aqua))
            var image: NSImage?
            appearance.performAsCurrentDrawingAppearance {
                image = renderer.nsImage
            }
            let tiff = try #require(image?.tiffRepresentation)
            let rep = try #require(NSBitmapImageRep(data: tiff))
            let png = try #require(rep.representation(using: .png, properties: [:]))
            let url = dir.appendingPathComponent("settings-about-\(name).png")
            try png.write(to: url)
            #expect(FileManager.default.fileExists(atPath: url.path))
            print("gate425-about-531 png: \(url.path)")
        }
    }
}
