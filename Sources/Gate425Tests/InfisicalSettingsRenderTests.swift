import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Settings › Infisical. Light theme only.
/// Files under NSTemporaryDirectory (never under ~/git).
@MainActor
struct InfisicalSettingsRenderTests {
    @Test func rendersTwoIdentitiesAndEmptyStateLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-infisical-settings-146", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let now = Date(timeIntervalSince1970: 1_796_083_200) // 2026-12-01 00:00:00 UTC
        let idA = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!
        let idB = UUID(uuidString: "BBBBBBBB-CCCC-DDDD-EEEE-FFFFFFFFFFFF")!
        let identities = [
            InfisicalIdentityRecord(
                id: idA,
                alias: "prod-ci",
                displayHost: "https://app.infisical.com",
                keychainAccount: InfisicalIdentityRecord.keychainAccount(for: idA),
                importedAt: now.addingTimeInterval(-86400 * 3)
            ),
            InfisicalIdentityRecord(
                id: idB,
                alias: nil,
                displayHost: "https://infisical.example:8443",
                keychainAccount: InfisicalIdentityRecord.keychainAccount(for: idB),
                importedAt: now.addingTimeInterval(-3600)
            ),
        ]

        let listView = InfisicalSettingsContent(
            identities: identities,
            statusMessage: nil,
            statusIsError: false,
            scrolls: false,
            onAdd: {},
            onReplace: { _ in },
            onRename: { _ in },
            onRemove: { _ in }
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        let emptyView = InfisicalSettingsContent(
            identities: [],
            statusMessage: nil,
            statusIsError: false,
            scrolls: false,
            onAdd: {},
            onReplace: { _ in },
            onRename: { _ in },
            onRemove: { _ in }
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        let cases: [(name: String, view: AnyView)] = [
            ("infisical-two-identities", AnyView(listView)),
            ("infisical-empty", AnyView(emptyView)),
        ]

        var written: [String] = []
        for item in cases {
            let wrapped = item.view
                .environment(\.colorScheme, .light)
                .background(Theme.Colors.surface)
            let renderer = ImageRenderer(content: wrapped)
            renderer.scale = 2
            let image = renderer.nsImage
            #expect(image != nil)
            let nsImage = try #require(image)
            let tiff = try #require(nsImage.tiffRepresentation)
            let rep = try #require(NSBitmapImageRep(data: tiff))
            let png = try #require(rep.representation(using: .png, properties: [:]))
            let url = dir.appendingPathComponent("\(item.name).png")
            try png.write(to: url)
            written.append(url.path)
        }
        for path in written {
            #expect(FileManager.default.fileExists(atPath: path))
            print("gate425-infisical-settings-146 png: \(path)")
        }
    }
}
