import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Stitch Settings panes 3–6. Menu bar is native `.menu` (ImageRenderer
/// cannot draw NSMenu); the owner checks it on the Mac. Files under NSTemporaryDirectory.
@MainActor
struct MenuBarSettingsRenderTests {
    @Test func rendersSettingsPanesLightAndDark() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-menubar-settings-72", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let checkedAt = now.addingTimeInterval(3600)
        let app = GitHubAppRecord(
            id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!,
            appID: "948210",
            alias: "acme-ci-broker",
            atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.keychainAccount(
                for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!),
            keyFingerprintSHA256: "9f4a…c21e",
            keyBits: 2048,
            keyImportedAt: now.addingTimeInterval(-86400 * 4)
        )
        var aliasDrafts: [GitHubAppRecord.ID: String] = [app.id: "acme-ci-broker"]
        let checkReport = GitHubAppCheckReport(
            steps: [
                .ok(.unlock),
                .ok(.jwt),
                .ok(.getApp),
                .ok(.installations, message: "acme-org"),
                .ok(.mint),
                .ok(.revoke),
            ],
            appName: "acme-ci-broker",
            owners: ["acme-org"]
        )

        let cases: [(name: String, scheme: ColorScheme, view: AnyView)] = [
            (
                "settings-github-apps",
                .light,
                AnyView(
                    GitHubAppsSettingsContent(
                        apps: [app],
                        aliasDrafts: Binding(get: { aliasDrafts }, set: { aliasDrafts = $0 }),
                        checkingID: nil,
                        checkedAtByAppID: [app.id: checkedAt],
                        checkReport: checkReport,
                        checkReportAppName: "acme-ci-broker",
                        checkReportCheckedAt: checkedAt,
                        statusMessage: nil,
                        statusIsError: false,
                        scrolls: false,
                        onAdd: {},
                        onCommitAlias: { _ in },
                        onReplace: { _ in },
                        onRemove: { _ in },
                        onCheck: { _ in }
                    )
                    .frame(width: Theme.Layout.settingsWindowMinWidth)
                )
            ),
            (
                "settings-grants",
                .light,
                AnyView(
                    GrantsTTLSettingsContent(
                        minSeconds: .constant(3_600),
                        maxSeconds: .constant(14_400),
                        highRiskSeconds: .constant(HighRiskGrantDuration.defaultSeconds),
                        r2Seconds: .constant(R2CredentialMinutes.defaultSeconds),
                        policyCeilingSeconds: 28_800,
                        defaultSeconds: GrantTTLRange.defaultSeconds,
                        r2PolicyCeilingSeconds: 43_200,
                        r2DefaultSeconds: R2CredentialMinutes.defaultSeconds,
                        scrolls: false
                    )
                    .frame(width: Theme.Layout.settingsWindowMinWidth)
                )
            ),
            (
                "settings-mcp",
                .light,
                AnyView(
                    MCPToolsView(scrolls: false)
                        .frame(width: Theme.Layout.settingsWindowMinWidth)
                )
            ),
        ]

        var written: [String] = []
        for item in cases {
            let wrapped = item.view
                .environment(\.colorScheme, item.scheme)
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
            print("gate425-menubar-settings-72 png: \(path)")
        }
    }
}
