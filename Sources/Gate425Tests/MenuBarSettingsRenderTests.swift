import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// Light and dark Settings pane renders. Files under NSTemporaryDirectory.
@MainActor
struct MenuBarSettingsRenderTests {
    @Test func rendersSettingsPanesLightAndDark() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-menubar-settings-72", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let appDelegate = Gate425AppDelegate()
        let sources = sourceFixture
        let member = SettingsSourceDescriptor(id: UUID(), kind: .kv, displayName: "Staging secrets")
        let storage = SettingsSourceDescriptor(id: UUID(), kind: .aws, displayName: "Build storage")
        let labelEditor = LabelEditor(
            group: SourceGroup(label: "Automation", risk: .ordinary, sourceIDs: [member.id]),
            rows: [member, storage], highRiskIDs: [], store: SourceGroupSettingsStore(), scrolls: false
        )
        let cases: [(name: String, view: AnyView)] = [
            ("settings-sources", AnyView(sources)),
            ("settings-sources-inventory", AnyView(sources.inventory)),
            ("settings-labels", AnyView(LabelsSettingsView(appDelegate: appDelegate, scrolls: false))),
            ("settings-edit-label", AnyView(labelEditor)),
            ("settings-gate-relays", AnyView(GateModeSettingsView(
                appDelegate: appDelegate, includeRemoteMacs: true, scrolls: false
            ))),
            ("settings-backup", AnyView(BackupTabView(appDelegate: appDelegate, scrolls: false))),
            ("settings-grants", AnyView(GrantsTTLSettingsContent(
                minSeconds: .constant(3_600),
                maxSeconds: .constant(14_400),
                highRiskSeconds: .constant(HighRiskGrantDuration.defaultSeconds),
                r2Seconds: .constant(R2CredentialMinutes.defaultSeconds),
                policyCeilingSeconds: 28_800,
                r2PolicyCeilingSeconds: 43_200,
                scrolls: false
            ))),
            ("settings-mcp", AnyView(MCPToolsView(scrolls: false))),
        ]

        for (appearance, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            for item in cases {
                let url = dir.appendingPathComponent("\(item.name)-\(appearance).png")
                try SettingsRender.write(
                    item.view.frame(width: Theme.Layout.settingsWindowMinWidth),
                    scheme: scheme,
                    to: url
                )
                print("gate425-menubar-settings-72 png: \(url.path)")
            }
        }
    }

    private var sourceFixture: SourcesSettingsContent {
        let id = UUID(uuidString: "7F3A9CB1-CF5E-4222-B07D-79D595831823")!
        let kv = KVSourceRecord(
            id: id, name: "Staging secrets", keyNames: ["SERVICE_TOKEN"],
            keychainAccount: KVSourceRecord.keychainAccount(for: id), createdAt: .distantPast, updatedAt: .distantPast
        )
        let row = SourceRowModel(
            id: .kv(id), title: kv.name, kind: .kv, subtitle: "",
            avatar: nil, githubApp: nil, kubernetes: nil, infisical: nil, aws: nil, kv: kv
        )
        return SourcesSettingsContent(
            filter: .constant(.all), rows: [row], checkingGitHubID: nil, checkingKVID: nil,
            statusMessage: nil, statusIsError: false, biometryAvailable: true, onAdd: {},
            onEditLabel: { _ in }, onCheckGitHub: { _ in }, onRenameGitHub: { _ in },
            onReplaceGitHub: { _ in }, onRemoveGitHub: { _ in }, onRenameKubernetes: { _ in },
            onReplaceKubernetes: { _ in }, onRemoveKubernetes: { _ in }, onRenameInfisical: { _ in },
            onReplaceInfisical: { _ in }, onRemoveInfisical: { _ in }, onEditAWS: { _ in },
            onRemoveAWS: { _ in }, onCheckKV: { _ in }, onEditKV: { _ in }, onRemoveKV: { _ in },
            scrolls: false
        )
    }
}

@MainActor
enum SettingsRender {
    static func write(_ view: some View, scheme: ColorScheme, to url: URL) throws {
        let bitmap = try bitmap(view, scheme: scheme)
        try #require(containsMultipleColors(bitmap), "Rendered \(url.lastPathComponent) in a single color")
        let png = try #require(bitmap.representation(using: .png, properties: [:]))
        try png.write(to: url)
    }

    static func bitmap(_ view: some View, scheme: ColorScheme) throws -> NSBitmapImageRep {
        let wrapped = view.background(Theme.Colors.surface).environment(\.colorScheme, scheme)
        let renderer = ImageRenderer(content: wrapped)
        renderer.scale = 2
        let appearance = try #require(NSAppearance(named: scheme == .dark ? .darkAqua : .aqua))
        var image: NSImage?
        appearance.performAsCurrentDrawingAppearance { image = renderer.nsImage }
        let tiff = try #require(image?.tiffRepresentation)
        return try #require(NSBitmapImageRep(data: tiff))
    }

    private static func containsMultipleColors(_ bitmap: NSBitmapImageRep) -> Bool {
        guard bitmap.pixelsWide > 0, bitmap.pixelsHigh > 0 else { return false }
        let first = bitmap.colorAt(x: 0, y: 0)
        for y in 0..<bitmap.pixelsHigh {
            for x in 0..<bitmap.pixelsWide where bitmap.colorAt(x: x, y: y) != first {
                return true
            }
        }
        return false
    }
}
