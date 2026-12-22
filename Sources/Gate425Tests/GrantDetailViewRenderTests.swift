import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// Renders screen 2d without ScrollView (ImageRenderer skips ScrollView content).
@MainActor
struct GrantDetailViewRenderTests {
    @Test func rendersLightAndDarkWithReasonAndChain() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-grant-detail", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        // Relative to render now: design "Active (8280 s left)", issued 6120 s ago (TTL 14400 s).
        let now = Date()
        let issued = now.addingTimeInterval(-(1 * 3600 + 42 * 60))
        let expires = now.addingTimeInterval(2 * 3600 + 18 * 60)
        let grant = GrantSummary(
            id: UUID(uuidString: "9F4A2C1E-0000-4000-8000-000000000001")!,
            clientProduct: "claude",
            clientName: "Claude Code",
            owner: "acme-org",
            issuedAt: issued,
            expiresAt: expires,
            repositories: ["api-server"],
            permissions: [
                "contents": "write",
                "pull_requests": "write",
                "workflows": "read",
            ],
            processChain: "launchd → zsh → node (claude)",
            unverifiedReason: "Fix pagination cursor in /v2/orders and open PR",
            approvedVia: .touchID,
            ttlHours: 4
        )

        var written: [String] = []
        for (name, scheme) in [("light", ColorScheme.light), ("dark", .dark)] {
            let view = VStack(alignment: .leading, spacing: 0) {
                GrantDetailHeader(grant: grant, onBack: {}, onEnd: {})
                GrantDetailContent(grant: grant)
                    .padding(Theme.Spacing.gutterXL)
            }
            .environment(\.colorScheme, scheme)
            .frame(width: Theme.Layout.grantsWindowMinWidth)
            .background(Theme.Colors.surface)

            let renderer = ImageRenderer(content: view)
            renderer.scale = 2
            let image = renderer.nsImage
            #expect(image != nil)
            let nsImage = try #require(image)
            let tiff = try #require(nsImage.tiffRepresentation)
            let rep = try #require(NSBitmapImageRep(data: tiff))
            let png = try #require(rep.representation(using: .png, properties: [:]))
            let url = dir.appendingPathComponent("\(name).png")
            try png.write(to: url)
            written.append(url.path)
            // Body must be present: ScrollView-less render is taller than the header alone.
            #expect(nsImage.size.height > 120)
        }
        for path in written {
            #expect(FileManager.default.fileExists(atPath: path))
            print("gate425-grant-detail png: \(path)")
        }
    }
}
