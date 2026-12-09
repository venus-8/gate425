import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Stitch 1r relay main window. Light theme only; files under NSTemporaryDirectory.
@MainActor
struct RelayMainWindowRenderTests {
    @Test func rendersConnectedWaitingAndBothEmptyStatesLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-relay-main-window-162", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        // Fixed "now" so elapsed / expiry match the Stitch frame (12 s waiting, 3 h 12 m left).
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let waiting = RelayForwardedCall(
            id: "w1",
            clientLabel: "claude",
            providerLabel: "GitHub",
            op: AgentOp.githubToken,
            summary: "gate425 · contents: read",
            reason: "relay live check",
            startedAt: now.addingTimeInterval(-12),
            outcome: nil,
            endedAt: nil
        )
        let recent = [
            RelayForwardedCall(
                id: "r1",
                clientLabel: "claude",
                providerLabel: "GitHub",
                op: AgentOp.githubToken,
                summary: "gate425 · contents: read",
                reason: nil,
                startedAt: now.addingTimeInterval(-120),
                outcome: .served,
                endedAt: now.addingTimeInterval(-60)
            ),
            RelayForwardedCall(
                id: "r2",
                clientLabel: "claude",
                providerLabel: "GitHub",
                op: AgentOp.githubToken,
                summary: "gate425 · contents: write",
                reason: nil,
                startedAt: now.addingTimeInterval(-180),
                outcome: .denied,
                endedAt: now.addingTimeInterval(-90)
            ),
            RelayForwardedCall(
                id: "r3",
                clientLabel: "claude",
                providerLabel: "GitHub",
                op: AgentOp.githubToken,
                summary: "gate425",
                reason: nil,
                startedAt: now.addingTimeInterval(-300),
                outcome: .gateUnreachable,
                endedAt: now.addingTimeInterval(-240)
            ),
        ]
        let hostGrant = RelayHostGrantRow(
            id: UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE")!,
            provider: .github,
            callerClassLabel: "AI agents",
            ownerOrIdentity: "acme",
            expiresAt: now.addingTimeInterval(3 * 3600 + 12 * 60)
        )

        let cases: [(name: String, view: AnyView)] = [
            (
                "connected-waiting-login-recent-light",
                AnyView(
                    RelayMainWindowContent(
                        gateName: "gate425 on m4a4",
                        reachability: .connected,
                        waiting: [waiting],
                        recent: recent,
                        hostGrants: [hostGrant],
                        now: now
                    )
                    .frame(width: Theme.Layout.grantsWindowMinWidth, height: 520)
                )
            ),
            (
                "not-paired-light",
                AnyView(
                    RelayMainWindowContent(
                        gateName: nil,
                        reachability: .unpaired,
                        waiting: [],
                        recent: [],
                        hostGrants: [],
                        now: now
                    )
                    .frame(width: Theme.Layout.grantsWindowMinWidth, height: 420)
                )
            ),
            (
                "no-requests-yet-light",
                AnyView(
                    RelayMainWindowContent(
                        gateName: "gate425 on m4a4",
                        reachability: .connecting,
                        waiting: [],
                        recent: [],
                        hostGrants: [],
                        now: now
                    )
                    .frame(width: Theme.Layout.grantsWindowMinWidth, height: 420)
                )
            ),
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
            print("gate425-relay-main-window-162 png: \(path)")
        }
    }
}
