import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Settings › Remote Macs and the Mac pairing window.
/// Files under NSTemporaryDirectory (never under ~/git).
@MainActor
struct RemoteMacsSettingsRenderTests {
    @Test func rendersRemoteMacsWithOneRelayAndPairingCodeLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-remote-macs-10", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        // Fixed 2026 date (not epoch 1_700_000_000 / 2023).
        let now = Date(timeIntervalSince1970: 1_796_083_200) // 2026-12-01 00:00:00 UTC
        let pairedAt = Date(timeIntervalSince1970: 1_775_000_000) // 2026-04-01-ish
        let relay = RemoteMacSettingsRowModel(
            relayID: UUID(uuidString: "11111111-2222-3333-4444-555555555555")!,
            name: "gate425 on mini",
            pairedAt: pairedAt
        )

        let listView = RemoteMacsSettingsContent(
            relays: [relay],
            maximumPaired: ApprovalPairing.maximumPairedRelays,
            pairing: .idle,
            pairingNotice: nil,
            displayedCode: nil,
            now: now,
            onPair: {},
            onRemove: { _ in },
            onMatch: {},
            onMismatch: {},
            onCancelPairing: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        // peerName set: confirm arrived before grant; code fixture also shows Tries left.
        let pairingWindow = GateRelayCoordinator.PairingWindowState(
            deadline: now.addingTimeInterval(90),
            remainingAttempts: 2,
            code: "1234 5678",
            comparisonDeadline: now.addingTimeInterval(45),
            answered: false,
            peerName: "gate425 on mini"
        )
        let pairingView = RemoteMacsSettingsContent(
            relays: [],
            maximumPaired: ApprovalPairing.maximumPairedRelays,
            pairing: .open(pairingWindow),
            pairingNotice: nil,
            displayedCode: "1234 5678",
            now: now,
            onPair: {},
            onRemove: { _ in },
            onMatch: {},
            onMismatch: {},
            onCancelPairing: {},
            scrolls: false
        )
        .frame(width: Theme.Layout.settingsWindowMinWidth)

        let cases: [(name: String, view: AnyView)] = [
            ("remote-macs-one-relay", AnyView(listView)),
            ("remote-macs-pairing-code", AnyView(pairingView)),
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
            print("gate425-remote-macs-10 png: \(path)")
        }
    }
}
