import AppKit
import SwiftUI
import Testing
@testable import Gate425

/// PNG renders for Stitch 2c status strip and idle Sealed Keys body.
@MainActor
struct GrantsWindowRenderTests {
    @Test func rendersStatusStripAndIdleReadyLightAndDark() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-grants-window-81", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let one = GitHubAppRecord(
            id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!,
            appID: "948210",
            alias: "globex-ci-broker",
            atRestMode: .biometric,
            keychainAccount: GitHubAppRecord.keychainAccount(
                for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!,
                mode: .biometric
            ),
            keyFingerprintSHA256: "9f4a…c21e",
            keyBits: 2048,
            keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let three = [
            one,
            GitHubAppRecord(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000002")!,
                appID: "812044",
                alias: "personal-lab-agent",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(
                    for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000002")!,
                    mode: .biometric
                ),
                keyFingerprintSHA256: "3c81…7b09",
                keyBits: 4096,
                keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
            ),
            GitHubAppRecord(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000003")!,
                appID: "703915",
                alias: "mobile-release-bot",
                atRestMode: .phoneSealed,
                keychainAccount: GitHubAppRecord.keychainAccount(
                    for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000003")!,
                    mode: .phoneSealed
                ),
                keyFingerprintSHA256: "aa11…bb22",
                keyBits: 2048,
                keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
            ),
        ]

        let cases: [(name: String, scheme: ColorScheme, view: AnyView)] = [
            (
                "status-strip-1-app-light",
                .light,
                AnyView(
                    GrantsStatusStripContent(
                        apps: [one],
                        touchIDAvailable: true,
                        phonesEmpty: false,
                        reachable: true
                    )
                    .frame(width: Theme.Layout.grantsWindowMinWidth)
                )
            ),
            (
                "status-strip-3-apps-dark",
                .dark,
                AnyView(
                    GrantsStatusStripContent(
                        apps: three,
                        touchIDAvailable: true,
                        phonesEmpty: false,
                        reachable: true
                    )
                    .frame(width: Theme.Layout.grantsWindowMinWidth)
                )
            ),
            (
                "idle-ready-1-app-light",
                .light,
                AnyView(
                    GrantsIdleReadyContent(apps: [one])
                        .padding(Theme.Spacing.gutterXL)
                        .frame(width: Theme.Layout.grantsWindowMinWidth, height: 320)
                )
            ),
            (
                "idle-ready-3-apps-light",
                .light,
                AnyView(
                    GrantsIdleReadyContent(apps: three)
                        .padding(Theme.Spacing.gutterXL)
                        .frame(width: Theme.Layout.grantsWindowMinWidth, height: 360)
                )
            ),
            (
                "idle-ready-3-apps-dark",
                .dark,
                AnyView(
                    GrantsIdleReadyContent(apps: three)
                        .padding(Theme.Spacing.gutterXL)
                        .frame(width: Theme.Layout.grantsWindowMinWidth, height: 360)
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
            print("gate425-grants-window-81 png: \(path)")
        }
    }

    /// Stitch 2e gate main window: relays + grants + recent, and the no-relays variant.
    @Test func rendersGateMainWindowWithRelaysAndWithoutLight() throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
            .appendingPathComponent("gate425-grants-window-188", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let relayA = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000001")!
        let relayB = UUID(uuidString: "AAAAAAAA-BBBB-CCCC-DDDD-000000000002")!
        let apps = [
            GitHubAppRecord(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!,
                appID: "948210",
                alias: "globex-ci-broker",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(
                    for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000001")!,
                    mode: .biometric
                ),
                keyFingerprintSHA256: "9f4a…c21e",
                keyBits: 2048,
                keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
            ),
            GitHubAppRecord(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000002")!,
                appID: "812044",
                alias: "personal-lab-agent",
                atRestMode: .biometric,
                keychainAccount: GitHubAppRecord.keychainAccount(
                    for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000002")!,
                    mode: .biometric
                ),
                keyFingerprintSHA256: "3c81…7b09",
                keyBits: 4096,
                keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
            ),
            GitHubAppRecord(
                id: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000003")!,
                appID: "703915",
                alias: "mobile-release-bot",
                atRestMode: .phoneSealed,
                keychainAccount: GitHubAppRecord.keychainAccount(
                    for: UUID(uuidString: "CCCCCCCC-DDDD-EEEE-FFFF-000000000003")!,
                    mode: .phoneSealed
                ),
                keyFingerprintSHA256: "aa11…bb22",
                keyBits: 2048,
                keyImportedAt: Date(timeIntervalSince1970: 1_700_000_000)
            ),
        ]
        let paired = [
            PairedRelay(
                relayID: relayA,
                name: "mac-mini",
                trustKey: Data(repeating: 1, count: 32),
                pairedAt: now.addingTimeInterval(-86_400)
            ),
            PairedRelay(
                relayID: relayB,
                name: "m4-mini2",
                trustKey: Data(repeating: 2, count: 32),
                pairedAt: now.addingTimeInterval(-43_200)
            ),
        ]
        let fixtureGrants = [
            GrantSummary(
                id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                owner: "acme",
                issuedAt: now.addingTimeInterval(-3600),
                expiresAt: now.addingTimeInterval(2 * 3600),
                repositories: ["repo1"],
                permissions: ["contents": "write"],
                processChain: "claude",
                unverifiedReason: nil,
                approvedVia: .touchID,
                ttlHours: 4,
                appID: "948210",
                host: relayA.uuidString
            ),
            GrantSummary(
                id: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!,
                clientProduct: "claude",
                clientName: "Claude Code",
                owner: "prod-ci",
                issuedAt: now.addingTimeInterval(-1800),
                expiresAt: now.addingTimeInterval(3600),
                repositories: [],
                permissions: [:],
                processChain: "claude",
                unverifiedReason: nil,
                approvedVia: .touchID,
                ttlHours: 4,
                provider: .infisical,
                infisicalHost: "https://app.infisical.com"
            ),
        ]
        let recent = [
            RecentGateRequest(
                id: UUID(uuidString: "33333333-3333-3333-3333-333333333331")!,
                time: now.addingTimeInterval(-60),
                host: relayA.uuidString,
                clientProduct: "claude",
                op: AgentOp.githubToken,
                target: "repo1",
                outcome: .served,
                owner: "globex",
                repositories: ["repo1"],
                permissions: ["contents": "read"],
                reason: "local",
                clientExecutablePath: "/Users/owner/.local/share/claude/versions/*/claude",
                relayName: "mac-mini",
                errorCode: nil,
                servedHow: .approvedByPerson,
                tier: .login,
                grantID: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!
            ),
            RecentGateRequest(
                id: UUID(uuidString: "33333333-3333-3333-3333-333333333332")!,
                time: now.addingTimeInterval(-120),
                host: relayA.uuidString,
                clientProduct: "claude",
                op: AgentOp.githubToken,
                target: "repo1",
                outcome: .denied,
                owner: "globex",
                repositories: ["repo1"],
                permissions: ["contents": "read"],
                reason: "blocked",
                clientExecutablePath: "/Users/owner/.local/share/claude/versions/*/claude",
                relayName: "mac-mini",
                errorCode: AgentErrorCode.denied.rawValue,
                servedHow: .denied,
                tier: .login,
                grantID: nil
            ),
            RecentGateRequest(
                id: UUID(uuidString: "33333333-3333-3333-3333-333333333333")!,
                time: now.addingTimeInterval(-480),
                host: nil,
                clientProduct: "claude",
                op: AgentOp.infisicalToken,
                target: "prod-ci",
                outcome: .served,
                owner: "prod-ci",
                repositories: [],
                permissions: [:],
                reason: "secrets",
                clientExecutablePath: "/Users/owner/.local/share/claude/versions/*/claude",
                relayName: nil,
                errorCode: nil,
                servedHow: .servedUnderExistingGrant,
                tier: .login,
                grantID: UUID(uuidString: "22222222-2222-2222-2222-222222222222")!
            ),
        ]

        let withRelays = GrantsGateWindowContent(
            apps: apps,
            pairedRelayCount: paired.count,
            touchIDAvailable: true,
            phonesEmpty: false,
            reachable: true,
            pairedRelays: paired,
            connectedRelayIDs: [relayA],
            grants: fixtureGrants,
            recentRequests: recent,
            policyCeilingHours: 8,
            now: now
        )
        .frame(width: 640, height: 820)

        let withoutRelays = GrantsGateWindowContent(
            apps: apps,
            pairedRelayCount: 0,
            touchIDAvailable: true,
            phonesEmpty: false,
            reachable: true,
            pairedRelays: [],
            connectedRelayIDs: [],
            grants: [fixtureGrants[1]],
            recentRequests: [recent[2]],
            policyCeilingHours: 8,
            now: now
        )
        .frame(width: Theme.Layout.grantsWindowMinWidth, height: 480)

        let cases: [(name: String, view: AnyView)] = [
            ("gate-2e-with-relays-light", AnyView(withRelays)),
            ("gate-2e-no-relays-light", AnyView(withoutRelays)),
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
            print("gate425-grants-window-188 png: \(path)")
        }
    }
}
